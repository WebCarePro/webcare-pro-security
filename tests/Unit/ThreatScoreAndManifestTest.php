<?php
declare(strict_types=1);

namespace WebCareProScanner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WebCareProScanner\Admin\AdminMenu;
use WebCareProScanner\Contracts\RequestContext;
use WebCareProScanner\Contracts\WafVerdict;
use WebCareProScanner\Core\CompiledStackManifest;
use WebCareProScanner\Firewall\BotReconDefense;
use WebCareProScanner\Firewall\CAF\ThreatScoreTracker;
use WebCareProScanner\Firewall\Core\ClientIpResolver;
use WebCareProScanner\Firewall\Core\CommerceSessionGuard;
use WebCareProScanner\Firewall\Core\RequestPipeline;
use WebCareProScanner\Firewall\MicroWafCompiler;
use WebCareProScanner\System\SettingsManager;
use WebCareProScanner\System\SystemDoctor;

final class ThreatScoreAndManifestTest extends TestCase {

    private array $origServer;
    private array $origGet;
    private array $origPost;
    private array $origCookie;

    #[\Override]
    protected function setUp(): void {
        parent::setUp();
        $this->origServer = $_SERVER;
        $this->origGet    = $_GET;
        $this->origPost   = $_POST;
        $this->origCookie = $_COOKIE;

        $GLOBALS['wp_mock_options']          = [];
        $GLOBALS['wp_mock_transients']       = [];
        $GLOBALS['wp_mock_current_user']     = null;
        $GLOBALS['wp_mock_current_user_can'] = false;

        if (function_exists('webcare_purge_test_storage')) {
            webcare_purge_test_storage();
        }
        ClientIpResolver::reset_cache();
        SettingsManager::reset_settings_cache();
        delete_option(CompiledStackManifest::OPTION_MANIFEST_DEGRADED);
        delete_option('webcareproscan_preload_stale');
    }

    #[\Override]
    protected function tearDown(): void {
        $_SERVER = $this->origServer;
        $_GET    = $this->origGet;
        $_POST   = $this->origPost;
        $_COOKIE = $this->origCookie;

        $GLOBALS['wp_mock_current_user']     = null;
        $GLOBALS['wp_mock_current_user_can'] = false;
        delete_option(CompiledStackManifest::OPTION_MANIFEST_DEGRADED);
        delete_option('webcareproscan_preload_stale');
        ClientIpResolver::reset_cache();
        SettingsManager::reset_settings_cache();

        if (function_exists('webcare_purge_test_storage')) {
            webcare_purge_test_storage();
        }
        parent::tearDown();
    }

    public function testManifestDegradedAndPreloadStaleAlertsRenderNoticeAndRecoverViaDoctor(): void {
        $GLOBALS['wp_mock_current_user_can'] = true;

        update_option(CompiledStackManifest::OPTION_MANIFEST_DEGRADED, [
            'time'   => time(),
            'reason' => 'Simulated manifest write failure',
        ], false);
        update_option('webcareproscan_preload_stale', [
            'time'   => time(),
            'reason' => 'Simulated settings sync failure',
        ], false);

        // 1. SystemDoctor flags both manifest_hmac degradation and preload_sync_status warning
        $manifestCheck = SystemDoctor::run_single_check('manifest_hmac');
        $this->assertSame('warn', $manifestCheck['check']['status'] ?? null);
        $this->assertStringContainsString('Simulated manifest write failure', (string) ($manifestCheck['check']['message'] ?? ''));

        $staleCheck = SystemDoctor::run_single_check('preload_sync_status');
        $this->assertSame('warn', $staleCheck['check']['status'] ?? null);
        $this->assertSame('recompile_micro_waf', $staleCheck['check']['fix_action'] ?? null);

        // 2. Admin notice renders warning + 1-click Recompile Manifest & Micro-WAF button
        ob_start();
        try {
            AdminMenu::render_manifest_staleness_notice();
            $noticeHtml = (string) ob_get_contents();
        } finally {
            ob_end_clean();
        }
        $this->assertStringContainsString('Simulated manifest write failure', $noticeHtml);
        $this->assertStringContainsString('Simulated settings sync failure', $noticeHtml);
        $this->assertStringContainsString('Recompile Manifest &amp; Micro-WAF', $noticeHtml);

        // 3. 1-click Doctor recompile clears both alert flags cleanly
        $fix = SystemDoctor::apply_fix('recompile_micro_waf');
        $this->assertTrue($fix['success'] ?? false);
        $this->assertFalse(get_option(CompiledStackManifest::OPTION_MANIFEST_DEGRADED, false));
        $this->assertFalse(get_option('webcareproscan_preload_stale', false));

        ob_start();
        try {
            AdminMenu::render_manifest_staleness_notice();
            $afterHtml = (string) ob_get_contents();
        } finally {
            ob_end_clean();
        }
        $this->assertSame('', $afterHtml, 'Admin notice must clear once manifest and preload artifacts recompile cleanly.');
    }

    public function testThreatScoreEnforcedByDefaultSteppingUpToPowAndThrottleAndHonoringExemptions(): void {
        $defaults = SettingsManager::get_defaults();
        $this->assertTrue($defaults['caf_threat_score_enabled'], 'Behavioral ThreatScore enforcement should be active by default.');

        $settings = SettingsManager::get_settings();
        $this->assertTrue(!empty($settings['caf_threat_score_enabled']));

        CompiledStackManifest::compile();

        $attackerIp = '198.51.100.210';
        $_SERVER['REMOTE_ADDR']     = $attackerIp;
        $_SERVER['REQUEST_METHOD']  = 'GET';
        $_SERVER['REQUEST_URI']     = '/blog/hello-world';
        $_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 ThreatScoreTest';

        // 1. Clean score (0.0) passes normally
        $cleanCtx = RequestContext::from_globals();
        $this->assertNull(RequestPipeline::evaluate_pipeline($cleanCtx, $settings));

        // 2. Raise score into PoW window (40 <= T < 85) -> Web request gets PoW challenge
        ThreatScoreTracker::record_event($attackerIp, 'critical_exploit', 50.0);
        ThreatScoreTracker::record_event($attackerIp, 'critical_exploit', 50.0);
        $powScore = ThreatScoreTracker::get_current_score($attackerIp);
        $this->assertGreaterThanOrEqual(ThreatScoreTracker::THRESHOLD_POW, $powScore);
        $this->assertLessThan(ThreatScoreTracker::THRESHOLD_THROTTLE, $powScore);

        $powVerdict = RequestPipeline::evaluate_pipeline(RequestContext::from_globals(), $settings);
        $this->assertInstanceOf(WafVerdict::class, $powVerdict);
        $this->assertSame('WAF-THREAT-SCORE-POW-CHALLENGE', $powVerdict->ruleId);
        $this->assertSame('challenge_pow', $powVerdict->get_action_value());

        // 3. REST / JSON endpoint at 40 <= T < 85 gets 429 JSON throttle instead of HTML PoW
        $_SERVER['REQUEST_URI'] = '/wp-json/wp/v2/posts';
        $jsonVerdict = RequestPipeline::evaluate_pipeline(RequestContext::from_globals(), $settings);
        $this->assertInstanceOf(WafVerdict::class, $jsonVerdict);
        $this->assertSame('WAF-THREAT-SCORE-JSON-RATELIMIT', $jsonVerdict->ruleId);
        $this->assertSame(429, $jsonVerdict->statusCode);

        // 4. Client with valid solved WebCrypto PoW cookie clears 40 <= T < 85 web & REST challenges
        $exp  = time() + 600;
        $salt = BotReconDefense::get_secure_pow_salt('auth');
        $sig  = hash_hmac('sha256', $attackerIp . '|' . $_SERVER['HTTP_USER_AGENT'] . '|' . $exp, $salt);
        $_COOKIE[BotReconDefense::POW_COOKIE_NAME] = $exp . '.' . $sig;
        $_SERVER['REQUEST_URI'] = '/blog/hello-world';
        $this->assertNull(RequestPipeline::evaluate_pipeline(RequestContext::from_globals(), $settings));

        // 5. Severe threat score (T >= 85) enforces temporary 429 throttle even with PoW cookie
        ThreatScoreTracker::record_event($attackerIp, 'critical_exploit', 50.0);
        ThreatScoreTracker::record_event($attackerIp, 'critical_exploit', 50.0);
        $this->assertGreaterThanOrEqual(ThreatScoreTracker::THRESHOLD_THROTTLE, ThreatScoreTracker::get_current_score($attackerIp));
        $throttleVerdict = RequestPipeline::evaluate_pipeline(RequestContext::from_globals(), $settings);
        $this->assertInstanceOf(WafVerdict::class, $throttleVerdict);
        $this->assertSame('WAF-BEHAVIORAL-THREAT-SCORE', $throttleVerdict->ruleId);
        $this->assertSame('rate_limit', $throttleVerdict->get_action_value());
        $this->assertSame(429, $throttleVerdict->statusCode);

        // 6. Active WooCommerce shopper/customer session remains exempt under Zero-Ban Commerce Policy
        update_option('active_plugins', ['woocommerce/woocommerce.php'], false);
        \WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor::reset_runtime_cache();
        $shopperUser = new \WP_User(99, 'woo_shopper');
        $shopperUser->roles = ['customer'];
        $GLOBALS['wp_mock_users'][99]    = $shopperUser;
        $GLOBALS['wp_mock_current_user'] = $shopperUser;
        $shopperCtx = RequestContext::from_globals();
        $this->assertNull(ThreatScoreTracker::evaluate_client_verdict($shopperCtx, $settings));
        $GLOBALS['wp_mock_current_user'] = null;
        unset($GLOBALS['wp_mock_users'][99]);
        delete_option('active_plugins');
        \WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor::reset_runtime_cache();

        // 7. Whitelisted IP remains exempt
        $wlSettings = array_merge($settings, ['waf_whitelisted_ips' => $attackerIp]);
        $this->assertNull(ThreatScoreTracker::evaluate_client_verdict(RequestContext::from_globals(), $wlSettings));

        // 8. Authenticated admin remains exempt
        $GLOBALS['wp_mock_current_user_can'] = true;
        $this->assertNull(ThreatScoreTracker::evaluate_client_verdict(RequestContext::from_globals(), $settings));
        $GLOBALS['wp_mock_current_user_can'] = false;

        // 9. PoW registry pruning & cap in get_telemetry() + locked ThreatScore reset cleanup
        $now = time();
        $bloated = [
            '198.51.100.1' => ['ip' => '198.51.100.1', 'marked_at' => $now - 7200, 'expires_at' => $now - 3600],
            '198.51.100.2' => ['ip' => '198.51.100.2', 'marked_at' => $now - 60, 'expires_at' => $now + 3540],
        ];
        update_option('webcare_pow_enforced_ips', $bloated, false);
        $telemetry = ThreatScoreTracker::get_telemetry();
        $this->assertSame(1, $telemetry['pow_active_count'], 'Expired PoW entries must be excluded from active telemetry count.');

        ThreatScoreTracker::reset_ip($attackerIp);
        $this->assertSame(0.0, ThreatScoreTracker::get_current_score($attackerIp));
    }
}
