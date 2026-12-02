<?php
declare(strict_types=1);

namespace WebCareProScanner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WebCareProScanner\Contracts\RequestContext;
use WebCareProScanner\Contracts\WafAction;
use WebCareProScanner\Contracts\WafVerdict;
use WebCareProScanner\Core\CompiledStackManifest;
use WebCareProScanner\Firewall\BotReconDefense;
use WebCareProScanner\Firewall\Core\ClientIpResolver;
use WebCareProScanner\Firewall\Core\RequestBodyReader;
use WebCareProScanner\Firewall\Core\RequestPipeline;
use WebCareProScanner\Firewall\Core\WafVaultManager;
use WebCareProScanner\Firewall\Evaluators\AiAgentBehaviorEvaluator;
use WebCareProScanner\Firewall\FirewallEngine;
use WebCareProScanner\Firewall\RescueAssistantManager;
use WebCareProScanner\System\SettingsManager;

final class PipelineAllowShortCircuitTest extends TestCase {

    private array $origServer = [];
    private array $origGet = [];
    private array $origPost = [];
    private array $origCookie = [];

    protected function setUp(): void {
        parent::setUp();
        $this->origServer = $_SERVER;
        $this->origGet = $_GET;
        $this->origPost = $_POST;
        $this->origCookie = $_COOKIE;
        $_SERVER = ['HTTP_HOST' => 'example.com'];
        $_GET = [];
        $_POST = [];
        $_COOKIE = [];
        $_FILES = [];
        $_REQUEST = [];
        $GLOBALS['wp_mock_options'] = [];
        $GLOBALS['wp_mock_transients'] = [];
        $GLOBALS['wp_mock_current_user'] = null;
        $GLOBALS['wp_mock_current_user_can'] = false;
        FirewallEngine::$last_incident_id = null;
        FirewallEngine::$connecting_peer_ip = null;
        RequestPipeline::$throw_on_exit_in_tests = false;
        RequestPipeline::$last_terminated_status = null;
        ClientIpResolver::reset_cache();
        RequestBodyReader::reset();
        SettingsManager::reset_settings_cache();
        @unlink(WafVaultManager::get_safe_mode_marker_path());
        if (function_exists('webcare_purge_test_storage')) {
            webcare_purge_test_storage();
        }
    }

    protected function tearDown(): void {
        $_SERVER = $this->origServer;
        $_GET = $this->origGet;
        $_POST = $this->origPost;
        $_COOKIE = $this->origCookie;
        $GLOBALS['wp_mock_current_user'] = null;
        $GLOBALS['wp_mock_current_user_can'] = false;
        RescueAssistantManager::resume_strict_firewall();
        ClientIpResolver::reset_cache();
        RequestBodyReader::reset();
        SettingsManager::reset_settings_cache();
        @unlink(WafVaultManager::get_safe_mode_marker_path());
        if (function_exists('webcare_purge_test_storage')) {
            webcare_purge_test_storage();
        }
        parent::tearDown();
    }

    public function test_waf_action_bypass_is_terminal_and_allow_is_non_terminal(): void {
        $this->assertFalse(WafAction::Allow->is_terminal());
        $this->assertTrue(WafAction::Bypass->is_terminal());
        $this->assertSame('bypass', WafVerdict::bypass()->get_action_value());
        $this->assertTrue(WafVerdict::bypass()->is_terminal());
        $this->assertFalse(WafVerdict::allow()->is_terminal());
    }

    public function test_evaluate_pipeline_short_circuits_on_bypass_when_disabled_or_killswitch(): void {
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_SERVER['REQUEST_URI'] = '/?id=1%20UNION%20SELECT%201,user()--';
        $_GET['id'] = '1 UNION SELECT 1,user()--';
        $ctx = RequestContext::from_globals();

        $disabledSettings = [
            'waf_enabled'    => false,
            'waf_mode'       => 'disabled',
            'waf_block_sqli' => true,
        ];
        update_option('webcareproscan_settings', $disabledSettings, false);
        SettingsManager::reset_settings_cache();
        CompiledStackManifest::compile();

        $verdict = RequestPipeline::evaluate_pipeline($ctx, $disabledSettings);
        $this->assertInstanceOf(WafVerdict::class, $verdict);
        $this->assertSame(WafAction::Bypass, $verdict->action);
        $this->assertSame('WAF-BYPASS-DISABLED', $verdict->rule_id);

        // Now test killswitch with WAF enabled
        $enabledSettings = [
            'waf_enabled'    => true,
            'waf_mode'       => 'enabled',
            'waf_block_sqli' => true,
        ];
        update_option('webcareproscan_settings', $enabledSettings, false);
        SettingsManager::reset_settings_cache();

        $upload = wp_upload_dir();
        $ksDir = rtrim((string) $upload['basedir'], '/\\') . '/webcare-pro-security';
        wp_mkdir_p($ksDir);
        $ksFile = $ksDir . '/.killswitch';
        file_put_contents($ksFile, '1');
        try {
            $ksVerdict = RequestPipeline::evaluate_pipeline($ctx, $enabledSettings);
            $this->assertInstanceOf(WafVerdict::class, $ksVerdict);
            $this->assertSame(WafAction::Bypass, $ksVerdict->action);
            $this->assertSame('WAF-BYPASS-KILLSWITCH', $ksVerdict->rule_id);
        } finally {
            @unlink($ksFile);
        }
    }

    public function test_authenticated_admin_allowlist_bypasses_pipeline_while_preauth_allowlist_still_blocks_sqli(): void {
        $_SERVER['REMOTE_ADDR'] = '203.0.113.55';
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_SERVER['REQUEST_URI'] = '/?id=1%20UNION%20SELECT%201,user()--';
        $_GET['id'] = '1 UNION SELECT 1,user()--';
        ClientIpResolver::reset_cache();

        $settings = [
            'waf_enabled'                 => true,
            'waf_mode'                    => 'enabled',
            'waf_block_sqli'              => true,
            'waf_whitelisted_ips'         => '203.0.113.55',
            'waf_whitelist_require_admin' => false,
        ];
        update_option('webcareproscan_settings', $settings, false);
        SettingsManager::reset_settings_cache();
        CompiledStackManifest::compile();

        $ctx = RequestContext::from_globals();

        // Pre-auth IP allowlist even with require_admin=false returns non-terminal Allow from AlwaysOnCoreGuard
        // and still triggers ExploitSignatureEngine downstream in RequestPipeline::evaluate_pipeline
        $GLOBALS['wp_mock_current_user_can'] = false;
        $preAuthVerdict = RequestPipeline::evaluate_pipeline($ctx, $settings);
        $this->assertInstanceOf(WafVerdict::class, $preAuthVerdict);
        $this->assertSame('block', $preAuthVerdict->get_action_value());

        // Even for authenticated Admin on allowlisted IP, AlwaysOnCoreGuard returns non-terminal Allow
        // (preserving mandatory evaluators & Rescue Boundary fail-closed behavior), while resolve_pow_challenge_disposition
        // and ViolationResponder grant the admin allowlist bypass
        $GLOBALS['wp_mock_current_user_can'] = true;
        $GLOBALS['wp_mock_current_user'] = new class {
            public int $ID = 1;
            public string $user_login = 'admin';
            public array $roles = ['administrator'];
            public array $allcaps = ['manage_options' => true];
            public function exists(): bool {
                return true;
            }
            public function has_cap(string $cap): bool {
                return !empty($this->allcaps[$cap]);
            }
        };
        $adminVerdict = RequestPipeline::evaluate_pipeline($ctx, $settings);
        $this->assertInstanceOf(WafVerdict::class, $adminVerdict);
        $this->assertSame(
            'bypass_allowlist',
            RequestPipeline::resolve_pow_challenge_disposition($ctx, ['id' => 'WAF-AI-AGENT-STEPUP', 'category' => 'AI Agent'], $settings)
        );
    }

    public function test_pow_disposition_respects_learning_mode_allowlist_trust_and_solved_pow(): void {
        $ip = '198.51.100.88';
        $ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)';
        $_SERVER['REMOTE_ADDR'] = $ip;
        $_SERVER['HTTP_USER_AGENT'] = $ua;
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $_SERVER['REQUEST_URI'] = '/wp-comments-post.php';
        $_GET['webcare_drill_token'] = ['array-type-no-warning'];
        $_GET['action'] = ['array-action-no-warning'];

        $ctx = RequestContext::from_globals();
        $rule = [
            'id'       => 'WAF-AI-AGENT-STEPUP',
            'category' => 'AI Agent Behavior Defense',
        ];

        // 1. Learning mode suppresses PoW challenge
        $this->assertSame(
            'bypass_learning',
            RequestPipeline::resolve_pow_challenge_disposition($ctx, $rule, ['waf_mode' => 'learning'])
        );

        // 2. URL allowlist suppresses PoW challenge
        $this->assertSame(
            'bypass_allowlist',
            RequestPipeline::resolve_pow_challenge_disposition($ctx, $rule, [
                'waf_mode'            => 'enabled',
                'waf_whitelisted_urls'=> '/wp-comments-post.php',
            ])
        );

        // 3. Scoped Customer Trust suppresses PoW challenge
        $GLOBALS['wp_mock_current_user_can'] = true;
        RescueAssistantManager::trust_and_allow_action([
            'type'      => 'uri',
            'value'     => '/wp-comments-post.php',
            'method'    => 'POST',
            'rule_id'   => 'WAF-AI-AGENT-STEPUP',
        ]);
        $GLOBALS['wp_mock_current_user_can'] = false;
        $this->assertSame(
            'bypass_trust',
            RequestPipeline::resolve_pow_challenge_disposition($ctx, $rule, ['waf_mode' => 'enabled'])
        );
        delete_option(RescueAssistantManager::OPTION_TRUSTED_ACTIONS);

        // 4. Unsolved request returns challenge
        $this->assertSame(
            'challenge',
            RequestPipeline::resolve_pow_challenge_disposition($ctx, $rule, ['waf_mode' => 'enabled'])
        );

        // 5. Solved PoW form POST clears without logging 'challenged'
        $challenge = BotReconDefense::generate_challenge($ip, $ua);
        $target = str_repeat('0', BotReconDefense::POW_DIFFICULTY);
        $nonce = 0;
        while (strpos(hash('sha256', $challenge . ':' . $nonce), $target) !== 0) {
            $nonce++;
        }
        $_POST['webcare_pow_challenge'] = $challenge;
        $_POST['webcare_pow_nonce'] = (string) $nonce;

        $this->assertSame(
            'cleared_pow',
            RequestPipeline::resolve_pow_challenge_disposition($ctx, $rule, ['waf_mode' => 'enabled'])
        );
        $this->assertNull(FirewallEngine::$last_incident_id, 'Solved PoW submission must not log a challenged incident.');
    }

    public function test_process_incoming_request_clears_solved_pow_without_challenging_or_logging(): void {
        $_SERVER['HTTPS'] = 'on';
        $ip = '198.51.100.90';
        $ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36';
        $_SERVER['HTTP_HOST'] = 'example.com';
        $_SERVER['HTTP_REFERER'] = 'https://example.com/';
        $_SERVER['REMOTE_ADDR'] = $ip;
        $_SERVER['HTTP_USER_AGENT'] = $ua;
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $_SERVER['REQUEST_URI'] = '/wp-comments-post.php';
        $_POST['webcare_render_ts'] = AiAgentBehaviorEvaluator::generate_render_timestamp();

        $challenge = BotReconDefense::generate_challenge($ip, $ua);
        $target = str_repeat('0', BotReconDefense::POW_DIFFICULTY);
        $nonce = 0;
        while (strpos(hash('sha256', $challenge . ':' . $nonce), $target) !== 0) {
            $nonce++;
        }
        $_POST['webcare_pow_challenge'] = $challenge;
        $_POST['webcare_pow_nonce'] = (string) $nonce;

        $settings = [
            'waf_enabled'                      => true,
            'waf_mode'                         => 'enabled',
            'waf_ai_challenge_stealth_agents'  => true,
        ];
        update_option('webcareproscan_settings', $settings, false);
        SettingsManager::reset_settings_cache();
        CompiledStackManifest::compile();

        $this->assertFalse(BotReconDefense::has_valid_clearance_cookie($ip, $ua));

        // Should verify the PoW form solution, issue clearance, and return cleanly instead of calling exit()
        RequestPipeline::process_incoming_request();
        $this->assertNull(FirewallEngine::$last_incident_id);
        $this->assertTrue(BotReconDefense::has_valid_clearance_cookie($ip, $ua));
    }

    public function test_full_bypass_allowlist_policy_exempts_operational_checks_and_grants_admin_full_pass(): void {
        $_SERVER['REMOTE_ADDR'] = '198.51.100.77';
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_SERVER['REQUEST_URI'] = '/?id=1%20UNION%20SELECT%201,user()--';
        $_GET['id'] = '1 UNION SELECT 1,user()--';
        ClientIpResolver::reset_cache();

        $settings = [
            'waf_enabled'                 => true,
            'waf_mode'                    => 'enabled',
            'waf_block_sqli'              => true,
            'waf_whitelisted_ips'         => '198.51.100.77',
            'waf_whitelist_require_admin' => false,
        ];
        update_option('webcareproscan_settings', $settings, false);
        SettingsManager::reset_settings_cache();

        $ctx = RequestContext::from_globals();

        // AlwaysOnCoreGuard grants non-terminal Allow so downstream evaluators still evaluate critical exploits.
        $guard        = new \WebCareProScanner\Firewall\Core\AlwaysOnCoreGuard();
        $guardVerdict = $guard->evaluate_runtime_request($ctx);
        $this->assertInstanceOf(WafVerdict::class, $guardVerdict);
        $this->assertSame(WafAction::Allow, $guardVerdict->action);
        $this->assertFalse($guardVerdict->is_terminal());

        $wlCtx = \WebCareProScanner\Firewall\Core\AllowlistManager::check_ip_whitelist_context('198.51.100.77', $settings);
        $this->assertTrue($wlCtx['is_whitelisted']);
        $this->assertTrue($wlCtx['full_bypass']);

        // Operational rules bypass when pre-auth global bypass is configured, while critical exploits stay enforced until admin-verified.
        $this->assertTrue(\WebCareProScanner\Firewall\Core\AllowlistManager::can_ip_whitelist_bypass_rule(false, true, false, false));
        $this->assertFalse(\WebCareProScanner\Firewall\Core\AllowlistManager::can_ip_whitelist_bypass_rule(false, true, false, true));
        $this->assertTrue(\WebCareProScanner\Firewall\Core\AllowlistManager::can_ip_whitelist_bypass_rule(true, true, false, true));
    }
}
