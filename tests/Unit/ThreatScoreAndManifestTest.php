<?php
declare(strict_types=1);

namespace WebCareProScanner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WebCareProScanner\Admin\AdminMenu;
use WebCareProScanner\Contracts\RequestContext;
use WebCareProScanner\Contracts\WafAction;
use WebCareProScanner\Contracts\WafVerdict;
use WebCareProScanner\Core\CompiledStackManifest;
use WebCareProScanner\Firewall\BotReconDefense;
use WebCareProScanner\Firewall\CAF\ThreatScoreTracker;
use WebCareProScanner\Firewall\Core\ClientIpResolver;
use WebCareProScanner\Firewall\Core\CommerceSessionGuard;
use WebCareProScanner\Firewall\Core\RequestPipeline;
use WebCareProScanner\Firewall\FirewallEngine;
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
        ThreatScoreTracker::$simulate_lock_failure_in_tests   = false;
        ThreatScoreTracker::$simulate_short_write_in_tests    = false;
        ThreatScoreTracker::$simulate_flush_failure_in_tests  = false;
        ThreatScoreTracker::$simulate_rename_failure_in_tests = false;
        ThreatScoreTracker::$simulate_chmod_failure_in_tests  = false;
        CompiledStackManifest::reset_request_cache();
        ClientIpResolver::reset_cache();
        SettingsManager::reset_settings_cache();
        delete_option(CompiledStackManifest::OPTION_MANIFEST_DEGRADED);
        delete_option('webcareproscan_preload_stale');
    }

    #[\Override]
    protected function tearDown(): void {
        ThreatScoreTracker::$simulate_lock_failure_in_tests = false;
        $_SERVER = $this->origServer;
        $_GET    = $this->origGet;
        $_POST   = $this->origPost;
        $_COOKIE = $this->origCookie;

        $GLOBALS['wp_mock_current_user']     = null;
        $GLOBALS['wp_mock_current_user_can'] = false;
        delete_option(CompiledStackManifest::OPTION_MANIFEST_DEGRADED);
        delete_option('webcareproscan_preload_stale');
        ThreatScoreTracker::$simulate_lock_failure_in_tests   = false;
        ThreatScoreTracker::$simulate_short_write_in_tests    = false;
        ThreatScoreTracker::$simulate_flush_failure_in_tests  = false;
        ThreatScoreTracker::$simulate_rename_failure_in_tests = false;
        ThreatScoreTracker::$simulate_chmod_failure_in_tests  = false;
        CompiledStackManifest::reset_request_cache();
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

    public function testThreatScoreLockFailureReportsUnavailableWithoutShadowedCacheFallback(): void {
        $ip = '198.51.100.220';
        ThreatScoreTracker::reset_ip($ip);

        // Persist initial score cleanly to the authoritative shard
        $ok = ThreatScoreTracker::record_event($ip, 'honeypot', 25.0);
        $this->assertTrue($ok['persisted'] ?? false);
        $this->assertSame(25.0, ThreatScoreTracker::get_current_score($ip));

        // Under lock failure: must report explicit persistence failure and NEVER perform cache-only write
        ThreatScoreTracker::$simulate_lock_failure_in_tests = true;
        try {
            $failed = ThreatScoreTracker::record_event($ip, 'honeypot', 25.0);
            $this->assertFalse($failed['persisted'] ?? true);
            $this->assertTrue($failed['lock_failed'] ?? false);
            $this->assertTrue($failed['state_unavailable'] ?? false);
            $this->assertSame('unavailable', $failed['action'] ?? null);
            $this->assertArrayHasKey('score', $failed);
            $this->assertNull($failed['score']);

            $status = ThreatScoreTracker::get_ip_state_with_status($ip);
            $this->assertFalse($status['available']);

            // Read unavailability must propagate into BOTH enforcement entry points rather than treating state as 0.0
            $scoreStatus = ThreatScoreTracker::get_current_score_with_status($ip);
            $this->assertFalse($scoreStatus['available']);
            $this->assertNull($scoreStatus['score']);

            $pageCtx = new RequestContext(ip: $ip, method: 'GET', uri: '/products/');
            $pageVerdict = ThreatScoreTracker::evaluate_client_verdict($pageCtx, ['caf_threat_score_enabled' => true]);
            $this->assertNotNull($pageVerdict, 'Contended ThreatScore must challenge unauthenticated guest pages rather than allowing as 0.0.');
            $this->assertSame(WafAction::Challenge, $pageVerdict->action);
            $this->assertSame('WAF-THREAT-SCORE-UNAVAILABLE', $pageVerdict->ruleId);

            $apiCtx = new RequestContext(ip: $ip, method: 'POST', uri: '/wp-json/wp/v2/posts');
            $apiVerdict = ThreatScoreTracker::evaluate_client_verdict($apiCtx, ['caf_threat_score_enabled' => true]);
            $this->assertNotNull($apiVerdict, 'Contended ThreatScore must rate-limit unauthenticated API bursts rather than allowing as 0.0.');
            $this->assertSame(WafAction::RateLimit, $apiVerdict->action);
            $this->assertSame(429, $apiVerdict->statusCode);
            $this->assertSame('WAF-THREAT-SCORE-UNAVAILABLE', $apiVerdict->ruleId);

            $preflightDoc = ThreatScoreTracker::inspect_client_threat_decision($ip, '/products/', 'Mozilla/5.0');
            $this->assertSame('challenge', $preflightDoc['action']);
            $this->assertFalse($preflightDoc['available']);

            $preflightApi = ThreatScoreTracker::inspect_client_threat_decision($ip, '/wp-json/wp/v2/posts', 'Mozilla/5.0');
            $this->assertSame('throttle', $preflightApi['action']);
            $this->assertSame(429, $preflightApi['status_code']);
            $this->assertFalse($preflightApi['available']);
        } finally {
            ThreatScoreTracker::$simulate_lock_failure_in_tests = false;
        }

        // Authoritative shard remains consistent and uncorrupted by any volatile fallback drift
        $recovered = ThreatScoreTracker::get_ip_state_with_status($ip);
        $this->assertTrue($recovered['available']);
        $this->assertSame(25.0, ThreatScoreTracker::get_current_score($ip));
        ThreatScoreTracker::reset_ip($ip);
    }

    public function testThreatScoreCrashAtomicShardWritesAndReadOnlyManifestDiskCheck(): void {
        $targetIp = '198.51.100.241';
        $shardPrefix = substr(md5($targetIp), 0, 2);
        $peerIp = '';
        for ($n = 1; $n < 50000; $n++) {
            $cand = '10.' . (($n >> 16) & 255) . '.' . (($n >> 8) & 255) . '.' . ($n & 255);
            if ($cand !== $targetIp && substr(md5($cand), 0, 2) === $shardPrefix) {
                $peerIp = $cand;
                break;
            }
        }
        $this->assertNotSame('', $peerIp);

        ThreatScoreTracker::reset_ip($targetIp);
        ThreatScoreTracker::reset_ip($peerIp);
        $this->assertTrue(ThreatScoreTracker::record_event($targetIp, 'honeypot', 25.0)['persisted'] ?? false);
        $this->assertTrue(ThreatScoreTracker::record_event($peerIp, 'probe_404', 12.0)['persisted'] ?? false);

        $rfShard = new \ReflectionMethod(ThreatScoreTracker::class, 'get_shard_file_path');
        $rfShard->setAccessible(true);
        $shardPath = (string) $rfShard->invoke(null, $targetIp);
        $origRaw   = (string) file_get_contents($shardPath);

        // 1. Short write must fail without corrupting original shard or leaving temp artifacts
        ThreatScoreTracker::$simulate_short_write_in_tests = true;
        try {
            $res = ThreatScoreTracker::record_event($targetIp, 'honeypot', 25.0);
            $this->assertFalse($res['persisted'] ?? true);
            $this->assertSame('shard_short_write', $res['reason'] ?? null);
        } finally {
            ThreatScoreTracker::$simulate_short_write_in_tests = false;
        }
        $this->assertSame($origRaw, (string) file_get_contents($shardPath));
        $this->assertSame([], glob($shardPath . '.tmp.*') ?: []);

        // 2. Flush failure must fail without corrupting original shard
        ThreatScoreTracker::$simulate_flush_failure_in_tests = true;
        try {
            $res = ThreatScoreTracker::record_event($targetIp, 'honeypot', 25.0);
            $this->assertFalse($res['persisted'] ?? true);
            $this->assertSame('shard_flush_failed', $res['reason'] ?? null);
        } finally {
            ThreatScoreTracker::$simulate_flush_failure_in_tests = false;
        }
        $this->assertSame($origRaw, (string) file_get_contents($shardPath));
        $this->assertSame([], glob($shardPath . '.tmp.*') ?: []);

        // 3. Atomic rename failure must preserve prior shard data for both target and peer IPs
        ThreatScoreTracker::$simulate_rename_failure_in_tests = true;
        try {
            $res = ThreatScoreTracker::record_event($targetIp, 'honeypot', 25.0);
            $this->assertFalse($res['persisted'] ?? true);
            $this->assertSame('shard_rename_failed', $res['reason'] ?? null);
        } finally {
            ThreatScoreTracker::$simulate_rename_failure_in_tests = false;
        }
        $this->assertSame($origRaw, (string) file_get_contents($shardPath));
        $this->assertSame([], glob($shardPath . '.tmp.*') ?: []);
        $this->assertSame(25.0, ThreatScoreTracker::get_current_score($targetIp));
        $this->assertSame(12.0, ThreatScoreTracker::get_current_score($peerIp));

        ThreatScoreTracker::reset_ip($targetIp);
        ThreatScoreTracker::reset_ip($peerIp);

        // 4. Chmod failure must fail closed and preserve prior shard data
        $this->assertTrue(ThreatScoreTracker::record_event($targetIp, 'honeypot', 25.0)['persisted'] ?? false);
        $beforeChmod = (string) file_get_contents($shardPath);
        ThreatScoreTracker::$simulate_chmod_failure_in_tests = true;
        try {
            $res = ThreatScoreTracker::record_event($targetIp, 'honeypot', 25.0);
            $this->assertFalse($res['persisted'] ?? true);
            $this->assertSame('shard_chmod_failed', $res['reason'] ?? null);
        } finally {
            ThreatScoreTracker::$simulate_chmod_failure_in_tests = false;
        }
        $this->assertSame($beforeChmod, (string) file_get_contents($shardPath));
        $this->assertSame([], glob($shardPath . '.tmp.*') ?: []);

        // 5. Corrupt shards (empty file, missing header, invalid JSON, malformed entries) must report unavailable and NEVER be overwritten
        $corruptCases = [
            'shard_corrupt_empty'     => '',
            'shard_corrupt_header'    => json_encode([substr(md5($peerIp), 0, 16) => ['score' => 50.0, 'time' => time()]]),
            'shard_corrupt_json'      => "<?php exit; ?>\n{truncated-json",
            'shard_corrupt_structure' => "<?php exit; ?>\n" . json_encode(['bad_entry' => 'not-an-array']),
        ];
        foreach ($corruptCases as $expectedReason => $corruptBytes) {
            file_put_contents($shardPath, $corruptBytes);

            $readRes = ThreatScoreTracker::get_ip_state_with_status($targetIp);
            $this->assertFalse($readRes['available'], "Corrupt shard ({$expectedReason}) must report available=false.");
            $this->assertSame($expectedReason, $readRes['reason']);

            $scoreRes = ThreatScoreTracker::get_current_score_with_status($targetIp);
            $this->assertFalse($scoreRes['available']);
            $this->assertNull($scoreRes['score']);

            $verdict = ThreatScoreTracker::evaluate_client_verdict(new RequestContext(ip: $targetIp, method: 'GET', uri: '/blog/'), ['caf_threat_score_enabled' => true]);
            $this->assertNotNull($verdict, "Corrupt shard ({$expectedReason}) must not evaluate as 0.0 allow.");
            $this->assertSame('WAF-THREAT-SCORE-UNAVAILABLE', $verdict->ruleId);

            // Attempted mutation must fail closed without overwriting corrupt bytes on disk
            $writeRes = ThreatScoreTracker::record_event($peerIp, 'probe_404', 10.0);
            $this->assertFalse($writeRes['persisted'] ?? true);
            $this->assertSame($expectedReason, $writeRes['reason'] ?? null);
            $this->assertSame($corruptBytes, (string) file_get_contents($shardPath));
        }

        wp_delete_file($shardPath);
        ThreatScoreTracker::reset_ip($targetIp);
        ThreatScoreTracker::reset_ip($peerIp);

        // 6. CompiledStackManifest::load(false) must reflect modified same-path disk contents & deletions without stale cache
        $compiled = CompiledStackManifest::compile();
        $this->assertTrue($compiled['success'] ?? false);
        $cachedLoad = CompiledStackManifest::load();
        $this->assertNotEmpty($cachedLoad);

        $manifestPath = CompiledStackManifest::get_manifest_path();
        $modifiedData = $cachedLoad;
        $modifiedData['plugin_version'] = '0.0.1-disk-modified';
        $modifiedPhp = "<?php\nreturn " . var_export($modifiedData, true) . ";\n";
        file_put_contents($manifestPath, $modifiedPhp);
        $secretKey = \WebCareProScanner\Security\SecretVault::get_key();
        update_option(CompiledStackManifest::OPTION_MANIFEST_HMAC, hash_hmac('sha256', $modifiedPhp, $secretKey), false);

        $liveReload = CompiledStackManifest::load(false);
        $this->assertSame('0.0.1-disk-modified', $liveReload['plugin_version'] ?? null, 'Diagnostic load(false) must read updated manifest contents at the same path.');

        wp_delete_file($manifestPath);
        $this->assertSame([], CompiledStackManifest::load(false), 'Diagnostic read-only load(false) must re-inspect disk instead of returning stale static cache.');
    }

    public function testThreatScoreShardStorageBoundsEntriesAndBytesWithDeterministicEviction(): void {
        // Generate IPs guaranteed to share the same 2-hex shard prefix as target IP
        $targetIp = '198.51.100.230';
        $shardPrefix = substr(md5($targetIp), 0, 2);
        $rfShard = new \ReflectionMethod(ThreatScoreTracker::class, 'get_shard_file_path');
        $rfShard->setAccessible(true);
        $shardPath = (string) $rfShard->invoke(null, $targetIp);

        // Find 300 distinct synthetic IPs in this shard + 1 high-risk IP
        $sameShardIps = [];
        for ($n = 1; count($sameShardIps) < 305 && $n < 500000; $n++) {
            $cand = '10.' . (($n >> 16) & 255) . '.' . (($n >> 8) & 255) . '.' . ($n & 255);
            if (substr(md5($cand), 0, 2) === $shardPrefix) {
                $sameShardIps[] = $cand;
            }
        }
        $this->assertGreaterThan(ThreatScoreTracker::MAX_SHARD_ENTRIES, count($sameShardIps));

        $now = time();
        $bloatedShard = [];
        foreach (array_slice($sameShardIps, 0, 300) as $idx => $sIp) {
            $ek = substr(md5($sIp), 0, 16);
            $bloatedShard[$ek] = [
                'score'       => 5.0 + ($idx % 10),
                'time'        => $now - 300 + $idx,
                'last_event'  => 'probe_404',
                'event_count' => 1,
            ];
        }
        // Add an expired entry and a high-risk active entry in the same shard
        $expiredKey = substr(md5($sameShardIps[301]), 0, 16);
        $bloatedShard[$expiredKey] = [
            'score'       => 90.0,
            'time'        => $now - 10800,
            'last_event'  => 'honeypot',
            'event_count' => 5,
        ];
        $highRiskIp  = $sameShardIps[302];
        $highRiskKey = substr(md5($highRiskIp), 0, 16);
        $bloatedShard[$highRiskKey] = [
            'score'       => 88.0,
            'time'        => $now - 5,
            'last_event'  => 'honeypot',
            'event_count' => 4,
        ];

        $dir = dirname($shardPath);
        if (!is_dir($dir)) {
            mkdir($dir, 0750, true);
        }
        file_put_contents($shardPath, "<?php exit; ?>\n" . json_encode($bloatedShard));

        // Recording a new event prunes expired rows and caps count <= MAX_SHARD_ENTRIES
        $res = ThreatScoreTracker::record_event($targetIp, 'honeypot', 20.0);
        $this->assertTrue($res['persisted'] ?? false);

        $rawAfter = (string) file_get_contents($shardPath);
        $this->assertStringStartsWith("<?php exit; ?>\n", $rawAfter);
        $jsonAfter = substr($rawAfter, 15);
        $decodedAfter = json_decode($jsonAfter, true);

        $this->assertIsArray($decodedAfter);
        $this->assertLessThanOrEqual(ThreatScoreTracker::MAX_SHARD_ENTRIES, count($decodedAfter));
        $this->assertLessThanOrEqual(ThreatScoreTracker::MAX_SHARD_BYTES, strlen($jsonAfter));
        $this->assertArrayNotHasKey($expiredKey, $decodedAfter, 'Expired shard entries must be pruned.');
        $this->assertArrayHasKey($highRiskKey, $decodedAfter, 'Active high-risk IP must survive bounded eviction.');
        $this->assertArrayHasKey(substr(md5($targetIp), 0, 16), $decodedAfter, 'Newly recorded IP must remain persisted.');

        // Byte-size ceiling test: oversized shard entries compact down <= MAX_SHARD_BYTES
        $byteBloated = [];
        foreach (array_slice($sameShardIps, 0, 200) as $idx => $sIp) {
            $ek = substr(md5($sIp), 0, 16);
            $byteBloated[$ek] = [
                'score'       => 10.0,
                'time'        => $now - 10,
                'last_event'  => str_repeat('x', 500),
                'event_count' => 1,
            ];
        }
        $this->assertGreaterThan(ThreatScoreTracker::MAX_SHARD_BYTES, strlen((string) json_encode($byteBloated)));
        file_put_contents($shardPath, "<?php exit; ?>\n" . json_encode($byteBloated));

        $compactRes = ThreatScoreTracker::record_event($targetIp, 'honeypot', 15.0);
        $this->assertTrue($compactRes['persisted'] ?? false);
        $jsonCompacted = substr((string) file_get_contents($shardPath), 15);
        $this->assertLessThanOrEqual(ThreatScoreTracker::MAX_SHARD_BYTES, strlen($jsonCompacted));

        ThreatScoreTracker::reset_ip($targetIp);
    }

    public function testNumericHexShardKeyRoundTripsCleanlyAndEditorPreflightMatchesEvaluator(): void {
        // 1. 198.51.5.81 hashes to all-digit 16-hex key '4924359755460825' (PHP coerces JSON key to int)
        $numericIp = '198.51.5.81';
        $this->assertSame('4924359755460825', substr(md5($numericIp), 0, 16));

        $peerIp = '';
        for ($n = 1; $n < 50000; $n++) {
            $cand = '10.' . (($n >> 16) & 255) . '.' . (($n >> 8) & 255) . '.' . ($n & 255);
            if (substr(md5($cand), 0, 2) === '49') {
                $peerIp = $cand;
                break;
            }
        }
        $this->assertNotSame('', $peerIp);

        ThreatScoreTracker::reset_ip($numericIp);
        ThreatScoreTracker::reset_ip($peerIp);

        $first = ThreatScoreTracker::record_event($numericIp, 'honeypot', 25.0);
        $this->assertTrue($first['persisted'] ?? false, 'All-digit 16-hex shard key must persist cleanly.');

        $readBack = ThreatScoreTracker::get_ip_state_with_status($numericIp);
        $this->assertTrue($readBack['available'], 'All-digit 16-hex JSON key must NOT be misclassified as shard_corrupt_structure.');
        $this->assertSame('shard', $readBack['reason']);
        $this->assertSame(25.0, ThreatScoreTracker::get_current_score($numericIp));

        // Second write in the same shard ('49') must read the numeric key cleanly and preserve both IPs
        $second = ThreatScoreTracker::record_event($peerIp, 'probe_404', 15.0);
        $this->assertTrue($second['persisted'] ?? false);
        $this->assertSame(25.0, ThreatScoreTracker::get_current_score($numericIp));
        $this->assertSame(15.0, ThreatScoreTracker::get_current_score($peerIp));

        // 2. Preflight inspect_client_threat_decision() exempts authenticated editors/builders identically to evaluate_client_verdict()
        ThreatScoreTracker::record_event($numericIp, 'honeypot', 25.0); // Total >= 40 (PoW challenge threshold)
        $editorUser = new \WP_User(99, 'editor_builder');
        $editorUser->roles   = ['editor'];
        $editorUser->allcaps = ['unfiltered_html' => true, 'edit_posts' => true];
        $GLOBALS['wp_mock_users'][99]     = $editorUser;
        $GLOBALS['wp_mock_current_user'] = $editorUser;
        unset($GLOBALS['wp_mock_current_user_can']);
        $_SERVER['REQUEST_METHOD']       = 'POST';
        $_SERVER['REQUEST_URI']          = '/wp-json/wp/v2/posts/1';
        $_SERVER['HTTP_X_WP_NONCE']      = wp_create_nonce('wp_rest');
        SettingsManager::save_settings(['waf_allow_page_builders' => true, 'caf_threat_score_enabled' => true]);
        SettingsManager::reset_settings_cache();
        FirewallEngine::is_authenticated_editor_or_builder(true);

        try {
            $ctx = new RequestContext(ip: $numericIp, method: 'POST', uri: '/wp-json/wp/v2/posts/1');
            $this->assertNull(ThreatScoreTracker::evaluate_client_verdict($ctx, SettingsManager::get_settings()));

            $preflight = ThreatScoreTracker::inspect_client_threat_decision($numericIp, '/wp-json/wp/v2/posts/1', 'Mozilla/5.0');
            $this->assertSame('allow', $preflight['action'], 'Authenticated editor/builder must be exempted in preflight identically to runtime evaluator.');
        } finally {
            $GLOBALS['wp_mock_current_user'] = null;
            $GLOBALS['wp_mock_current_user_can'] = false;
            unset($GLOBALS['wp_mock_users'][99]);
            FirewallEngine::is_authenticated_editor_or_builder(true);
            ThreatScoreTracker::reset_ip($numericIp);
            ThreatScoreTracker::reset_ip($peerIp);
        }
    }
}
