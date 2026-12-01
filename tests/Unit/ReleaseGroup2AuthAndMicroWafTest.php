<?php
declare(strict_types=1);

namespace {
    if (!function_exists('is_404')) {
        function is_404(): bool {
            return !empty($GLOBALS['wp_mock_is_404']);
        }
    }
}

namespace WebCareProScanner\Tests\Unit {

use PHPUnit\Framework\TestCase;
use WebCareProScanner\Auth\LoginHardening;
use WebCareProScanner\Auth\TwoFactorAuth;
use WebCareProScanner\Firewall\AdaptiveRateLimiter;
use WebCareProScanner\Firewall\BotReconDefense;
use WebCareProScanner\Firewall\CAF\ThreatScoreTracker;
use WebCareProScanner\Firewall\Core\ClientIpResolver;
use WebCareProScanner\Firewall\Core\CommerceVelocityGuard;
use WebCareProScanner\Firewall\FirewallEngine;
use WebCareProScanner\Firewall\MicroWafCompiler;
use WebCareProScanner\System\SettingsManager;

class ReleaseGroup2AuthAndMicroWafTest extends TestCase {

    protected function setUp(): void {
        parent::setUp();
        if (function_exists('webcare_purge_test_storage')) {
            webcare_purge_test_storage();
        }
        $GLOBALS['wp_mock_options'] = [];
        ClientIpResolver::reset_cache();
        $_SERVER = ['HTTP_HOST' => 'example.com', 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/'];
        $_COOKIE = [];
    }

    public function test_asymmetric_or_commit_bypass_tokens_bind_ip_single_use_and_never_leak_signing_secret(): void {
        MicroWafCompiler::compile();
        $compiled = (string) file_get_contents(MicroWafCompiler::get_compiled_file_path());

        // Compiled preload must never hold the private signing key or raw HMAC bypass secret
        $sk_stored = (string) get_option('webcareproscan_micro_waf_bypass_sk', '');
        $this->assertNotEmpty($sk_stored);
        $this->assertStringNotContainsString($sk_stored, $compiled);
        $this->assertStringContainsString('application/x-www-form-urlencoded', $compiled);

        $minted = MicroWafCompiler::generate_ephemeral_bypass_url('203.0.113.45', 900);
        $this->assertTrue($minted['success'] ?? false);
        $token = (string) ($minted['signed_token'] ?? '');
        $this->assertCount(5, explode('.', $token));
        $this->assertStringNotContainsString('pending_key', $token);

        // Wrong IP fails; valid IP verifies cleanly; single-use consume blocks replay
        $this->assertFalse(FirewallEngine::verify_waf_bypass_token($token, '198.51.100.99', 900, true));
        $this->assertTrue(FirewallEngine::verify_waf_bypass_token($token, '203.0.113.45', 900, true));
        $this->assertFalse(FirewallEngine::verify_waf_bypass_token($token, '203.0.113.45', 900, true));
    }

    public function test_is_storage_outside_docroot_validates_against_server_document_root(): void {
        $origDocRoot = $_SERVER['DOCUMENT_ROOT'] ?? null;
        try {
            $parentDir = wp_normalize_path(dirname(rtrim((string) ABSPATH, '/\\')));
            $_SERVER['DOCUMENT_ROOT'] = $parentDir;
            $insideParent = $parentDir . '/webcare-waf';
            $this->assertFalse(MicroWafCompiler::is_storage_outside_docroot($insideParent));

            $_SERVER['DOCUMENT_ROOT'] = wp_normalize_path((string) ABSPATH);
            $outside = wp_normalize_path(dirname($parentDir)) . '/external-private-waf';
            $this->assertTrue(MicroWafCompiler::is_storage_outside_docroot($outside));
        } finally {
            if ($origDocRoot === null) {
                unset($_SERVER['DOCUMENT_ROOT']);
            } else {
                $_SERVER['DOCUMENT_ROOT'] = $origDocRoot;
            }
        }
    }

    public function test_dual_axis_ipv6_bucket_and_isolated_128_protection(): void {
        $this->assertSame('198.51.100.25', ClientIpResolver::get_bucket_ip('198.51.100.25'));
        $this->assertSame('2001:db8:abcd:12::/64', ClientIpResolver::get_bucket_ip('2001:db8:abcd:0012:0001::99'));
        $this->assertSame('2001:db8:abcd:12::/64', ClientIpResolver::get_bucket_ip('2001:db8:abcd:0012:ffff::77'));

        // A legitimate user behind the same /64 starts with individual score 0
        $innocentIp = '2001:db8:1111:2222::500';
        ThreatScoreTracker::record_event('2001:db8:1111:2222::101', 'probe_404', 4.0);
        ThreatScoreTracker::record_event('2001:db8:1111:2222::102', 'probe_404', 4.0);
        $status = ThreatScoreTracker::get_current_score_with_status($innocentIp);
        $this->assertSame(0.0, (float) ($status['score'] ?? -1.0));
    }

    public function test_atomic_pow_replay_and_synthetic_tool_404_immunity_removal(): void {
        $ip = '198.51.100.120';
        $ua = 'Mozilla/5.0 TestBrowser';
        $ch = BotReconDefense::generate_challenge($ip, $ua);

        // Solve compact difficulty-4 SHA-256 PoW nonce
        $nonce = 0;
        $targetPrefix = str_repeat('0', BotReconDefense::POW_DIFFICULTY);
        while (!str_starts_with(hash('sha256', $ch . ':' . $nonce), $targetPrefix) && $nonce < 500000) {
            $nonce++;
        }
        $this->assertTrue(str_starts_with(hash('sha256', $ch . ':' . $nonce), $targetPrefix));

        // First solve succeeds; immediate replay of exact same solution MUST fail atomically
        $this->assertTrue(BotReconDefense::verify_pow_solution($ch, (string) $nonce, $ip, $ua));
        $this->assertFalse(BotReconDefense::verify_pow_solution($ch, (string) $nonce, $ip, $ua));

        // Spoofed Chrome-Lighthouse UA probing /.env 404s MUST NOT receive blanket immunity
        $GLOBALS['wp_mock_is_404'] = true;
        $GLOBALS['wp_mock_options']['webcareproscan_settings'] = [
            'waf_enabled'              => true,
            'waf_mode'                 => 'learning',
            'waf_block_404_scanners'   => true,
            'waf_404_threshold'        => 3,
            'waf_404_window_seconds'   => 60,
            'waf_404_lockout_duration' => 15,
        ];
        SettingsManager::reset_settings_cache();
        $_SERVER['REMOTE_ADDR']     = '198.51.100.211';
        $_SERVER['HTTP_USER_AGENT'] = 'Chrome-Lighthouse';
        $_SERVER['REQUEST_URI']     = '/.env';
        ClientIpResolver::reset_cache();

        try {
            for ($i = 0; $i < 2; $i++) {
                CommerceVelocityGuard::track_404_request();
            }
            $lock = get_transient('webcareproscan_404_lock_' . md5('198.51.100.211'));
            $this->assertIsArray($lock);
            $this->assertSame('198.51.100.211', $lock['ip'] ?? null);
        } finally {
            unset($GLOBALS['wp_mock_is_404']);
        }
    }

    public function test_login_lockout_priority_5_and_2fa_cookie_app_password_scoping(): void {
        // Priority 5 is registered BEFORE WordPress Core priority 20
        $srcLogin = (string) file_get_contents(dirname(__DIR__, 2) . '/includes/Auth/LoginHardening.php');
        $this->assertStringContainsString("add_filter('authenticate', [__CLASS__, 'check_ip_lockout'], 5, 3);", $srcLogin);

        // Per-IP transient lockout works & unlock clears it cleanly
        $GLOBALS['wp_mock_options']['webcareproscan_settings'] = [
            'waf_enabled'              => true,
            'login_hardening_enabled'  => true,
        ];
        SettingsManager::reset_settings_cache();
        $_SERVER['REMOTE_ADDR'] = '198.51.100.222';
        ClientIpResolver::reset_cache();

        set_transient(LoginHardening::TRANSIENT_LOCKOUT_PREFIX . md5('198.51.100.222'), [
            'ip'         => '198.51.100.222',
            'expires_at' => time() + 600,
        ], 600);
        $lockedRes = LoginHardening::check_ip_lockout(null, 'admin', 'pw');
        $this->assertInstanceOf(\WP_Error::class, $lockedRes);
        $this->assertSame('webcareproscan_ip_locked', $lockedRes->get_error_code());

        LoginHardening::unlock_ip('198.51.100.222');
        $unlockedRes = LoginHardening::check_ip_lockout(null, 'admin', 'pw');
        $this->assertNull($unlockedRes);

        // TwoFactorAuth URL redirect uses HttpOnly transaction cookie (never ?pending_key= query string)
        $src2fa = (string) file_get_contents(dirname(__DIR__, 2) . '/includes/Auth/TwoFactorAuth.php');
        $this->assertStringNotContainsString("'pending_key' => \$pending_key", $src2fa);
        $this->assertStringContainsString('COOKIE_PENDING_TX', $src2fa);

        // Cookie-authenticated REST request WITHOUT wp_authenticate_application_password MUST NOT bypass 2FA
        $user = new \WP_User(99, 'editor99');
        $this->assertFalse(TwoFactorAuth::is_verified_application_password_rest_auth($user));

        // REST discovery registers CrawlerController
        $srcRouter = (string) file_get_contents(dirname(__DIR__, 2) . '/includes/Api/RestRouter.php');
        $this->assertStringContainsString('Controllers\CrawlerController::register(self::NAMESPACE, $permission);', $srcRouter);
    }

    public function test_compile_fails_closed_when_storage_resolves_inside_document_root(): void {
        $origDocRoot = $_SERVER['DOCUMENT_ROOT'] ?? null;
        try {
            // Make DOCUMENT_ROOT enclose dirname(ABSPATH) so even sibling fallback resolves inside public docroot
            $parentDir = wp_normalize_path(dirname(rtrim((string) ABSPATH, '/\\')));
            $_SERVER['DOCUMENT_ROOT'] = $parentDir;

            $dir = MicroWafCompiler::get_compiled_dir();
            $this->assertFalse(MicroWafCompiler::is_storage_outside_docroot($dir));

            $res = MicroWafCompiler::compile();
            $this->assertFalse($res['success'] ?? true, 'Micro-WAF compilation MUST fail when storage resolves inside DOCUMENT_ROOT.');
            $this->assertSame('storage_inside_docroot', $res['code'] ?? null);
        } finally {
            if ($origDocRoot === null) {
                unset($_SERVER['DOCUMENT_ROOT']);
            } else {
                $_SERVER['DOCUMENT_ROOT'] = $origDocRoot;
            }
        }
    }

    public function test_atomic_auth_counters_lock_under_contention_and_enforce_2fa_bounds(): void {
        // 1. Simulated contention on 'login_spray_users' fails closed (triggers PoW) rather than undercounting
        AdaptiveRateLimiter::$simulate_storage_failure_bucket_in_tests = 'login_spray_users';
        try {
            $_SERVER['REMOTE_ADDR'] = '198.51.100.223';
            ClientIpResolver::reset_cache();
            $spray = LoginHardening::record_spray_correlation('198.51.100.223', 'admin', ['login_max_retries' => 5]);
            $this->assertTrue($spray['ip_pow'], 'Unavailable atomic spray storage must fail closed to PoW challenge.');
        } finally {
            AdaptiveRateLimiter::$simulate_storage_failure_bucket_in_tests = null;
        }

        // 2. Atomic pending 2FA challenge creation increments cleanly & fails closed at cap (>5) and under storage failure
        $user = new \WP_User(808, 'twofa_atomic');
        $user->roles = ['administrator'];
        $GLOBALS['wp_mock_users'][808] = $user;
        update_user_meta(808, TwoFactorAuth::META_ENABLED, 1);
        $_SERVER['REMOTE_ADDR'] = '198.51.100.224';
        ClientIpResolver::reset_cache();

        for ($i = 1; $i <= 5; $i++) {
            $slot = AdaptiveRateLimiter::increment_counter_atomic('2fa_pending_cnt', '808|198.51.100.224', 300, 1);
            $this->assertSame($i, $slot);
        }
        $over = TwoFactorAuth::filter_authenticate($user, 'twofa_atomic', 'pw');
        $this->assertInstanceOf(\WP_Error::class, $over);
        $this->assertSame('webcareproscan_2fa_rate_limited', $over->get_error_code());

        AdaptiveRateLimiter::$simulate_storage_failure_bucket_in_tests = '2fa_pending_cnt';
        try {
            $failClosed = TwoFactorAuth::filter_authenticate($user, 'twofa_atomic', 'pw');
            $this->assertInstanceOf(\WP_Error::class, $failClosed);
            $this->assertSame('webcareproscan_2fa_rate_limited', $failClosed->get_error_code());
        } finally {
            AdaptiveRateLimiter::$simulate_storage_failure_bucket_in_tests = null;
        }
    }
}
}
