<?php
declare(strict_types=1);

namespace WebCareProScanner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WebCareProScanner\Contracts\RequestContext;
use WebCareProScanner\Contracts\RouteClass;
use WebCareProScanner\Firewall\BotReconDefense;
use WebCareProScanner\Firewall\Core\BlocklistRepository;
use WebCareProScanner\Firewall\Core\ExploitSignatureEngine;
use WebCareProScanner\Firewall\Evaluators\ProtocolAndBotEvaluator;
use WebCareProScanner\Firewall\FirewallEngine;
use WebCareProScanner\Firewall\FormSpamProtectionEngine;
use WebCareProScanner\System\SettingsManager;

final class ReleaseGroup3FormAndFpTest extends TestCase {

    protected function setUp(): void {
        parent::setUp();
        if (function_exists('webcare_purge_test_storage')) {
            webcare_purge_test_storage();
        }
        $GLOBALS['wp_mock_options']    = [];
        $GLOBALS['wp_mock_transients'] = [];
        $GLOBALS['wp_mock_filters']    = [];
        $GLOBALS['wp_mock_actions']    = [];
        $_POST   = [];
        $_GET    = [];
        $_COOKIE = [];
        $_SERVER['REMOTE_ADDR']     = '198.51.100.40';
        $_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/125.0.0.0 Safari/537.36';
        $_SERVER['REQUEST_METHOD']  = 'POST';
        FirewallEngine::reset_client_ip_cache();
        SettingsManager::reset_settings_cache();
    }

    protected function tearDown(): void {
        $_POST   = [];
        $_GET    = [];
        $_COOKIE = [];
        unset($_SERVER['HTTPS']);
        FirewallEngine::reset_client_ip_cache();
        SettingsManager::reset_settings_cache();
        parent::tearDown();
    }

    private function signFormToken(int $issued_at, bool $lazy = false): string {
        $rm = new \ReflectionMethod(FormSpamProtectionEngine::class, 'get_time_gate_hmac_key');
        $rm->setAccessible(true);
        $key = (string) $rm->invoke(null);

        $payload = $issued_at . '|' . bin2hex(random_bytes(8));
        if ($lazy) {
            $payload .= '|lazy';
        }
        $b64 = rtrim(strtr(base64_encode($payload), '+/', '-_'), '=');
        $sig = hash_hmac('sha256', $payload, $key);
        return 'wctg1.' . $b64 . '.' . $sig;
    }

    private function issuePowCookieForClient(string $ip, string $ua): void {
        BotReconDefense::issue_clearance_cookie($ip, $ua);
    }

    private function configureFormArmor(array $overrides = []): void {
        update_option(SettingsManager::OPTION_KEY, array_merge(SettingsManager::get_defaults(), [
            'form_spam_protection_enabled' => true,
            'form_block_headless_browsers' => true,
            'form_honeypot_enabled'        => true,
            'form_speed_gate_enabled'      => true,
            'form_min_interaction_seconds' => 1,
            'form_flood_limit_enabled'     => false,
            'form_content_filtering'       => true,
            'form_max_urls_allowed'        => 2,
        ], $overrides));
        SettingsManager::reset_settings_cache();
    }

    public function testCf7HookUsesWpcf7SpamFilterWithoutTypeError(): void {
        $this->configureFormArmor();
        FormSpamProtectionEngine::init();

        $spam_logs = [];
        $submission = new class ($spam_logs) {
            public array $logs;
            public function __construct(array &$logs) {
                $this->logs =& $logs;
            }
            public function get_posted_data(): array {
                return ['your-name' => 'Alex', 'your-message' => 'Hello support'];
            }
            public function add_spam_log(array $entry): void {
                $this->logs[] = $entry;
            }
        };

        // Missing token must flag as spam cleanly (no WPCF7_Validation::invalidate call)
        $is_spam = FormSpamProtectionEngine::validate_cf7_form(false, $submission);
        $this->assertTrue($is_spam);
        $this->assertNotEmpty($spam_logs);

        // Fresh valid single-use token passes once, then replay is flagged as spam
        $valid_token = $this->signFormToken(time() - 5, true);
        $_POST['webcare_time_gate'] = $valid_token;

        $this->assertFalse(FormSpamProtectionEngine::validate_cf7_form(false, $submission));
        $this->assertTrue(FormSpamProtectionEngine::validate_cf7_form(false, $submission));

        // Already-flagged spam passes through true without overwriting
        $this->assertTrue(FormSpamProtectionEngine::validate_cf7_form(true, $submission));
    }

    public function testSingleUseTokenRejectsReplayAndBoundsExpiryTo48hAnd1h(): void {
        $this->configureFormArmor();

        // Lazy endpoint payload minting
        $minted = FormSpamProtectionEngine::mint_lazy_token_payload();
        $this->assertIsArray($minted);
        $this->assertStringStartsWith('wctg1.', (string) $minted['token']);
        $this->assertSame(3600, $minted['ttl']);

        // First use succeeds; second identical submission is rejected as replay
        $lazy_token = $this->signFormToken(time() - 10, true);
        $this->assertTrue(FormSpamProtectionEngine::evaluate_submission([
            'webcare_time_gate' => $lazy_token,
        ], 'WPForms'));

        $replay = FormSpamProtectionEngine::evaluate_submission([
            'webcare_time_gate' => $lazy_token,
        ], 'WPForms');
        $this->assertInstanceOf(\WP_Error::class, $replay);
        $this->assertSame('webcare_spam_replay_token', $replay->get_error_code());

        // Lazy token older than 1 hour (3700s) must expire strictly
        $expired_lazy = $this->signFormToken(time() - 3700, true);
        $lazy_res = FormSpamProtectionEngine::evaluate_submission([
            'webcare_time_gate' => $expired_lazy,
        ], 'Elementor Pro Forms');
        $this->assertInstanceOf(\WP_Error::class, $lazy_res);
        $this->assertSame('webcare_spam_stale_token', $lazy_res->get_error_code());

        // SSR fallback older than 48h (e.g. 3 days) must expire EVEN with telemetry present
        $expired_ssr = $this->signFormToken(time() - 259200, false);
        $telemetry = base64_encode((string) json_encode([
            'webdriver' => false,
            'entropy'   => 12,
            'delta'     => 10,
        ]));
        $ssr_res = FormSpamProtectionEngine::evaluate_submission([
            'webcare_time_gate'       => $expired_ssr,
            'webcare_human_telemetry' => $telemetry,
        ], 'WordPress Comments / Reviews');
        $this->assertInstanceOf(\WP_Error::class, $ssr_res);
        $this->assertSame('webcare_spam_stale_token', $ssr_res->get_error_code());
    }

    public function testMissingTokenEnforcedAcrossAllProvidersWithPowClearanceFallback(): void {
        $this->configureFormArmor();

        $providers = [
            'Elementor Pro Forms',
            'Contact Form 7',
            'WPForms',
            'Fluent Forms',
            'Gravity Forms',
            'Formidable Forms',
            'Ninja Forms',
            'WordPress Comments / Reviews',
            'WordPress Registration',
            'WooCommerce Registration',
        ];

        foreach ($providers as $provider) {
            $res = FormSpamProtectionEngine::evaluate_submission([
                'message' => 'Test message without security token',
            ], $provider);
            $this->assertInstanceOf(\WP_Error::class, $res, "Missing time gate must fail for {$provider}");
            $this->assertSame('webcare_spam_missing_gate', $res->get_error_code());
        }

        // Accessibility / no-JS fallback: verified WebCrypto PoW clearance cookie lets human submit
        $this->issuePowCookieForClient($_SERVER['REMOTE_ADDR'], $_SERVER['HTTP_USER_AGENT']);
        foreach ($providers as $provider) {
            $allowed = FormSpamProtectionEngine::evaluate_submission([
                'message' => 'No-JS user after solving Proof-of-Work',
            ], $provider);
            $this->assertTrue($allowed, "PoW clearance fallback must allow {$provider}");
        }
    }

    public function testMidnightUtcHoneypotAcceptsTodayAndYesterdayFields(): void {
        $this->configureFormArmor();

        $today_hp     = FormSpamProtectionEngine::get_honeypot_field_name(0);
        $yesterday_hp = FormSpamProtectionEngine::get_honeypot_field_name(-86400);
        $all_hps      = FormSpamProtectionEngine::get_honeypot_field_names();

        $this->assertContains($today_hp, $all_hps);
        $this->assertContains($yesterday_hp, $all_hps);

        // Filling yesterday's cached decoy must still be caught after UTC midnight
        $res = FormSpamProtectionEngine::evaluate_submission([
            $yesterday_hp       => 'bot-filled-decoy',
            'webcare_time_gate' => $this->signFormToken(time() - 5, false),
        ], 'Contact Form 7');
        $this->assertInstanceOf(\WP_Error::class, $res);
        $this->assertSame('webcare_spam_honeypot', $res->get_error_code());
    }

    public function testAtomicFormFloodLimitingAndIpv6PrefixCap(): void {
        $this->configureFormArmor([
            'form_speed_gate_enabled'     => false,
            'form_flood_limit_enabled'    => true,
            'form_max_submits_per_window' => 3,
            'form_flood_window_minutes'   => 5,
        ]);

        $_SERVER['REMOTE_ADDR'] = '198.51.100.77';
        FirewallEngine::reset_client_ip_cache();

        for ($i = 1; $i <= 3; $i++) {
            $this->assertTrue(FormSpamProtectionEngine::evaluate_submission(['msg' => "ok {$i}"], 'WPForms'));
        }
        $blocked = FormSpamProtectionEngine::evaluate_submission(['msg' => 'flood 4'], 'WPForms');
        $this->assertInstanceOf(\WP_Error::class, $blocked);
        $this->assertSame('webcare_spam_flood_limited', $blocked->get_error_code());

        // IPv6 SLAAC rotation across distinct ::host suffixes hits /64 aggregate limit (max(3*3, 20) = 20)
        for ($i = 1; $i <= 20; $i++) {
            $_SERVER['REMOTE_ADDR'] = sprintf('2001:db8:abcd:1234::%x', $i);
            FirewallEngine::reset_client_ip_cache();
            $this->assertTrue(FormSpamProtectionEngine::evaluate_submission(['msg' => "v6 {$i}"], 'WPForms'));
        }
        $_SERVER['REMOTE_ADDR'] = '2001:db8:abcd:1234::999';
        FirewallEngine::reset_client_ip_cache();
        $v6_blocked = FormSpamProtectionEngine::evaluate_submission(['msg' => 'v6 21'], 'WPForms');
        $this->assertInstanceOf(\WP_Error::class, $v6_blocked);
        $this->assertSame('webcare_spam_flood_limited', $v6_blocked->get_error_code());
    }

    public function testMultiSignalContentFilteringAllowsBenignHumanSingleTermWithoutBanning(): void {
        $this->configureFormArmor();
        $ip = '198.51.100.91';
        $_SERVER['REMOTE_ADDR'] = $ip;
        FirewallEngine::reset_client_ip_cache();

        $human_telemetry = base64_encode((string) json_encode([
            'webdriver' => false,
            'entropy'   => 6,
            'delta'     => 8,
        ]));

        // Single weak keyword + human telemetry + 0 URLs => allowed cleanly (no FP, no IP ban)
        $benign = FormSpamProtectionEngine::evaluate_submission([
            'webcare_time_gate'       => $this->signFormToken(time() - 8, true),
            'webcare_human_telemetry' => $human_telemetry,
            'message'                 => 'Can you quote us on an SEO backlinks package for Q1?',
        ], 'Elementor Pro Forms');
        $this->assertTrue($benign);
        $this->assertFalse(BlocklistRepository::is_ip_blocked($ip));

        // Single keyword + URL => rejected as spam, still NEVER IP-banned on content filter
        $with_link = FormSpamProtectionEngine::evaluate_submission([
            'webcare_time_gate'       => $this->signFormToken(time() - 8, true),
            'webcare_human_telemetry' => $human_telemetry,
            'message'                 => 'Check this SEO backlinks package at https://spam.example/offer',
        ], 'Elementor Pro Forms');
        $this->assertInstanceOf(\WP_Error::class, $with_link);
        $this->assertSame('webcare_spam_keyword', $with_link->get_error_code());
        $this->assertFalse(BlocklistRepository::is_ip_blocked($ip));

        // 2+ distinct spam dictionary hits even with telemetry => blocked cleanly
        $multi_hit = FormSpamProtectionEngine::evaluate_submission([
            'webcare_time_gate'       => $this->signFormToken(time() - 8, true),
            'webcare_human_telemetry' => $human_telemetry,
            'message'                 => 'Buy viagra and bitcoin investment signals today',
        ], 'WPForms');
        $this->assertInstanceOf(\WP_Error::class, $multi_hit);
        $this->assertSame('webcare_spam_keyword', $multi_hit->get_error_code());
    }

    public function testInlineArmorScriptExposesAccessibleEntropyAndLazyRefresh(): void {
        $rm = new \ReflectionMethod(FormSpamProtectionEngine::class, 'get_inline_armor_script');
        $rm->setAccessible(true);
        $js = (string) $rm->invoke(null, [
            'hpName'  => 'webcare_hp_test1234',
            'token'   => 'wctg1.abc.def',
            'gate'    => true,
            'restUrl' => 'https://example.test/wp-json/webcare-pro-security/v1/form-token',
            'ajaxUrl' => 'https://example.test/wp-admin/admin-ajax.php?action=webcare_form_token',
        ]);

        foreach (['"focus"', '"input"', '"change"', '"pointerdown"', 'refreshLazyToken', 'wpcf7mailsent', 'wpformsAjaxSubmitSuccess'] as $expected) {
            $this->assertStringContainsString($expected, $js);
        }
    }

    public function testClientHintDesktopModeToggleAvoidsFalsePositives(): void {
        $_SERVER['HTTPS'] = 'on';

        // Android Chrome "Desktop site" mode keeps ?1 mobile hint with Linux desktop Chrome UA
        $android_desktop = BotReconDefense::check_client_hint_consistency(
            'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36',
            ['Sec-CH-UA-Mobile' => '?1', 'Sec-CH-UA-Platform' => '"Linux"']
        );
        $this->assertNull($android_desktop);

        // iPadOS Safari "Request Desktop Website"
        $ipados_desktop = BotReconDefense::check_client_hint_consistency(
            'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15',
            ['Sec-CH-UA-Mobile' => '?1']
        );
        $this->assertNull($ipados_desktop);

        // Unusual desktop Windows UA + ?1 downgrades to low severity
        $weird_windows = BotReconDefense::check_client_hint_consistency(
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/125.0.0.0 Safari/537.36',
            ['Sec-CH-UA-Mobile' => '?1']
        );
        $this->assertIsArray($weird_windows);
        $this->assertSame('low', $weird_windows['severity']);
    }

    public function testSmilSvgAnimationRejectsUploadWithoutBanningCgnatIp(): void {
        $tmp = tempnam(sys_get_temp_dir(), 'wcpsvg');
        $this->assertIsString($tmp);
        file_put_contents($tmp, '<svg xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10"><animate attributeName="x" from="0" to="10" dur="1s"/></rect></svg>');

        try {
            $ip = '198.51.100.88';
            $_SERVER['REMOTE_ADDR'] = $ip;
            FirewallEngine::reset_client_ip_cache();

            $res = ExploitSignatureEngine::inspect_uploaded_file([
                'name'     => 'spinner.svg',
                'tmp_name' => $tmp,
                'size'     => filesize($tmp),
                'type'     => 'image/svg+xml',
            ]);

            $this->assertNotEmpty($res['error']);
            $this->assertFalse(BlocklistRepository::is_ip_blocked($ip), 'SMIL SVG export tag must not instant-ban visitor IP');
        } finally {
            @unlink($tmp);
        }
    }

    public function testWpRegistrationAndRestTokenMinting(): void {
        $this->configureFormArmor();

        $wp_errors = new \WP_Error();
        $res = FormSpamProtectionEngine::validate_wp_registration($wp_errors, 'botuser', 'bot@example.test');
        $this->assertInstanceOf(\WP_Error::class, $res);
        $this->assertContains('webcare_spam_reg', $res->get_error_codes());

        $_POST['webcare_time_gate'] = $this->signFormToken(time() - 5, true);
        $clean_errors = new \WP_Error();
        $ok = FormSpamProtectionEngine::validate_wp_registration($clean_errors, 'humanuser', 'human@example.test');
        $this->assertEmpty($ok->get_error_codes());

        $rest_resp = FormSpamProtectionEngine::rest_mint_form_token();
        if ($rest_resp instanceof \WP_REST_Response) {
            $data = $rest_resp->get_data();
            $this->assertStringStartsWith('wctg1.', (string) ($data['token'] ?? ''));
            $headers = $rest_resp->get_headers();
            $this->assertStringContainsString('no-store', (string) ($headers['Cache-Control'] ?? ''));
        } else {
            $this->assertIsArray($rest_resp);
            $this->assertStringStartsWith('wctg1.', (string) ($rest_resp['token'] ?? ''));
        }
    }

    public function testFormTokenFailsClosedOnStorageUnavailableAndSupportsNoJsPlusSharedSsrCache(): void {
        $this->configureFormArmor();

        // 1. Atomic claim storage unavailable MUST fail closed for lazy token (never silently allow)
        $lazyTok = $this->signFormToken(time() - 5, true);
        \WebCareProScanner\Firewall\AdaptiveRateLimiter::$simulate_storage_failure_bucket_in_tests = 'form_gate';
        try {
            $failRes = FormSpamProtectionEngine::evaluate_submission([
                'webcare_time_gate' => $lazyTok,
            ], 'WPForms');
            $this->assertInstanceOf(\WP_Error::class, $failRes);
            $this->assertSame('webcare_spam_token_storage_unavailable', $failRes->get_error_code());
        } finally {
            \WebCareProScanner\Firewall\AdaptiveRateLimiter::$simulate_storage_failure_bucket_in_tests = null;
        }

        // 1b. SSR storage unavailability MUST fail closed too
        $ssrTokForStorageTest = $this->signFormToken(time() - 5, false);
        \WebCareProScanner\Firewall\AdaptiveRateLimiter::$simulate_storage_failure_bucket_in_tests = 'form_gate_ssr_net';
        try {
            $ssrFailRes = FormSpamProtectionEngine::evaluate_submission([
                'webcare_time_gate' => $ssrTokForStorageTest,
                'message'           => 'Hello on network failure',
            ], 'Contact Form 7');
            $this->assertInstanceOf(\WP_Error::class, $ssrFailRes);
            $this->assertSame('webcare_spam_token_storage_unavailable', $ssrFailRes->get_error_code());
        } finally {
            \WebCareProScanner\Firewall\AdaptiveRateLimiter::$simulate_storage_failure_bucket_in_tests = null;
        }

        // 2. No-JS human submission: SSR hidden fields render server-side & evaluate_submission passes without JS telemetry
        $cf7Hidden = FormSpamProtectionEngine::filter_cf7_hidden_fields(['_existing' => '1']);
        $this->assertArrayHasKey('webcare_time_gate', $cf7Hidden);
        $this->assertStringStartsWith('wctg1.', (string) $cf7Hidden['webcare_time_gate']);

        $sharedSsrTok = $this->signFormToken(time() - 5, false);

        // Two genuine No-JS visitors sharing the EXACT SAME office IP and EXACT SAME Chrome User-Agent MUST both succeed
        $sharedOfficeIp = '198.51.100.141';
        $sharedChromeUa = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/125.0.0.0 Safari/537.36';
        $_SERVER['REMOTE_ADDR']     = $sharedOfficeIp;
        $_SERVER['HTTP_USER_AGENT'] = $sharedChromeUa;
        FirewallEngine::reset_client_ip_cache();
        $this->assertTrue(FormSpamProtectionEngine::evaluate_submission([
            'webcare_time_gate' => $sharedSsrTok,
            'message'           => 'Order inquiry from Office Visitor A',
        ], 'Contact Form 7'));

        $_SERVER['REMOTE_ADDR']     = $sharedOfficeIp;
        $_SERVER['HTTP_USER_AGENT'] = $sharedChromeUa;
        FirewallEngine::reset_client_ip_cache();
        $this->assertTrue(FormSpamProtectionEngine::evaluate_submission([
            'webcare_time_gate' => $sharedSsrTok,
            'message'           => 'Newsletter inquiry from Office Visitor B on the exact same IP and Chrome UA',
        ], 'WPForms'));

        // Anonymously repeating cached SSR submissions behind an unverified Cloudflare peer WITHOUT session or PoW
        // MUST require verifiable Proof-of-Work instead of allowing zero-cost infinite replay OR locking out POP peers
        $GLOBALS['wp_mock_options']['webcareproscan_settings']['cloudflare_enabled']              = false;
        $GLOBALS['wp_mock_options']['webcareproscan_settings']['waf_cloudflare_proxy_trust_mode'] = 'disabled';
        SettingsManager::reset_settings_cache();
        $_SERVER['REMOTE_ADDR']     = '104.16.0.10';
        $_SERVER['HTTP_USER_AGENT'] = $sharedChromeUa;
        unset($_COOKIE[BotReconDefense::POW_COOKIE_NAME], $_SERVER['HTTP_X_WEBCARE_POW_SOLUTION']);
        FirewallEngine::reset_client_ip_cache();

        for ($anon = 1; $anon <= 3; $anon++) {
            $anonRes = FormSpamProtectionEngine::evaluate_submission([
                'webcare_time_gate' => $sharedSsrTok,
                'message'           => 'Anonymous unverified CF SSR replay attempt #' . $anon,
            ], 'WPForms');
            $this->assertInstanceOf(\WP_Error::class, $anonRes);
            $this->assertSame('webcare_spam_pow_required', $anonRes->get_error_code());
            $errData = $anonRes->get_error_data();
            $this->assertNotEmpty($errData['pow_challenge']);
        }

        // Solving the PoW challenge (via X-WebCare-PoW-Solution header) grants per-visitor PoW clearance scope
        // and enforces the 20-event rolling SSR budget per PoW token without affecting other visitors on the CF POP
        $powMeta  = $anonRes->get_error_data();
        $powChal  = (string) ($powMeta['pow_challenge'] ?? '');
        $powNonce = 0;
        $prefix   = str_repeat('0', BotReconDefense::POW_DIFFICULTY);
        while (!str_starts_with(hash('sha256', $powChal . ':' . $powNonce), $prefix) && $powNonce < 500000) {
            $powNonce++;
        }
        $this->assertTrue(str_starts_with(hash('sha256', $powChal . ':' . $powNonce), $prefix));
        $_SERVER['HTTP_X_WEBCARE_POW_SOLUTION'] = $powChal . ':' . $powNonce;
        try {
            $this->assertTrue(FormSpamProtectionEngine::evaluate_submission([
                'webcare_time_gate' => $sharedSsrTok,
                'message'           => 'Unverified CF visitor 1 solved PoW clearance #1',
            ], 'WPForms'));
        } finally {
            unset($_SERVER['HTTP_X_WEBCARE_POW_SOLUTION']);
        }
        for ($p = 2; $p <= FormSpamProtectionEngine::SSR_TOKEN_NETWORK_BURST_LIMIT; $p++) {
            $this->assertTrue(FormSpamProtectionEngine::evaluate_submission([
                'webcare_time_gate' => $sharedSsrTok,
                'message'           => 'Unverified CF visitor 1 subsequent SSR #' . $p,
            ], 'WPForms'));
        }
        $powOverLimit = FormSpamProtectionEngine::evaluate_submission([
            'webcare_time_gate' => $sharedSsrTok,
            'message'           => 'Unverified CF visitor 1 burst #21 with same PoW cookie',
        ], 'WPForms');
        $this->assertInstanceOf(\WP_Error::class, $powOverLimit);
        $this->assertSame('webcare_spam_replay_token', $powOverLimit->get_error_code());

        // Verified shopper / logged-in user behind the EXACT same unverified Cloudflare POP + same Chrome UA
        // still submits cleanly without touching or inheriting Visitor 1's PoW limit
        unset($_COOKIE[BotReconDefense::POW_COOKIE_NAME]);
        $GLOBALS['wp_mock_current_user'] = new class {
            public int $ID = 202;
            public string $user_login = 'cf_shopper';
            public array $roles = ['customer'];
            public function has_cap(string $cap): bool {
                return false;
            }
        };
        try {
            $this->assertTrue(FormSpamProtectionEngine::evaluate_submission([
                'webcare_time_gate' => $sharedSsrTok,
                'message'           => 'Authenticated customer behind unverified CF POP',
            ], 'Contact Form 7'));
        } finally {
            unset($GLOBALS['wp_mock_current_user']);
        }

        // Busy global traffic (>25 distinct external visitor networks sharing a single cached SSR token) MUST all succeed cleanly
        $GLOBALS['wp_mock_options']['webcareproscan_settings']['waf_cloudflare_proxy_trust_mode'] = 'enabled';
        SettingsManager::reset_settings_cache();
        $topics = ['billing invoice correction', 'enterprise hosting SLA', 'shipping address change', 'custom accessibility audit', 'annual renewal discount', 'sandbox staging key', 'GDPR data export'];
        $cities = ['Austin', 'Seattle', 'Denver', 'Toronto', 'London', 'Dublin', 'Sydney'];
        for ($net = 1; $net <= 35; $net++) {
            $_SERVER['REMOTE_ADDR'] = '192.0.2.' . $net;
            FirewallEngine::reset_client_ip_cache();
            $topic = $topics[$net % count($topics)];
            $city  = $cities[(int) ($net / count($topics)) % count($cities)];
            $this->assertTrue(FormSpamProtectionEngine::evaluate_submission([
                'webcare_time_gate' => $sharedSsrTok,
                'message'           => "Hello from {$city}, could we schedule a call regarding {$topic} for project ref alpha-{$net}?",
            ], 'Contact Form 7'), "Distinct legitimate visitor #{$net} (>25 global) using cached SSR token must succeed cleanly.");
        }

        // Generous short-window office NAT burst ceiling (SSR_TOKEN_NETWORK_BURST_LIMIT = 20 / 15 min) permits 20 same-IP/NAT submissions before stopping excessive flood at #21
        $_SERVER['REMOTE_ADDR'] = $sharedOfficeIp;
        FirewallEngine::reset_client_ip_cache();
        for ($i = 3; $i <= FormSpamProtectionEngine::SSR_TOKEN_NETWORK_BURST_LIMIT; $i++) {
            $this->assertTrue(FormSpamProtectionEngine::evaluate_submission([
                'webcare_time_gate' => $sharedSsrTok,
                'message'           => 'Legitimate office coworker #' . $i,
            ], 'Contact Form 7'));
        }
        $budgetExceeded = FormSpamProtectionEngine::evaluate_submission([
            'webcare_time_gate' => $sharedSsrTok,
            'message'           => 'Single-IP flood exceeding 15-min burst ceiling',
        ], 'Contact Form 7');
        $this->assertInstanceOf(\WP_Error::class, $budgetExceeded);
        $this->assertSame('webcare_spam_replay_token', $budgetExceeded->get_error_code());
    }

    public function testSsrNetworkBudgetUsesTrueRollingSlidingWindowAcrossClockBoundaries(): void {
        $this->configureFormArmor(['form_campaign_fingerprinting_enabled' => false]);

        $boundaryIp   = '198.51.100.149';
        $ssrTok       = $this->signFormToken(time() - 10, false);
        $windowSecs   = FormSpamProtectionEngine::SSR_TOKEN_NETWORK_WINDOW_SECONDS;
        $nextBoundary = ((int) floor(time() / $windowSecs) + 1) * $windowSecs;

        $_SERVER['REMOTE_ADDR'] = $boundaryIp;
        FirewallEngine::reset_client_ip_cache();

        try {
            // Submit 20 events 5 seconds BEFORE the aligned 15-minute clock boundary
            \WebCareProScanner\Firewall\AdaptiveRateLimiter::$test_now_override = $nextBoundary - 5;
            for ($i = 1; $i <= FormSpamProtectionEngine::SSR_TOKEN_NETWORK_BURST_LIMIT; $i++) {
                $this->assertTrue(FormSpamProtectionEngine::evaluate_submission([
                    'webcare_time_gate' => $ssrTok,
                    'message'           => "Pre-boundary valid submission #{$i}",
                ], 'Contact Form 7'));
            }

            // 5 seconds AFTER the 15-minute clock boundary (only 10s elapsed), #21 MUST STILL be rejected
            \WebCareProScanner\Firewall\AdaptiveRateLimiter::$test_now_override = $nextBoundary + 5;
            $postBoundary = FormSpamProtectionEngine::evaluate_submission([
                'webcare_time_gate' => $ssrTok,
                'message'           => 'Post-boundary burst #21 only 10s later',
            ], 'Contact Form 7');
            $this->assertInstanceOf(\WP_Error::class, $postBoundary);
            $this->assertSame('webcare_spam_replay_token', $postBoundary->get_error_code());

            // Once >900 seconds have elapsed past the earlier batch, window entries expire and normal traffic resumes
            \WebCareProScanner\Firewall\AdaptiveRateLimiter::$test_now_override = $nextBoundary + $windowSecs + 5;
            $this->assertTrue(FormSpamProtectionEngine::evaluate_submission([
                'webcare_time_gate' => $ssrTok,
                'message'           => 'Post-expiry legitimate submission after 15 minutes',
            ], 'Contact Form 7'));
        } finally {
            \WebCareProScanner\Firewall\AdaptiveRateLimiter::$test_now_override = null;
        }
    }

    public function testTwoAnonymousVisitorsBehindSameCfPopAndUaGetIndependentPowChallengesAndScopes(): void
    {
        $this->configureFormArmor([
            'waf_cloudflare_proxy_trust_mode'      => 'disabled',
            'waf_spam_campaign_fingerprint_enabled' => false,
        ]);

        $_SERVER['REMOTE_ADDR']     = '104.16.0.10';
        $_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36';
        FirewallEngine::reset_client_ip_cache();
        unset($_COOKIE[BotReconDefense::POW_COOKIE_NAME], $_SERVER['HTTP_X_WEBCARE_POW_SOLUTION']);

        $sharedSsrTok = $this->signFormToken(time() - 5, false);

        // Two anonymous visitors behind the same CF POP and identical UA must get distinct random PoW challenges
        $resA = FormSpamProtectionEngine::evaluate_submission([
            'webcare_time_gate' => $sharedSsrTok,
            'message'           => 'Visitor A initial anonymous submission',
        ], 'WPForms');
        $resB = FormSpamProtectionEngine::evaluate_submission([
            'webcare_time_gate' => $sharedSsrTok,
            'message'           => 'Visitor B initial anonymous submission',
        ], 'WPForms');

        $this->assertInstanceOf(\WP_Error::class, $resA);
        $this->assertInstanceOf(\WP_Error::class, $resB);
        $this->assertSame('webcare_spam_pow_required', $resA->get_error_code());
        $this->assertSame('webcare_spam_pow_required', $resB->get_error_code());

        $chalA = (string) ($resA->get_error_data()['pow_challenge'] ?? '');
        $chalB = (string) ($resB->get_error_data()['pow_challenge'] ?? '');
        $this->assertNotSame('', $chalA);
        $this->assertNotSame('', $chalB);
        $this->assertNotSame($chalA, $chalB, 'Anonymous visitors behind the same CF POP and UA must receive distinct PoW challenges.');

        $prefix = str_repeat('0', BotReconDefense::POW_DIFFICULTY);
        $solve = static function (string $challenge) use ($prefix): int {
            $nonce = 0;
            while (!str_starts_with(hash('sha256', $challenge . ':' . $nonce), $prefix) && $nonce < 500000) {
                $nonce++;
            }
            return $nonce;
        };

        $nonceA = $solve($chalA);
        $nonceB = $solve($chalB);
        $this->assertTrue(str_starts_with(hash('sha256', $chalA . ':' . $nonceA), $prefix));
        $this->assertTrue(str_starts_with(hash('sha256', $chalB . ':' . $nonceB), $prefix));

        // Visitor A solves and receives clearance cookie A
        $_SERVER['HTTP_X_WEBCARE_POW_SOLUTION'] = $chalA . ':' . $nonceA;
        try {
            $this->assertTrue(FormSpamProtectionEngine::evaluate_submission([
                'webcare_time_gate' => $sharedSsrTok,
                'message'           => 'Visitor A solved PoW #1',
            ], 'WPForms'));
            $cookieA = (string) ($_COOKIE[BotReconDefense::POW_COOKIE_NAME] ?? '');
        } finally {
            unset($_SERVER['HTTP_X_WEBCARE_POW_SOLUTION'], $_COOKIE[BotReconDefense::POW_COOKIE_NAME]);
        }

        // Visitor B solves independently (no collision on pow_used!) and receives a distinct clearance cookie B
        $_SERVER['HTTP_X_WEBCARE_POW_SOLUTION'] = $chalB . ':' . $nonceB;
        try {
            $this->assertTrue(FormSpamProtectionEngine::evaluate_submission([
                'webcare_time_gate' => $sharedSsrTok,
                'message'           => 'Visitor B solved PoW #1',
            ], 'WPForms'));
            $cookieB = (string) ($_COOKIE[BotReconDefense::POW_COOKIE_NAME] ?? '');
        } finally {
            unset($_SERVER['HTTP_X_WEBCARE_POW_SOLUTION'], $_COOKIE[BotReconDefense::POW_COOKIE_NAME]);
        }

        $this->assertNotSame('', $cookieA);
        $this->assertNotSame('', $cookieB);
        $this->assertNotSame($cookieA, $cookieB, 'Clearance cookies issued within the same second behind the same POP+UA must be distinct.');

        // Exhaust Visitor A's 20-submission SSR budget
        $_COOKIE[BotReconDefense::POW_COOKIE_NAME] = $cookieA;
        for ($i = 2; $i <= FormSpamProtectionEngine::SSR_TOKEN_NETWORK_BURST_LIMIT; $i++) {
            $this->assertTrue(FormSpamProtectionEngine::evaluate_submission([
                'webcare_time_gate' => $sharedSsrTok,
                'message'           => 'Visitor A SSR #' . $i,
            ], 'WPForms'));
        }
        $overA = FormSpamProtectionEngine::evaluate_submission([
            'webcare_time_gate' => $sharedSsrTok,
            'message'           => 'Visitor A SSR #21',
        ], 'WPForms');
        $this->assertInstanceOf(\WP_Error::class, $overA);
        $this->assertSame('webcare_spam_replay_token', $overA->get_error_code());

        // Visitor B still has their full independent SSR budget
        $_COOKIE[BotReconDefense::POW_COOKIE_NAME] = $cookieB;
        for ($i = 2; $i <= FormSpamProtectionEngine::SSR_TOKEN_NETWORK_BURST_LIMIT; $i++) {
            $this->assertTrue(FormSpamProtectionEngine::evaluate_submission([
                'webcare_time_gate' => $sharedSsrTok,
                'message'           => 'Visitor B SSR #' . $i,
            ], 'WPForms'), "Visitor B submission #{$i} must not be blocked by Visitor A's exhausted PoW budget.");
        }

        // Direct verify_pow_solution() check: two challenges for same IP+UA verify independently and reject replay
        $directA = BotReconDefense::generate_challenge('104.16.0.10', $_SERVER['HTTP_USER_AGENT']);
        $directB = BotReconDefense::generate_challenge('104.16.0.10', $_SERVER['HTTP_USER_AGENT']);
        $this->assertNotSame($directA, $directB);
        $directNonceA = (string) $solve($directA);
        $directNonceB = (string) $solve($directB);
        $this->assertTrue(BotReconDefense::verify_pow_solution($directA, $directNonceA, '104.16.0.10', $_SERVER['HTTP_USER_AGENT']));
        $this->assertTrue(BotReconDefense::verify_pow_solution($directB, $directNonceB, '104.16.0.10', $_SERVER['HTTP_USER_AGENT']));
        $this->assertFalse(BotReconDefense::verify_pow_solution($directA, $directNonceA, '104.16.0.10', $_SERVER['HTTP_USER_AGENT']));
        $this->assertFalse(BotReconDefense::verify_pow_solution($directB, $directNonceB, '104.16.0.10', $_SERVER['HTTP_USER_AGENT']));
    }

    public function testSsrBudgetCannotBeBypassedByRotatingNewlyRenderedSsrTokens(): void
    {
        $this->configureFormArmor([
            'waf_cloudflare_proxy_trust_mode'      => 'disabled',
            'waf_spam_campaign_fingerprint_enabled' => false,
        ]);

        $_SERVER['REMOTE_ADDR'] = '198.51.100.177';
        FirewallEngine::reset_client_ip_cache();
        unset($_COOKIE[BotReconDefense::POW_COOKIE_NAME], $_SERVER['HTTP_X_WEBCARE_POW_SOLUTION']);

        for ($i = 1; $i <= FormSpamProtectionEngine::SSR_TOKEN_NETWORK_BURST_LIMIT; $i++) {
            $freshTok = $this->signFormToken(time() - 5 - $i, false);
            $this->assertTrue(FormSpamProtectionEngine::evaluate_submission([
                'webcare_time_gate' => $freshTok,
                'message'           => 'Rotating SSR token submission #' . $i,
            ], 'WPForms'), "Fresh SSR token submission #{$i} within budget must succeed.");
        }

        $anotherFreshTok = $this->signFormToken(time() - 4, false);
        $blocked = FormSpamProtectionEngine::evaluate_submission([
            'webcare_time_gate' => $anotherFreshTok,
            'message'           => 'Rotating SSR token submission #21',
        ], 'WPForms');

        $this->assertInstanceOf(\WP_Error::class, $blocked);
        $this->assertSame('webcare_spam_replay_token', $blocked->get_error_code());
    }
}
