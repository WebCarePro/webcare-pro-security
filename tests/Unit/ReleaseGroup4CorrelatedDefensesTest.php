<?php
declare(strict_types=1);

namespace WebCareProScanner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WebCareProScanner\Api\Controllers\FirewallController;
use WebCareProScanner\Auth\LoginHardening;
use WebCareProScanner\Contracts\RequestContext;
use WebCareProScanner\Contracts\WafVerdict;
use WebCareProScanner\Firewall\BotReconDefense;
use WebCareProScanner\Firewall\CAF\ThreatScoreTracker;
use WebCareProScanner\Firewall\Core\BlocklistRepository;
use WebCareProScanner\Firewall\Evaluators\ProtocolAndBotEvaluator;
use WebCareProScanner\Firewall\FirewallEngine;
use WebCareProScanner\Firewall\FormSpamProtectionEngine;
use WebCareProScanner\System\SettingsManager;

final class ReleaseGroup4CorrelatedDefensesTest extends TestCase {

    private array $origServer = [];

    protected function setUp(): void {
        parent::setUp();
        $this->origServer = $_SERVER;
        if (function_exists('webcare_purge_test_storage')) {
            webcare_purge_test_storage();
        }
        $GLOBALS['wp_mock_options']    = [];
        $GLOBALS['wp_mock_transients'] = [];
        $GLOBALS['wp_mock_filters']    = [];
        $GLOBALS['wp_mock_actions']    = [];
        unset(
            $GLOBALS['wp_mock_current_user'],
            $GLOBALS['wp_mock_current_user_can'],
            $GLOBALS['wp_mock_current_user_can_callback']
        );
        $_POST   = [];
        $_GET    = [];
        $_COOKIE = [];
        $_SERVER['REMOTE_ADDR']     = '198.51.100.40';
        $_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/128.0.0.0 Safari/537.36';
        $_SERVER['REQUEST_METHOD']  = 'GET';
        $_SERVER['HTTP_HOST']       = 'example.com';
        unset($_SERVER['HTTPS']);
        FirewallEngine::reset_client_ip_cache();
        SettingsManager::reset_settings_cache();
    }

    protected function tearDown(): void {
        $_POST   = [];
        $_GET    = [];
        $_COOKIE = [];
        $_SERVER = $this->origServer;
        unset(
            $GLOBALS['wp_mock_current_user'],
            $GLOBALS['wp_mock_current_user_can'],
            $GLOBALS['wp_mock_current_user_can_callback']
        );
        FirewallEngine::reset_client_ip_cache();
        SettingsManager::reset_settings_cache();
        parent::tearDown();
    }

    private function issuePowCookieForClient(string $ip, string $ua): void {
        BotReconDefense::issue_clearance_cookie($ip, $ua);
    }

    private function signFormToken(int $issued_at, bool $lazy = true): string {
        $rm = new \ReflectionMethod(FormSpamProtectionEngine::class, 'get_time_gate_hmac_key');
        $rm->setAccessible(true);
        $key     = (string) $rm->invoke(null);
        $payload = $issued_at . '|' . bin2hex(random_bytes(8)) . ($lazy ? '|lazy' : '');
        $b64     = rtrim(strtr(base64_encode($payload), '+/', '-_'), '=');
        return 'wctg1.' . $b64 . '.' . hash_hmac('sha256', $payload, $key);
    }

    private function configureDefaults(array $overrides = []): void {
        update_option(SettingsManager::OPTION_KEY, array_merge(SettingsManager::get_defaults(), [
            'waf_enabled'                         => true,
            'caf_threat_score_enabled'            => true,
            'waf_sec_fetch_consistency_enabled'   => true,
            'waf_strict_sec_fetch_pow'            => false,
            'form_spam_protection_enabled'        => true,
            'form_speed_gate_enabled'             => true,
            'form_min_interaction_seconds'        => 1,
            'form_flood_limit_enabled'            => false,
            'form_content_filtering'              => true,
            'form_campaign_fingerprinting_enabled' => true,
            'form_quarantine_enabled'             => true,
            'form_shadow_drop_campaigns'          => false,
            'login_hardening_enabled'             => true,
            'login_max_retries'                   => 5,
            'login_spray_defense_enabled'         => true,
            'login_spray_unique_users_threshold'  => 6,
            'login_spray_dist_ips_threshold'      => 3,
        ], $overrides));
        SettingsManager::reset_settings_cache();
    }

    public function testMissingSecFetchOnModernHttpsBrowserSoftScoresAndOnlyChallengesWhenCorroborated(): void {
        $this->configureDefaults();
        $evaluator = new ProtocolAndBotEvaluator();
        $ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/128.0.0.0 Safari/537.36';

        // 1. Proxy-stripped Sec-Fetch-* but valid Accept-Language & Accept: only soft score (+8), NEVER blocked/challenged
        $ip_clean = '198.51.100.12';
        $ctx_clean = new RequestContext(
            ip: $ip_clean,
            method: 'GET',
            uri: '/pricing/',
            userAgent: $ua,
            headers: [
                'accept-language' => 'en-US,en;q=0.9',
                'accept'          => 'text/html,application/xhtml+xml',
            ],
            server: ['HTTPS' => 'on', 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/pricing/', 'REMOTE_ADDR' => $ip_clean]
        );
        $this->assertNull($evaluator->evaluate_runtime_request($ctx_clean));
        $this->assertGreaterThanOrEqual(8.0, ThreatScoreTracker::get_current_score($ip_clean));
        $this->assertFalse(BlocklistRepository::is_ip_blocked($ip_clean));

        // 2. Modern Chrome UA missing Sec-Fetch-* AND missing Accept-Language + generic Accept: */* => PoW challenge
        $ip_spoof = '198.51.100.13';
        $ctx_spoof = new RequestContext(
            ip: $ip_spoof,
            method: 'GET',
            uri: '/contact/',
            userAgent: $ua,
            headers: [
                'accept' => '*/*',
            ],
            server: ['HTTPS' => 'on', 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/contact/', 'REMOTE_ADDR' => $ip_spoof]
        );
        $challenge = $evaluator->evaluate_runtime_request($ctx_spoof);
        $this->assertInstanceOf(WafVerdict::class, $challenge);
        $this->assertSame('challenge_pow', $challenge->get_action_value());
        $this->assertSame('WAF-SEC-FETCH-POW', $challenge->ruleId);
        $this->assertSame(429, $challenge->statusCode);

        // 3. Valid PoW clearance cookie permits request seamlessly
        $this->issuePowCookieForClient($ip_spoof, $ua);
        $this->assertNull($evaluator->evaluate_runtime_request($ctx_spoof));
    }

    public function testCrossSiteAuthenticatedPostConsistencyRequiresOriginOrNonceWithoutBreakingValidFlows(): void {
        $this->configureDefaults();
        $evaluator = new ProtocolAndBotEvaluator();
        $ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/128.0.0.0 Safari/537.36';

        // Authenticated subscriber session (non-admin so Operational evaluator runs)
        $GLOBALS['wp_mock_current_user'] = new class {
            public int $ID = 77;
            public string $user_login = 'sub77';
            public array $roles = ['subscriber'];
            public function has_cap(string $cap): bool {
                return false;
            }
        };

        $ip = '198.51.100.15';

        // Foreign cross-site POST to wp-admin/admin-post.php lacking Origin match & nonce => blocked (CSRF)
        $csrf_ctx = new RequestContext(
            ip: $ip,
            method: 'POST',
            uri: '/wp-admin/admin-post.php',
            userAgent: $ua,
            headers: [
                'sec-fetch-site' => 'cross-site',
                'sec-fetch-mode' => 'navigate',
                'origin'         => 'https://attacker.example',
            ],
            formParams: ['action' => 'dangerous_update'],
            server: ['HTTPS' => 'on', 'HTTP_HOST' => 'example.com', 'REQUEST_METHOD' => 'POST']
        );
        $verdict = $evaluator->evaluate_runtime_request($csrf_ctx);
        $this->assertInstanceOf(WafVerdict::class, $verdict);
        $this->assertSame('block', $verdict->get_action_value());
        $this->assertSame('WAF-CROSS-SITE-POST-ANOMALY', $verdict->ruleId);
        $this->assertSame(403, $verdict->statusCode);

        // Cross-site POST with fabricated nonces MUST be rejected (G4.1 cryptographic validation)
        $forgedCases = [
            ['headers' => ['x-wp-nonce' => 'validnonce123'], 'formParams' => []],
            ['headers' => [], 'formParams' => ['_wpnonce' => 'forgedadminnonce456']],
        ];
        foreach ($forgedCases as $case) {
            $forged_ctx = new RequestContext(
                ip: $ip,
                method: 'POST',
                uri: '/wp-json/wp/v2/posts/10',
                userAgent: $ua,
                headers: array_merge([
                    'sec-fetch-site' => 'cross-site',
                    'origin'         => 'https://partner.example',
                ], $case['headers']),
                formParams: $case['formParams'],
                server: ['HTTPS' => 'on', 'HTTP_HOST' => 'example.com', 'REQUEST_METHOD' => 'POST']
            );
            $forged_verdict = $evaluator->evaluate_runtime_request($forged_ctx);
            $this->assertInstanceOf(WafVerdict::class, $forged_verdict, 'Fabricated nonce must NEVER bypass cross-site POST guard.');
            $this->assertSame('WAF-CROSS-SITE-POST-ANOMALY', $forged_verdict->ruleId);
        }

        // Cross-site POST with a genuine cryptographic WP REST nonce passes
        $valid_wp_rest_nonce = wp_create_nonce('wp_rest');
        $nonced_ctx = new RequestContext(
            ip: $ip,
            method: 'POST',
            uri: '/wp-json/wp/v2/posts/10',
            userAgent: $ua,
            headers: [
                'sec-fetch-site' => 'cross-site',
                'x-wp-nonce'     => $valid_wp_rest_nonce,
                'origin'         => 'https://partner.example',
            ],
            server: ['HTTPS' => 'on', 'HTTP_HOST' => 'example.com', 'REQUEST_METHOD' => 'POST']
        );
        $this->assertNull($evaluator->evaluate_runtime_request($nonced_ctx));

        // Payment / checkout callback URLs with cross-site POST redirect are preserved cleanly when active integration exists
        $GLOBALS['wp_mock_options']['active_plugins'] = [
            'woocommerce/woocommerce.php',
            'woocommerce-gateway-stripe/woocommerce-gateway-stripe.php',
        ];
        $woo_ctx = new RequestContext(
            ip: $ip,
            method: 'POST',
            uri: '/wc-api/wc_gateway_stripe/',
            userAgent: $ua,
            headers: [
                'sec-fetch-site' => 'cross-site',
                'origin'         => 'https://checkout.stripe.com',
            ],
            server: ['HTTPS' => 'on', 'HTTP_HOST' => 'example.com', 'REQUEST_METHOD' => 'POST']
        );
        $this->assertNull($evaluator->evaluate_runtime_request($woo_ctx));
    }

    public function testCrossIpFormCampaignFingerprintingQuarantinesAndPreservesShortHumanMessages(): void {
        $this->configureDefaults(['form_shadow_drop_campaigns' => true]);
        $telemetry = base64_encode((string) json_encode(['webdriver' => false, 'entropy' => 9, 'delta' => 5]));

        // 1. Short harmless replies across 5 distinct IPs never collide into campaign quarantine
        foreach (['198.51.100.1', '198.51.100.2', '198.51.100.3', '198.51.100.4', '198.51.100.5'] as $ip) {
            $_SERVER['REMOTE_ADDR'] = $ip;
            FirewallEngine::reset_client_ip_cache();
            $ok = FormSpamProtectionEngine::evaluate_submission([
                'webcare_time_gate'       => $this->signFormToken(time() - 5),
                'webcare_human_telemetry' => $telemetry,
                'message'                 => 'Thanks!',
            ], 'Contact Form 7');
            $this->assertTrue($ok);
        }

        // 2. Coordinated cross-IP spam campaign (spintax + outbound domain across >= 3 distinct IPs)
        $ips = ['203.0.113.10', '203.0.113.11', '203.0.113.12'];
        foreach ($ips as $idx => $ip) {
            $_SERVER['REMOTE_ADDR'] = $ip;
            FirewallEngine::reset_client_ip_cache();
            $res = FormSpamProtectionEngine::evaluate_submission([
                'webcare_time_gate'       => $this->signFormToken(time() - 6),
                'webcare_human_telemetry' => $telemetry,
                'email'                   => 'lead' . $idx . '@example.org',
                'phone'                   => '987654321' . $idx,
                'message'                 => 'Grow your agency revenue rapidly with our curated outreach service at https://campaign-promo.invalid/deal-' . ($idx + 1),
            ], 'WPForms');

            if ($idx < 2) {
                $this->assertTrue($res, 'First 2 distinct networks establish campaign baseline cleanly');
            } else {
                $this->assertInstanceOf(\WP_Error::class, $res);
                $this->assertSame('webcare_spam_campaign', $res->get_error_code());
                $data = $res->get_error_data();
                $this->assertNotEmpty($data['quarantine_id']);
                $this->assertTrue((bool) ($data['shadow_drop'] ?? false));
                $this->assertFalse(BlocklistRepository::is_ip_blocked($ip), 'Form spam campaign must not hard-ban IPs');
            }
        }

        // 3. Privacy check on quarantined submission (email, phone, and exact IP redacted/masked)
        $quarantined = FormSpamProtectionEngine::get_quarantined_submissions();
        $this->assertCount(1, $quarantined);
        $entry = $quarantined[0];
        $this->assertSame('WPForms', $entry['form_source']);
        $this->assertStringNotContainsString('lead2@example.org', $entry['excerpt']);
        $this->assertStringNotContainsString('9876543212', $entry['excerpt']);
        $this->assertStringContainsString('[redacted-email]', $entry['excerpt']);
        $this->assertSame('203.0.113.0/24', $entry['network']);
        $this->assertContains('campaign-promo.invalid', $entry['domains']);

        // 4. IPv6 SLAAC rotation inside one single /64 prefix counts as ONE network (does NOT trigger >=3 cross-IP alert)
        for ($i = 1; $i <= 5; $i++) {
            $_SERVER['REMOTE_ADDR'] = sprintf('2001:db8:feed:beef::%x', $i);
            FirewallEngine::reset_client_ip_cache();
            $v6_res = FormSpamProtectionEngine::evaluate_submission([
                'webcare_time_gate'       => $this->signFormToken(time() - 5),
                'webcare_human_telemetry' => $telemetry,
                'message'                 => 'Hello from one ipv6 household regarding custom consulting https://v6-legit.invalid/doc',
            ], 'Elementor Pro Forms');
            $this->assertTrue($v6_res, 'Multiple SLAAC hosts in one /64 must not count as 3 cross-IP botnets');
        }

        // 5. Three distinct legitimate messages sharing one common outbound domain MUST NOT quarantine (G4.2)
        $distinct_legit = [
            '192.0.2.41' => 'We would like to book an accessibility audit for our nonprofit portal; reference doc is at https://shared-partner.invalid/specs',
            '192.0.2.42' => 'Please send an enterprise maintenance quote for next quarter per https://shared-partner.invalid/pricing',
            '192.0.2.43' => 'Hi team, can you review the migration checklist on https://shared-partner.invalid/checklist and call me back Monday?',
        ];
        foreach ($distinct_legit as $legit_ip => $legit_msg) {
            $_SERVER['REMOTE_ADDR'] = $legit_ip;
            FirewallEngine::reset_client_ip_cache();
            $this->assertTrue(
                FormSpamProtectionEngine::evaluate_submission([
                    'webcare_time_gate'       => $this->signFormToken(time() - 8),
                    'webcare_human_telemetry' => $telemetry,
                    'message'                 => $legit_msg,
                ], 'Contact Form 7'),
                'Common outbound domain with distinct legitimate message content must NOT quarantine.'
            );
        }

        // 6. Shadow-drop disposition on Contact Form 7 & WP Comments emits neutral HTTP 200 disposition + quarantines (G4.3)
        $_SERVER['REMOTE_ADDR'] = '203.0.113.15';
        $_POST = [
            'webcare_time_gate'       => $this->signFormToken(time() - 6),
            'webcare_human_telemetry' => $telemetry,
            'message'                 => 'Grow your agency revenue rapidly with our curated outreach service at https://campaign-promo.invalid/deal-99',
        ];
        FirewallEngine::reset_client_ip_cache();
        $cf7_is_spam = FormSpamProtectionEngine::validate_cf7_form(false);
        $this->assertFalse($cf7_is_spam, 'Shadow-drop CF7 campaign spam must return false (HTTP 200 mail_sent) with wpcf7_skip_mail enabled.');
        $this->assertTrue((bool) (FormSpamProtectionEngine::$last_shadow_drop_disposition['shadow_dropped'] ?? false));
        $this->assertSame(200, FormSpamProtectionEngine::$last_shadow_drop_disposition['status_code'] ?? 0);
        $this->assertTrue((bool) apply_filters('wpcf7_skip_mail', false));

        $_SERVER['REMOTE_ADDR'] = '203.0.113.16';
        $campaign_msg = 'Grow your agency revenue rapidly with our curated outreach service at https://campaign-promo.invalid/deal-99';
        $_POST = [
            'webcare_time_gate'       => $this->signFormToken(time() - 6),
            'webcare_human_telemetry' => $telemetry,
        ];
        FirewallEngine::reset_client_ip_cache();
        $comment_out = FormSpamProtectionEngine::validate_comment_submission([
            'comment_post_ID' => 1,
            'comment_content' => $campaign_msg,
        ]);
        $this->assertTrue((bool) ($comment_out['webcare_shadow_dropped'] ?? false));
        $this->assertSame(200, FormSpamProtectionEngine::$last_shadow_drop_disposition['status_code'] ?? 0);
        $_POST = [];

        // 7. WooCommerce Checkout & Order sources are NEVER quarantined
        $this->assertFalse(FormSpamProtectionEngine::is_quarantine_eligible_source('WooCommerce Checkout'));
        $this->assertFalse(FormSpamProtectionEngine::is_quarantine_eligible_source('Payment Callback Order'));
    }

    public function testQuarantineLifecycleRestoreDeleteAndRestController(): void {
        $this->configureDefaults();
        $GLOBALS['wp_mock_current_user_can'] = true;

        $qid = FormSpamProtectionEngine::quarantine_submission(
            [
                'your-name' => 'Alice Buyer',
                'email'     => 'alice@example.com',
                'message'   => 'Sample quarantined form msg from alice@example.com about billing',
            ],
            'Gravity Forms',
            '198.51.100.77',
            'spam_keyword_matched'
        );
        $this->assertIsString($qid);

        $unwrap = static fn(mixed $resp): array => ($resp instanceof \WP_REST_Response) ? (array) $resp->get_data() : (array) $resp;

        $list_req  = new \WP_REST_Request();
        $list_data = $unwrap(FirewallController::get_form_quarantine($list_req));
        $this->assertSame(1, $list_data['total']);
        $this->assertArrayNotHasKey('recovery_ciphertext', $list_data['items'][0], 'Summary endpoint must never leak raw ciphertext.');
        $this->assertTrue((bool) ($list_data['items'][0]['has_recovery_payload'] ?? false));

        $restore_req = new \WP_REST_Request();
        $restore_req->set_param('id', $qid);
        $restore_data = $unwrap(FirewallController::restore_form_quarantine_entry($restore_req));
        $this->assertTrue($restore_data['success']);
        $this->assertSame('restored', $restore_data['entry']['status']);
        $this->assertIsArray($restore_data['restored_payload'] ?? null);
        $this->assertSame('Alice Buyer', $restore_data['restored_payload']['your-name'] ?? null);
        $this->assertSame('alice@example.com', $restore_data['restored_payload']['email'] ?? null);

        // Active quarantine list excludes restored item unless all=1
        $this->assertCount(0, FormSpamProtectionEngine::get_quarantined_submissions(false));
        $this->assertCount(1, FormSpamProtectionEngine::get_quarantined_submissions(true));

        $del_req = new \WP_REST_Request();
        $del_req->set_param('id', $qid);
        $del_data = $unwrap(FirewallController::delete_form_quarantine_entry($del_req));
        $this->assertTrue($del_data['success']);
        $this->assertCount(0, FormSpamProtectionEngine::get_quarantined_submissions(true));

        // Expired entry cleanup (>14 days)
        update_option(FormSpamProtectionEngine::OPTION_QUARANTINE, [[
            'id'         => 'wfq_expired',
            'expires_at' => time() - 10,
            'status'     => 'quarantined',
        ]], false);
        $this->assertSame(1, FormSpamProtectionEngine::purge_expired_quarantine());
        $this->assertCount(0, FormSpamProtectionEngine::get_quarantined_submissions(true));
    }

    public function testDistributedPasswordSprayActivatesUsernameScopedPowWithoutGlobalAccountLockout(): void {
        $this->configureDefaults();

        // 3 distinct bot IPs recording 5 failures targeting 'victim_admin'
        $spray_ips = ['198.51.100.10', '203.0.113.20', '198.51.100.30', '198.51.100.10', '203.0.113.20'];
        foreach ($spray_ips as $ip) {
            $_SERVER['REMOTE_ADDR'] = $ip;
            FirewallEngine::reset_client_ip_cache();
            LoginHardening::record_failed_attempt('victim_admin', new \WP_Error('incorrect_password', 'Incorrect password'));
        }

        // Fresh bot IP attempting victim_admin hits username-scoped WebCrypto PoW gate
        $_SERVER['REMOTE_ADDR'] = '192.0.2.99';
        FirewallEngine::reset_client_ip_cache();
        $state = LoginHardening::is_spray_pow_required_for('victim_admin', '192.0.2.99');
        $this->assertTrue($state['required']);
        $this->assertSame('username', $state['scope']);

        $challenged = LoginHardening::check_distributed_spray_pow(null, 'victim_admin', 'guess');
        $this->assertInstanceOf(\WP_Error::class, $challenged);
        $this->assertSame('webcareproscan_spray_pow_required', $challenged->get_error_code());

        // Innocent unrelated user logs in cleanly without PoW friction
        $this->assertNull(LoginHardening::check_distributed_spray_pow(null, 'innocent_user', 'secret'));

        // Legitimate owner with valid WebCrypto PoW clearance cookie logs in without global account lockout
        $this->issuePowCookieForClient('192.0.2.99', $_SERVER['HTTP_USER_AGENT']);
        $owner_res = LoginHardening::check_distributed_spray_pow(null, 'victim_admin', 'realpass');
        $this->assertNull($owner_res, 'Legitimate owner solving PoW must not suffer account lockout DoS');
    }

    public function testUniqueUsernameStuffingPerIpAndIpv6SubnetTriggersPowSafeForSharedNat(): void {
        $this->configureDefaults(['login_spray_unique_users_threshold' => 6]);

        // Single IP stuffing 6 distinct usernames activates IP-scoped PoW
        $_SERVER['REMOTE_ADDR'] = '198.51.100.55';
        FirewallEngine::reset_client_ip_cache();
        for ($i = 1; $i <= 6; $i++) {
            LoginHardening::record_failed_attempt("user_{$i}");
        }
        $ip_state = LoginHardening::is_spray_pow_required_for('any_target', '198.51.100.55');
        $this->assertTrue($ip_state['required']);
        $this->assertSame('ip', $ip_state['scope']);
        $this->assertInstanceOf(\WP_Error::class, LoginHardening::check_distributed_spray_pow(null, 'any_target', 'p'));

        // Shared IPv6 /64 tolerance: 6 distinct users behind a carrier /64 do NOT trigger subnet PoW (threshold = 12)
        for ($i = 1; $i <= 6; $i++) {
            $_SERVER['REMOTE_ADDR'] = sprintf('2001:db8:cafe:9999::%x', $i);
            FirewallEngine::reset_client_ip_cache();
            LoginHardening::record_failed_attempt("nat_user_{$i}");
        }
        $fresh_nat_peer = '2001:db8:cafe:9999::f00';
        $nat_state = LoginHardening::is_spray_pow_required_for('innocent_nat_user', $fresh_nat_peer);
        $this->assertFalse($nat_state['required'], 'Shared IPv6 /64 household with 6 distinct logins must not false-positive');

        // Exceeding 12 distinct usernames across the same /64 triggers subnet-scoped PoW (never hard-ban)
        for ($i = 7; $i <= 12; $i++) {
            $_SERVER['REMOTE_ADDR'] = sprintf('2001:db8:cafe:9999::%x', $i);
            FirewallEngine::reset_client_ip_cache();
            LoginHardening::record_failed_attempt("nat_user_{$i}");
        }
        $subnet_state = LoginHardening::is_spray_pow_required_for('innocent_nat_user', $fresh_nat_peer);
        $this->assertTrue($subnet_state['required']);
        $this->assertSame('subnet', $subnet_state['scope']);
        $this->assertFalse(BlocklistRepository::is_ip_blocked($fresh_nat_peer), 'Shared /64 stuffing triggers PoW, not an IP block');
    }

    public function testOwnFormTokenEndpointsAndDeclaredCrawlersDoNotFalsePositive(): void
    {
        // 1. AuthAndAjaxSurfaceEvaluator permits guest webcare_form_token AJAX fallback
        $ajaxCtx = new RequestContext(
            ip: '198.51.100.77',
            method: 'POST',
            uri: '/wp-admin/admin-ajax.php?action=webcare_form_token',
            userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36',
            queryParams: ['action' => 'webcare_form_token'],
            formParams: ['action' => 'webcare_form_token'],
            headers: ['referer' => 'https://example.com/contact/'],
            server: ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/wp-admin/admin-ajax.php?action=webcare_form_token', 'HTTP_REFERER' => 'https://example.com/contact/'],
        );
        $GLOBALS['wp_mock_options']['webcareproscan_settings'] = array_merge(
            $GLOBALS['wp_mock_options']['webcareproscan_settings'] ?? [],
            [
                'firewall_enabled'         => true,
                'waf_guest_ajax_policy'    => 'block',
                'waf_strict_sec_fetch_pow' => true,
            ]
        );
        SettingsManager::reset_settings_cache();

        $ajaxEval = new \WebCareProScanner\Firewall\Evaluators\AuthAndAjaxSurfaceEvaluator();
        $this->assertNull($ajaxEval->evaluate_runtime_request($ajaxCtx));

        // 2. FirewallEngine::is_safe_guest_rest_mutation_route permits POST /webcare-pro-security/v1/form-token
        $restMethod = new \ReflectionMethod(FirewallEngine::class, 'is_safe_guest_rest_mutation_route');
        $this->assertTrue($restMethod->invoke(null, '/webcare-pro-security/v1/form-token', 'POST', []));
        $this->assertFalse($restMethod->invoke(null, '/webcare-pro-security/v1/form-token', 'DELETE', []));

        // 3. ProtocolAndBotEvaluator exempts independently verified Amazonbot crawler,
        //    but STILL challenges a spoofed browser User-Agent containing "Googlebot" from an unverified IP.
        $verifiedBotIp = '54.243.63.52';
        set_transient('webcareproscan_bot_dns_v2_' . md5($verifiedBotIp . '_amazonbot'), 'verified', 3600);
        $botCtx = new RequestContext(
            ip: $verifiedBotIp,
            method: 'GET',
            uri: '/sample-post/',
            userAgent: 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Amazonbot/0.1; +https://developer.amazon.com/support/amazonbot) Chrome/119.0.6045.214 Safari/537.36',
            queryParams: [],
            formParams: [],
            headers: [],
            server: ['HTTPS' => 'on', 'SERVER_PORT' => '443', 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/sample-post/'],
        );
        $protoEval = new ProtocolAndBotEvaluator();
        $this->assertNull($protoEval->evaluate_runtime_request($botCtx));

        $spoofedIp = '198.51.100.88';
        set_transient('webcareproscan_bot_dns_v2_' . md5($spoofedIp . '_googlebot'), 'failed', 3600);
        $spoofedCtx = new RequestContext(
            ip: $spoofedIp,
            method: 'GET',
            uri: '/sample-post/',
            userAgent: 'Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36 Googlebot',
            queryParams: [],
            formParams: [],
            headers: [],
            server: ['HTTPS' => 'on', 'SERVER_PORT' => '443', 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/sample-post/'],
        );
        $spoofVerdict = $protoEval->evaluate_runtime_request($spoofedCtx);
        $this->assertInstanceOf(WafVerdict::class, $spoofVerdict);
        $this->assertSame('WAF-SEC-FETCH-POW', $spoofVerdict->ruleId);
    }
}
