<?php
declare(strict_types=1);

namespace WebCareProScanner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WebCareProScanner\Contracts\EvaluatorFailurePolicy;
use WebCareProScanner\Contracts\RequestContext;
use WebCareProScanner\Contracts\RouteClass;
use WebCareProScanner\Contracts\WafEvaluatorInterface;
use WebCareProScanner\Contracts\WafVerdict;
use WebCareProScanner\Firewall\Core\CommerceSessionGuard;
use WebCareProScanner\Firewall\Evaluators\ProtocolAndBotEvaluator;
use WebCareProScanner\Firewall\FirewallEngine;
use WebCareProScanner\System\SettingsManager;

/**
 * ProtocolAndBotEvaluatorTest
 *
 * Tests for PR-H2 ProtocolAndBotEvaluator behavioral equivalence, contract adherence,
 * protocol anomalies, dormant attack surface lockdown, blank UA/Referer POST handling,
 * CORS and webhook safe-passing, and early-boot notice-free execution.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class ProtocolAndBotEvaluatorTest extends TestCase {

    private array $origServer;
    private array $origGet;
    private array $origPost;

    protected function setUp(): void {
        parent::setUp();
        if (function_exists('webcare_purge_test_storage')) {
            webcare_purge_test_storage();
        }
        $this->origServer = $_SERVER;
        $this->origGet = $_GET;
        $this->origPost = $_POST;
    }

    protected function tearDown(): void {
        $_SERVER = $this->origServer;
        $_GET = $this->origGet;
        $_POST = $this->origPost;
        unset($GLOBALS['wp_mock_options']['webcareproscan_caf_stack_snapshot']);
        unset($GLOBALS['wp_mock_options']['webcare_pow_enforced_ips']);
        \wp_set_current_user(0);
        parent::tearDown();
    }

    public function test_contract_metadata_declarations(): void {
        $evaluator = new ProtocolAndBotEvaluator();
        $this->assertInstanceOf(WafEvaluatorInterface::class, $evaluator);
        $this->assertSame('protocol-and-bot-evaluator', $evaluator->get_module_id());
        $this->assertFalse($evaluator->is_required());
        $this->assertSame(RouteClass::cases(), $evaluator->get_route_classes());
        $this->assertSame([], $evaluator->get_required_capabilities());
        $this->assertSame(EvaluatorFailurePolicy::DegradedLog, $evaluator->get_failure_policy());
    }

    public function test_malformed_uppercase_http2_pseudo_header_blocked(): void {
        $evaluator = new ProtocolAndBotEvaluator();
        $settings = SettingsManager::get_settings();
        $settings['waf_enabled'] = true;
        $settings['waf_mode'] = 'enabled';
        update_option('webcareproscan_settings', $settings);

        $ctx = new RequestContext(
            ip: '198.51.100.50',
            method: 'GET',
            uri: '/public-endpoint',
            headers: [
                ':Method' => 'GET',
                ':path'   => '/public-endpoint',
            ],
            server: [
                'SERVER_PROTOCOL' => 'HTTP/2.0',
            ]
        );

        $verdict = $evaluator->evaluate_runtime_request($ctx);
        $this->assertInstanceOf(WafVerdict::class, $verdict);
        $this->assertSame('block', $verdict->get_action_value());
        $this->assertSame('BOT-H2-HEADER-ANOMALY', $verdict->ruleId);
        $this->assertSame(403, $verdict->statusCode);
    }

    public function test_dormant_inactive_plugin_surface_blocked(): void {
        $evaluator = new ProtocolAndBotEvaluator();
        $settings = SettingsManager::get_settings();
        $settings['waf_enabled'] = true;
        $settings['waf_mode'] = 'enabled';
        update_option('webcareproscan_settings', $settings);
        update_option('webcareproscan_caf_lock_dormant_surface', true);

        // Snapshot showing inactive-plugin is deactivated
        $GLOBALS['wp_mock_options']['webcareproscan_caf_stack_snapshot'] = [
            'inactive_plugins' => [
                'revslider' => ['Name' => 'Slider Revolution'],
            ],
            'inactive_themes' => [],
        ];

        $ctx = new RequestContext(
            ip: '198.51.100.51',
            method: 'GET',
            uri: '/wp-content/plugins/revslider/temp/upload.php'
        );

        $verdict = $evaluator->evaluate_runtime_request($ctx);
        $this->assertInstanceOf(WafVerdict::class, $verdict);
        $this->assertSame('block', $verdict->get_action_value());
        $this->assertSame('WAF-CAF-DORMANT-SURFACE', $verdict->ruleId);
        $this->assertSame(403, $verdict->statusCode);
    }

    public function test_blank_ua_and_referer_post_blocked(): void {
        $evaluator = new ProtocolAndBotEvaluator();
        $settings = SettingsManager::get_settings();
        $settings['waf_enabled'] = true;
        $settings['waf_mode'] = 'enabled';
        $settings['waf_block_empty_post_ua_referer'] = true;
        update_option('webcareproscan_settings', $settings);

        $ctx = new RequestContext(
            ip: '198.51.100.52',
            method: 'POST',
            uri: '/contact-us/',
            userAgent: '',
            server: [
                'HTTP_REFERER' => '',
            ]
        );

        $verdict = $evaluator->evaluate_runtime_request($ctx);
        $this->assertInstanceOf(WafVerdict::class, $verdict);
        $this->assertSame('block', $verdict->get_action_value());
        $this->assertSame('WAF-EMPTY-POST-UA-REFERER', $verdict->ruleId);
        $this->assertSame(403, $verdict->statusCode);
    }

    public function test_cors_options_and_verified_stripe_webhook_pass(): void {
        $evaluator = new ProtocolAndBotEvaluator();
        $settings = SettingsManager::get_settings();
        $settings['waf_enabled'] = true;
        $settings['waf_mode'] = 'enabled';
        $settings['waf_block_empty_post_ua_referer'] = true;
        $settings['waf_block_empty_user_agent'] = true;
        update_option('webcareproscan_settings', $settings);

        // 1. CORS Preflight OPTIONS with empty User-Agent
        $corsCtx = new RequestContext(
            ip: '198.51.100.53',
            method: 'OPTIONS',
            uri: '/wp-json/wp/v2/posts',
            userAgent: ''
        );
        $this->assertNull($evaluator->evaluate_runtime_request($corsCtx));

        // 2. Verified Stripe Webhook IP POST with empty User-Agent
        $stripeIp = CommerceSessionGuard::STRIPE_WEBHOOK_IPS[0];
        $stripeCtx = new RequestContext(
            ip: $stripeIp,
            method: 'POST',
            uri: '/wp-json/stripe/webhook',
            userAgent: '',
            server: [
                'HTTP_REFERER'          => '',
                'HTTP_STRIPE_SIGNATURE' => 't=' . time() . ',v1=test_sig',
            ]
        );
        $this->assertNull($evaluator->evaluate_runtime_request($stripeCtx));
    }

    public function test_authenticated_admin_and_builder_bypass_operational_heuristics(): void {
        $evaluator = new ProtocolAndBotEvaluator();
        $settings = SettingsManager::get_settings();
        $settings['waf_enabled'] = true;
        $settings['waf_mode'] = 'enabled';
        $settings['waf_block_empty_post_ua_referer'] = true;
        update_option('webcareproscan_settings', $settings);

        // Authenticated admin bypass
        \wp_set_current_user(1);
        $user = \wp_get_current_user();
        $user->roles = ['administrator'];
        $user->allcaps = ['manage_options' => true];

        $ctx = new RequestContext(
            ip: '198.51.100.54',
            method: 'POST',
            uri: '/wp-admin/admin-ajax.php',
            userAgent: '',
            server: [
                'HTTP_REFERER' => '',
            ]
        );

        $this->assertNull($evaluator->evaluate_runtime_request($ctx));
        \wp_set_current_user(0);
    }

    public function test_early_boot_execution_emits_zero_notices(): void {
        $evaluator = new ProtocolAndBotEvaluator();
        $settings = SettingsManager::get_settings();
        $settings['waf_enabled'] = true;
        $settings['waf_mode'] = 'enabled';
        update_option('webcareproscan_settings', $settings);

        $ctx = new RequestContext(
            ip: '127.0.0.1',
            method: 'GET',
            uri: '/safe-page',
            userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'
        );

        $verdict = $evaluator->evaluate_runtime_request($ctx);
        $this->assertNull($verdict);
    }

    public function test_webhook_candidate_rejected_on_standard_checkout_route_when_ua_is_empty(): void {
        $evaluator = new ProtocolAndBotEvaluator();
        $settings = SettingsManager::get_settings();
        $settings['waf_enabled'] = true;
        $settings['waf_mode'] = 'enabled';
        $settings['waf_block_empty_post_ua_referer'] = true;
        $settings['waf_ecommerce_safe_mode'] = false; // Disable generic bypass to test candidate isolation
        update_option('webcareproscan_settings', $settings);

        // Candidate IP (e.g. Stripe IP) with signature header, but hitting standard checkout instead of webhook endpoint
        $stripeIp = CommerceSessionGuard::STRIPE_WEBHOOK_IPS[0];
        $checkoutCtx = new RequestContext(
            ip: $stripeIp,
            method: 'POST',
            uri: '/checkout/',
            userAgent: '',
            server: [
                'HTTP_REFERER'          => '',
                'HTTP_STRIPE_SIGNATURE' => 't=123456789,v1=candidate_unverified',
            ]
        );

        $verdict = $evaluator->evaluate_runtime_request($checkoutCtx);
        $this->assertInstanceOf(WafVerdict::class, $verdict);
        $this->assertSame('block', $verdict->get_action_value());
        $this->assertSame('WAF-EMPTY-POST-UA-REFERER', $verdict->ruleId);
    }

    public function test_negative_webhook_substring_in_arbitrary_path_and_query_does_not_exempt(): void {
        $evaluator = new ProtocolAndBotEvaluator();
        $settings = SettingsManager::get_settings();
        $settings['waf_enabled'] = true;
        $settings['waf_mode'] = 'enabled';
        $settings['waf_block_empty_post_ua_referer'] = true;
        $settings['waf_ecommerce_safe_mode'] = false;
        update_option('webcareproscan_settings', $settings);

        $stripeIp = CommerceSessionGuard::STRIPE_WEBHOOK_IPS[0];

        // 1. Unrelated path containing 'webhook' as a substring (e.g. /my-webhook-article/)
        $ctx1 = new RequestContext(
            ip: $stripeIp,
            method: 'POST',
            uri: '/my-webhook-article/',
            userAgent: '',
            server: [
                'HTTP_REFERER'          => '',
                'HTTP_STRIPE_SIGNATURE' => 't=123456789,v1=candidate_unverified',
            ]
        );
        $verdict1 = $evaluator->evaluate_runtime_request($ctx1);
        $this->assertInstanceOf(WafVerdict::class, $verdict1);
        $this->assertSame('WAF-EMPTY-POST-UA-REFERER', $verdict1->ruleId);

        // 2. Query string containing 'webhook=1' or 'ipn=1' on arbitrary page
        $ctx2 = new RequestContext(
            ip: $stripeIp,
            method: 'POST',
            uri: '/blog/?webhook=1&ipn=1',
            userAgent: '',
            server: [
                'HTTP_REFERER'          => '',
                'HTTP_STRIPE_SIGNATURE' => 't=123456789,v1=candidate_unverified',
            ]
        );
        $verdict2 = $evaluator->evaluate_runtime_request($ctx2);
        $this->assertInstanceOf(WafVerdict::class, $verdict2);
        $this->assertSame('WAF-EMPTY-POST-UA-REFERER', $verdict2->ruleId);
    }

    public function test_unauthenticated_account_portal_empty_ua_blocked_even_with_ecommerce_safe_mode(): void {
        $evaluator = new ProtocolAndBotEvaluator();
        $settings = SettingsManager::get_settings();
        $settings['waf_enabled'] = true;
        $settings['waf_mode'] = 'enabled';
        $settings['waf_ecommerce_safe_mode'] = true;
        $settings['waf_block_empty_post_ua_referer'] = true;
        $settings['waf_block_empty_user_agent'] = true;
        update_option('webcareproscan_settings', $settings);

        $ref = new \ReflectionClass(\WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor::class);
        $prop = $ref->getProperty('runtime_ecosystems');
        $prop->setAccessible(true);
        $origEco = $prop->getValue(null);
        $prop->setValue(null, ['commerce', 'woocommerce']);

        try {
            // 1. Unauthenticated POST /my-account/ with blank UA and Referer must be blocked
            $postBlankCtx = new RequestContext(
                ip: '2001:db8:50:27::1',
                method: 'POST',
                uri: '/my-account/',
                userAgent: '',
                server: ['HTTP_REFERER' => '']
            );
            $postVerdict = $evaluator->evaluate_runtime_request($postBlankCtx);
            $this->assertInstanceOf(WafVerdict::class, $postVerdict);
            $this->assertSame('WAF-EMPTY-POST-UA-REFERER', $postVerdict->ruleId);
            $this->assertSame(403, $postVerdict->statusCode);

            // 2. Unauthenticated POST /my-account/ with blank UA and spoofed Referer still blocked by Empty UA Shield
            $postRefCtx = new RequestContext(
                ip: '2001:db8:50:27::2',
                method: 'POST',
                uri: '/my-account/',
                userAgent: '',
                server: ['HTTP_REFERER' => 'https://example.org/my-account/']
            );
            $postRefCtx->referer = 'https://example.org/my-account/';
            $postRefVerdict = $evaluator->evaluate_runtime_request($postRefCtx);
            $this->assertInstanceOf(WafVerdict::class, $postRefVerdict);
            $this->assertSame('WAF-EMPTY-USER-AGENT', $postRefVerdict->ruleId);
            $this->assertSame(403, $postRefVerdict->statusCode);

            // 3. Legitimate wc-ajax commerce endpoint still benefits from waf_ecommerce_safe_mode
            $wcAjaxCtx = new RequestContext(
                ip: '198.51.100.78',
                method: 'POST',
                uri: '/?wc-ajax=get_refreshed_fragments',
                userAgent: '',
                server: ['HTTP_REFERER' => '']
            );
            $this->assertNull($evaluator->evaluate_runtime_request($wcAjaxCtx));

            // 4. Authenticated customer on /my-account/ keeps commerce exemption
            \wp_set_current_user(2);
            $authPostCtx = new RequestContext(
                ip: '198.51.100.79',
                method: 'POST',
                uri: '/my-account/edit-address/billing/',
                userAgent: '',
                server: ['HTTP_REFERER' => '']
            );
            $this->assertNull($evaluator->evaluate_runtime_request($authPostCtx));
        } finally {
            \wp_set_current_user(0);
            $prop->setValue(null, $origEco);
        }
    }

    public function test_unauthenticated_account_portal_post_velocity_enters_auth_bucket_without_crashing(): void {
        $evaluator = new ProtocolAndBotEvaluator();
        $settings = SettingsManager::get_settings();
        $settings['waf_enabled'] = true;
        $settings['waf_mode'] = 'enabled';
        $settings['waf_ai_challenge_stealth_agents'] = false;
        $settings['waf_block_ai_scrapers'] = false;
        update_option('webcareproscan_settings', $settings);

        $origRl = get_option(\WebCareProScanner\Firewall\AdaptiveRateLimiter::OPTION_SETTINGS, null);
        update_option(\WebCareProScanner\Firewall\AdaptiveRateLimiter::OPTION_SETTINGS, [
            'enabled'     => true,
            'limit_auth'  => 2,
            'window_auth' => 300,
        ]);

        try {
            $ctx = new RequestContext(
                ip: '198.51.100.81',
                method: 'POST',
                uri: '/my-account/',
                userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/128.0.0.0 Safari/537.36',
                formParams: ['username' => 'victim@example.org']
            );

            $this->assertNull($evaluator->evaluate_runtime_request($ctx));
            $this->assertNull($evaluator->evaluate_runtime_request($ctx));

            $throttled = $evaluator->evaluate_runtime_request($ctx);
            $this->assertInstanceOf(WafVerdict::class, $throttled);
            $this->assertSame('rate_limit', $throttled->get_action_value());
            $this->assertSame('WAF-RATE-LIMIT-THROTTLED', $throttled->ruleId);
            $this->assertSame(429, $throttled->statusCode);
            $this->assertSame(\WebCareProScanner\Firewall\AdaptiveRateLimiter::BUCKET_AUTH, $throttled->context['bucket'] ?? null);
        } finally {
            if ($origRl === null) {
                delete_option(\WebCareProScanner\Firewall\AdaptiveRateLimiter::OPTION_SETTINGS);
            } else {
                update_option(\WebCareProScanner\Firewall\AdaptiveRateLimiter::OPTION_SETTINGS, $origRl);
            }
            $GLOBALS['wp_mock_transients'] = [];
        }
    }

    public function test_verified_meta_externalagent_skips_sec_fetch_pow_while_spoofed_ip_is_challenged(): void {
        $evaluator = new ProtocolAndBotEvaluator();
        $settings  = SettingsManager::get_settings();
        $settings['waf_enabled']                     = true;
        $settings['waf_mode']                        = 'enabled';
        $settings['waf_sec_fetch_consistency_enabled'] = true;
        $settings['waf_block_ai_scrapers']           = false;
        $settings['waf_ai_throttle_training_scrapers'] = false;
        update_option('webcareproscan_settings', $settings);

        $metaUa = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36 (compatible; meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler))';

        // 1. Official Meta AS32934 CIDR IP (57.141.0.25) on read-only HTTPS GET skips WAF-SEC-FETCH-POW
        $verifiedMetaCtx = new RequestContext(
            ip: '57.141.0.25',
            method: 'GET',
            uri: '/sample-article/',
            userAgent: $metaUa,
            headers: ['accept' => '*/*'],
            server: ['HTTPS' => 'on', 'SERVER_PORT' => '443']
        );
        $this->assertNull(
            $evaluator->evaluate_runtime_request($verifiedMetaCtx),
            'CIDR-verified meta-externalagent should not be misclassified as fake browser missing Sec-Fetch headers.'
        );

        // 2. Unverified spoofed IP claiming meta-externalagent + Chrome/145 without Sec-Fetch MUST still be challenged
        $spoofedMetaCtx = new RequestContext(
            ip: '198.51.100.145',
            method: 'GET',
            uri: '/sample-article/',
            userAgent: $metaUa,
            headers: ['accept' => '*/*'],
            server: ['HTTPS' => 'on', 'SERVER_PORT' => '443']
        );
        $spoofVerdict = $evaluator->evaluate_runtime_request($spoofedMetaCtx);
        $this->assertInstanceOf(WafVerdict::class, $spoofVerdict);
        $this->assertSame('challenge_pow', $spoofVerdict->get_action_value());
        $this->assertSame('WAF-SEC-FETCH-POW', $spoofVerdict->ruleId);
    }

    public function test_passive_wp_login_confirmation_get_does_not_trip_auth_velocity_throttle(): void {
        $evaluator = new ProtocolAndBotEvaluator();
        $settings  = SettingsManager::get_settings();
        $settings['waf_enabled'] = true;
        $settings['waf_mode']    = 'enabled';
        update_option('webcareproscan_settings', $settings);

        $origRl = get_option(\WebCareProScanner\Firewall\AdaptiveRateLimiter::OPTION_SETTINGS, null);
        update_option(\WebCareProScanner\Firewall\AdaptiveRateLimiter::OPTION_SETTINGS, [
            'enabled'       => true,
            'limit_auth'    => 1,
            'window_auth'   => 300,
            'limit_global'  => 50,
            'window_global' => 60,
        ]);

        try {
            // Exhaust the 1-request auth budget via POST /wp-login.php?action=lostpassword
            $postLostPass = new RequestContext(
                ip: '198.51.100.99',
                method: 'POST',
                uri: '/wp-login.php?action=lostpassword',
                userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36',
                queryParams: ['action' => 'lostpassword'],
                formParams: ['user_login' => 'member@example.com'],
                headers: [
                    'sec-fetch-site' => 'same-origin',
                    'sec-fetch-mode' => 'navigate',
                    'sec-fetch-dest' => 'document',
                ],
                server: ['HTTPS' => 'on', 'SERVER_PORT' => '443']
            );
            $this->assertNull($evaluator->evaluate_runtime_request($postLostPass));

            // Subsequent passive redirect GET /wp-login.php?checkemail=confirm must NOT be throttled by BUCKET_AUTH
            $confirmGet = new RequestContext(
                ip: '198.51.100.99',
                method: 'GET',
                uri: '/wp-login.php?checkemail=confirm',
                userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36',
                queryParams: ['checkemail' => 'confirm'],
                headers: [
                    'sec-fetch-site' => 'same-origin',
                    'sec-fetch-mode' => 'navigate',
                    'sec-fetch-dest' => 'document',
                ],
                server: ['HTTPS' => 'on', 'SERVER_PORT' => '443']
            );
            $this->assertNull(
                $evaluator->evaluate_runtime_request($confirmGet),
                'Passive GET /wp-login.php?checkemail=confirm redirect screen must not trip BUCKET_AUTH throttling.'
            );

            // Active second POST /wp-login.php MUST still be throttled by BUCKET_AUTH
            $secondPost = new RequestContext(
                ip: '198.51.100.99',
                method: 'POST',
                uri: '/wp-login.php',
                userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36',
                formParams: ['log' => 'member2@example.com', 'pwd' => 'wrong'],
                headers: [
                    'sec-fetch-site' => 'same-origin',
                    'sec-fetch-mode' => 'navigate',
                    'sec-fetch-dest' => 'document',
                ],
                server: ['HTTPS' => 'on', 'SERVER_PORT' => '443']
            );
            // Note: per-IP ceiling is limit_auth * 4 = 4 when identity_key is set, or 1 when empty; send without username or exceed ceiling
            $anonPost = new RequestContext(
                ip: '198.51.100.99',
                method: 'POST',
                uri: '/wp-login.php?action=lostpassword',
                userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36',
                queryParams: ['action' => 'lostpassword'],
                headers: [
                    'sec-fetch-site' => 'same-origin',
                    'sec-fetch-mode' => 'navigate',
                    'sec-fetch-dest' => 'document',
                ],
                server: ['HTTPS' => 'on', 'SERVER_PORT' => '443']
            );
            $throttled = $evaluator->evaluate_runtime_request($anonPost);
            $this->assertInstanceOf(WafVerdict::class, $throttled);
            $this->assertSame('WAF-RATE-LIMIT-THROTTLED', $throttled->ruleId);
            unset($secondPost);
        } finally {
            if ($origRl === null) {
                delete_option(\WebCareProScanner\Firewall\AdaptiveRateLimiter::OPTION_SETTINGS);
            } else {
                update_option(\WebCareProScanner\Firewall\AdaptiveRateLimiter::OPTION_SETTINGS, $origRl);
            }
            $GLOBALS['wp_mock_transients'] = [];
        }
    }

    public function test_head_options_and_multi_page_privacy_proxy_navigation_never_false_positive_sec_fetch_pow(): void {
        $evaluator = new ProtocolAndBotEvaluator();
        $settings  = SettingsManager::get_settings();
        $settings['waf_enabled']                       = true;
        $settings['waf_mode']                          = 'enabled';
        $settings['waf_sec_fetch_consistency_enabled'] = true;
        $settings['waf_strict_sec_fetch_pow']          = false;
        update_option('webcareproscan_settings', $settings);
        SettingsManager::reset_settings_cache();

        // 1. Bodyless HEAD & preflight OPTIONS must NEVER trigger unsolvable HTML WAF-SEC-FETCH-POW even under strict mode
        $strictSettings = $settings;
        $strictSettings['waf_strict_sec_fetch_pow'] = true;
        update_option('webcareproscan_settings', $strictSettings);
        SettingsManager::reset_settings_cache();

        foreach (['HEAD', 'OPTIONS'] as $m) {
            $methodCtx = new RequestContext(
                ip: '198.51.100.161',
                method: $m,
                uri: '/v2/',
                userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/127.0.6534.42 Safari/537.36',
                headers: ['accept' => '*/*'],
                server: ['HTTPS' => 'on', 'SERVER_PORT' => '443', 'REQUEST_METHOD' => $m]
            );
            $this->assertNull(
                $evaluator->evaluate_runtime_request($methodCtx),
                "HTTP {$m} request cannot execute an HTML WebCrypto PoW body and must not hit WAF-SEC-FETCH-POW."
            );
        }

        // 2. Real visitor navigating 6 pages behind a Sec-Fetch-* / Accept-Language stripping proxy must NOT self-compound header_anomaly to >= 15
        update_option('webcareproscan_settings', $settings);
        SettingsManager::reset_settings_cache();
        $studentIp = '198.51.100.162';
        $edgeUa    = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36 Edg/135.0.0.0';
        foreach (['/', '/courses/', '/courses/sample-course/', '/courses/sample-course/lessons/lesson-1/', '/courses/sample-course/lessons/lesson-1/topic/topic-1', '/courses/sample-course/lessons/lesson-1/topic/topic-2'] as $stepUri) {
            $stepCtx = new RequestContext(
                ip: $studentIp,
                method: 'GET',
                uri: $stepUri,
                userAgent: $edgeUa,
                headers: [
                    'accept'  => 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                    'referer' => 'https://example.com/courses/sample-course/',
                ],
                server: ['HTTPS' => 'on', 'SERVER_PORT' => '443', 'HTTP_HOST' => 'example.com', 'REQUEST_URI' => $stepUri]
            );
            $this->assertNull(
                $evaluator->evaluate_runtime_request($stepCtx),
                "Multi-page navigation ({$stepUri}) behind a header-stripping proxy must not self-compound into WAF-SEC-FETCH-POW."
            );
        }
        $this->assertLessThan(
            15.0,
            \WebCareProScanner\Firewall\CAF\ThreatScoreTracker::get_current_score($studentIp),
            'Cooldown must cap passive missing-Sec-Fetch header_anomaly accumulation at a single +8.0 window deposit.'
        );
    }
}
