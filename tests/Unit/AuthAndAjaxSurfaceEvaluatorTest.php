<?php
declare(strict_types=1);

namespace WebCareProScanner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WebCareProScanner\Contracts\EvaluatorFailurePolicy;
use WebCareProScanner\Contracts\RequestContext;
use WebCareProScanner\Contracts\RouteClass;
use WebCareProScanner\Contracts\WafEvaluatorInterface;
use WebCareProScanner\Contracts\WafVerdict;
use WebCareProScanner\Core\CompiledStackManifest;
use WebCareProScanner\Core\RouteClassifier;
use WebCareProScanner\Firewall\Core\AlwaysOnCoreGuard;
use WebCareProScanner\Firewall\Core\BehavioralCampaignEngine;
use WebCareProScanner\Firewall\Core\BlocklistRepository;
use WebCareProScanner\Firewall\Evaluators\AuthAndAjaxSurfaceEvaluator;
use WebCareProScanner\Firewall\Evaluators\ProtocolAndBotEvaluator;
use WebCareProScanner\Firewall\FirewallEngine;
use WebCareProScanner\System\SettingsManager;

/**
 * AuthAndAjaxSurfaceEvaluatorTest
 *
 * Unit tests for PR-H3 AuthAndAjaxSurfaceEvaluator extraction asserting:
 * 1. Array type-confusion payload (user_login[]=admin) on /wp-login.php returns 403.
 * 2. Disabled XML-RPC request to /xmlrpc.php is blocked (while verified Jetpack CIDR passes).
 * 3. Unauthenticated admin-ajax.php burst rate-limit returns 429 while legitimate WooCommerce cart/form actions pass.
 * 4. CompiledStackManifest route table for RouteClass::PublicGet does not include AuthAndAjaxSurfaceEvaluator.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class AuthAndAjaxSurfaceEvaluatorTest extends TestCase {

    private array $origServer;
    private array $origGet;
    private array $origPost;

    protected function setUp(): void {
        parent::setUp();
        $this->origServer = $_SERVER;
        $this->origGet = $_GET;
        $this->origPost = $_POST;
        if (function_exists('webcare_reset_test_mocks')) {
            \webcare_reset_test_mocks();
        }
        \wp_set_current_user(0);
    }

    protected function tearDown(): void {
        $_SERVER = $this->origServer;
        $_GET = $this->origGet;
        $_POST = $this->origPost;
        if (function_exists('webcare_reset_test_mocks')) {
            \webcare_reset_test_mocks();
        }
        \wp_set_current_user(0);
        parent::tearDown();
    }

    public function test_contract_metadata_declarations(): void {
        $evaluator = new AuthAndAjaxSurfaceEvaluator();
        $this->assertInstanceOf(WafEvaluatorInterface::class, $evaluator);
        $this->assertSame('auth-and-ajax-surface-evaluator', $evaluator->get_module_id());
        $this->assertFalse($evaluator->is_required());
        $this->assertSame([
            RouteClass::AuthLogin,
            RouteClass::AdminAjax,
            RouteClass::AdminUi,
        ], $evaluator->get_route_classes());
        $this->assertSame([], $evaluator->get_required_capabilities());
        $this->assertSame(EvaluatorFailurePolicy::DegradedLog, $evaluator->get_failure_policy());
    }

    public function test_auth_array_type_confusion_on_login_endpoint_blocked_with_403(): void {
        $evaluator = new AuthAndAjaxSurfaceEvaluator();
        $settings = SettingsManager::get_settings();
        $settings['waf_enabled'] = true;
        $settings['waf_mode'] = 'enabled';
        update_option('webcareproscan_settings', $settings);

        $ctx = new RequestContext(
            ip: '198.51.100.80',
            method: 'POST',
            uri: '/wp-login.php',
            formParams: [
                'user_login' => ['admin'],
                'pwd'        => 'password123',
            ]
        );

        $verdict = $evaluator->evaluate_runtime_request($ctx);
        $this->assertInstanceOf(WafVerdict::class, $verdict);
        $this->assertSame('block', $verdict->get_action_value());
        $this->assertSame('WAF-AUTH-TYPE-CONFUSION', $verdict->ruleId);
        $this->assertSame(403, $verdict->statusCode);
    }

    public function test_disabled_xmlrpc_blocked_while_verified_jetpack_passes(): void {
        $evaluator = new AuthAndAjaxSurfaceEvaluator();
        $settings = SettingsManager::get_settings();
        $settings['waf_enabled'] = true;
        $settings['waf_mode'] = 'enabled';
        $settings['waf_disable_xmlrpc'] = true;
        $settings['waf_allow_jetpack_xmlrpc'] = true;
        update_option('webcareproscan_settings', $settings);

        // 1. Untrusted attacker IP to /xmlrpc.php -> blocked with 403
        $untrustedCtx = new RequestContext(
            ip: '198.51.100.81',
            method: 'POST',
            uri: '/xmlrpc.php'
        );
        $verdict = $evaluator->evaluate_runtime_request($untrustedCtx);
        $this->assertInstanceOf(WafVerdict::class, $verdict);
        $this->assertSame('block', $verdict->get_action_value());
        $this->assertSame('WAF-XMLRPC-DISABLED', $verdict->ruleId);
        $this->assertSame(403, $verdict->statusCode);

        // 2. Official Automattic Jetpack CIDR (e.g. 192.0.64.1) with ?for=jetpack and token -> passes
        $jetpackCtx = new RequestContext(
            ip: '192.0.64.1',
            method: 'POST',
            uri: '/xmlrpc.php?for=jetpack&token=valid_test_token',
            headers: [
                'x-jetpack-signature' => 'mock_valid_signature',
            ]
        );
        $jetpackVerdict = $evaluator->evaluate_runtime_request($jetpackCtx);
        $this->assertNull($jetpackVerdict);
    }

    public function test_unauthenticated_admin_ajax_burst_rate_limit_and_cart_form_pass(): void {
        $evaluator = new AuthAndAjaxSurfaceEvaluator();
        $settings = SettingsManager::get_settings();
        $settings['waf_enabled'] = true;
        $settings['waf_mode'] = 'enabled';
        $settings['waf_limit_admin_ajax'] = true;
        $settings['waf_admin_ajax_limit_per_min'] = 3;
        $settings['waf_ecommerce_safe_mode'] = true;
        $settings['waf_forms_safe_mode'] = true;
        update_option('webcareproscan_settings', $settings);

        $burstIp = '198.51.100.82';

        // 1. Legitimate WooCommerce public customer cart action -> passes without triggering rate limit
        $wooCartCtx = new RequestContext(
            ip: $burstIp,
            method: 'POST',
            uri: '/wp-admin/admin-ajax.php',
            formParams: [
                'action' => 'woocommerce_get_refreshed_fragments',
            ]
        );
        $this->assertNull($evaluator->evaluate_runtime_request($wooCartCtx));

        // 2. Legitimate form submission action (WPForms) -> passes without triggering rate limit
        $formCtx = new RequestContext(
            ip: $burstIp,
            method: 'POST',
            uri: '/wp-admin/admin-ajax.php',
            formParams: [
                'action' => 'wpforms_submit',
            ]
        );
        $this->assertNull($evaluator->evaluate_runtime_request($formCtx));

        // 3. Repeated unknown/unexempt guest AJAX hits -> hits rate limit on 4th hit
        $unknownCtx = new RequestContext(
            ip: $burstIp,
            method: 'POST',
            uri: '/wp-admin/admin-ajax.php',
            formParams: [
                'action' => 'heartbeat',
            ]
        );

        // 3 requests allowed within rate limit threshold
        $this->assertNull($evaluator->evaluate_runtime_request($unknownCtx));
        $this->assertNull($evaluator->evaluate_runtime_request($unknownCtx));
        $this->assertNull($evaluator->evaluate_runtime_request($unknownCtx));

        // 4th request must be rate limited (429)
        $burstVerdict = $evaluator->evaluate_runtime_request($unknownCtx);
        $this->assertInstanceOf(WafVerdict::class, $burstVerdict);
        $this->assertSame('rate_limit', $burstVerdict->get_action_value());
        $this->assertSame('WAF-ADMIN-AJAX-BURST', $burstVerdict->ruleId);
        $this->assertSame(429, $burstVerdict->statusCode);
    }

    public function test_prohibited_plugin_installations_blocked(): void {
        $evaluator = new AuthAndAjaxSurfaceEvaluator();
        $settings = SettingsManager::get_settings();
        $settings['waf_enabled'] = true;
        $settings['waf_mode'] = 'enabled';
        $settings['waf_disallow_phpmyadmin_plugins'] = true;
        $settings['waf_disallow_filemanager_plugins'] = true;
        update_option('webcareproscan_settings', $settings);

        // 1. phpMyAdmin plugin install attempt
        $pmaCtx = new RequestContext(
            ip: '198.51.100.83',
            method: 'POST',
            uri: '/wp-admin/admin-ajax.php',
            formParams: [
                'action' => 'install-plugin',
                'slug'   => 'wp-phpmyadmin-extension',
            ]
        );
        $pmaVerdict = $evaluator->evaluate_runtime_request($pmaCtx);
        $this->assertInstanceOf(WafVerdict::class, $pmaVerdict);
        $this->assertSame('block', $pmaVerdict->get_action_value());
        $this->assertSame('WAF-DISALLOW-PHPMYADMIN-PLUGIN', $pmaVerdict->ruleId);
        $this->assertSame(403, $pmaVerdict->statusCode);

        // 2. File manager plugin install attempt
        $fmCtx = new RequestContext(
            ip: '198.51.100.83',
            method: 'POST',
            uri: '/wp-admin/admin-ajax.php',
            formParams: [
                'action' => 'install-plugin',
                'slug'   => 'wp-file-manager',
            ]
        );
        $fmVerdict = $evaluator->evaluate_runtime_request($fmCtx);
        $this->assertInstanceOf(WafVerdict::class, $fmVerdict);
        $this->assertSame('block', $fmVerdict->get_action_value());
        $this->assertSame('WAF-DISALLOW-FILEMANAGER-PLUGIN', $fmVerdict->ruleId);
        $this->assertSame(403, $fmVerdict->statusCode);
    }

    public function test_compiled_stack_manifest_excludes_evaluator_from_frontend_routes(): void {
        $compileRes = CompiledStackManifest::compile();
        $this->assertTrue($compileRes['success']);

        $manifest = CompiledStackManifest::load();
        $this->assertIsArray($manifest);
        $this->assertArrayHasKey('routes', $manifest);

        $evaluatorClass = AuthAndAjaxSurfaceEvaluator::class;

        // Must NOT be present in RouteClass::PublicGet or RouteClass::PublicMutation
        $this->assertNotContains(
            $evaluatorClass,
            $manifest['routes'][RouteClass::PublicGet->value] ?? [],
            'AuthAndAjaxSurfaceEvaluator must not be registered for public_get frontend routes'
        );
        $this->assertNotContains(
            $evaluatorClass,
            $manifest['routes'][RouteClass::PublicMutation->value] ?? [],
            'AuthAndAjaxSurfaceEvaluator must not be registered for public_mutation frontend routes'
        );

        // MUST be present in AuthLogin, AdminAjax, and AdminUi
        $this->assertContains(
            $evaluatorClass,
            $manifest['routes'][RouteClass::AuthLogin->value] ?? [],
            'AuthAndAjaxSurfaceEvaluator must be registered for auth_login routes'
        );
        $this->assertContains(
            $evaluatorClass,
            $manifest['routes'][RouteClass::AdminAjax->value] ?? [],
            'AuthAndAjaxSurfaceEvaluator must be registered for admin_ajax routes'
        );
        $this->assertContains(
            $evaluatorClass,
            $manifest['routes'][RouteClass::AdminUi->value] ?? [],
            'AuthAndAjaxSurfaceEvaluator must be registered for admin_ui routes'
        );
    }

    public function test_core_rest_nonce_ajax_action_is_permitted_for_guests(): void {
        $evaluator = new AuthAndAjaxSurfaceEvaluator();
        $settings  = SettingsManager::get_settings();
        $settings['waf_enabled']           = true;
        $settings['waf_mode']              = 'enabled';
        $settings['waf_guest_ajax_policy'] = 'block';
        update_option('webcareproscan_settings', $settings);

        $ctx = new RequestContext(
            ip: '198.51.100.89',
            method: 'GET',
            uri: '/wp-admin/admin-ajax.php?action=rest-nonce',
            queryParams: ['action' => 'rest-nonce']
        );
        $this->assertNull(
            $evaluator->evaluate_runtime_request($ctx),
            'Core wp.apiFetch rest-nonce action must not trigger WAF-GUEST-AJAX-PROBE.'
        );
    }

    public function test_always_on_guard_and_protocol_evaluator_honor_jetpack_smart_pass(): void {
        $jetpackIp  = '192.0.64.10';
        $spoofedIp  = '198.51.100.77';
        $validHost  = (string) (wp_parse_url(home_url(), PHP_URL_HOST) ?: 'example.org');
        $jetpackUri = '/xmlrpc.php?for=jetpack&token=abc123&timestamp=1796088031&nonce=xyz999&body-hash=hashval&signature=sigval';

        $this->assertTrue(FirewallEngine::is_verified_jetpack_ip($jetpackIp));
        $this->assertFalse(FirewallEngine::is_verified_jetpack_ip($spoofedIp));

        $settings = SettingsManager::get_defaults();
        $settings['waf_enabled']              = true;
        $settings['waf_mode']                 = 'enabled';
        $settings['waf_disable_xmlrpc']       = true;
        $settings['waf_allow_jetpack_xmlrpc'] = true;
        $settings['caf_threat_score_enabled'] = true;
        update_option('webcareproscan_settings', $settings);
        SettingsManager::reset_settings_cache();

        BehavioralCampaignEngine::reset_bucket_for_testing($jetpackIp);
        BehavioralCampaignEngine::reset_bucket_for_testing($spoofedIp);
        BlocklistRepository::remove_blocked_ip($jetpackIp);
        BlocklistRepository::remove_blocked_ip($spoofedIp);

        $coreGuard = new AlwaysOnCoreGuard();
        $authEval  = new AuthAndAjaxSurfaceEvaluator();
        $protoEval = new ProtocolAndBotEvaluator();

        try {
            $jetpackCtx = new RequestContext(
                ip: $jetpackIp,
                method: 'POST',
                uri: $jetpackUri,
                headers: ['host' => $validHost, 'user-agent' => 'Jetpack by WordPress.com'],
                server: [
                    'HTTP_HOST'       => $validHost,
                    'HTTP_USER_AGENT' => 'Jetpack by WordPress.com',
                    'REQUEST_METHOD'  => 'POST',
                    'REQUEST_URI'     => $jetpackUri,
                    'REMOTE_ADDR'     => $jetpackIp,
                ],
                userAgent: 'Jetpack by WordPress.com'
            );

            // 1. AlwaysOnCoreGuard must NOT block verified signed Jetpack sync even before Jetpack plugin initializes
            $this->assertNull($coreGuard->evaluate_runtime_request($jetpackCtx), 'AlwaysOnCoreGuard must permit verified Automattic Jetpack request when Smart Pass is enabled.');

            // 2. AuthAndAjaxSurfaceEvaluator must allow verified Jetpack sync
            $this->assertNull($authEval->evaluate_runtime_request($jetpackCtx));

            // 3. ProtocolAndBotEvaluator must NOT rate-limit (5/300s AUTH bucket) or auto-ban burst Jetpack sync calls
            for ($i = 0; $i < 10; $i++) {
                $this->assertNull(
                    $protoEval->evaluate_runtime_request($jetpackCtx),
                    "Verified Jetpack sync burst request #{$i} must not trigger AUTH rate limiting."
                );
            }
            $this->assertFalse(BlocklistRepository::is_ip_blocked($jetpackIp), 'Verified Jetpack IP must never be auto-banned during sync bursts.');

            // 4. Spoofed IP using identical Jetpack query/UA MUST still be blocked with WAF-XMLRPC-DISABLED by AlwaysOnCoreGuard
            $spoofedCtx = new RequestContext(
                ip: $spoofedIp,
                method: 'POST',
                uri: $jetpackUri,
                headers: ['host' => $validHost, 'user-agent' => 'Jetpack by WordPress.com'],
                server: [
                    'HTTP_HOST'       => $validHost,
                    'HTTP_USER_AGENT' => 'Jetpack by WordPress.com',
                    'REQUEST_METHOD'  => 'POST',
                    'REQUEST_URI'     => $jetpackUri,
                    'REMOTE_ADDR'     => $spoofedIp,
                ],
                userAgent: 'Jetpack by WordPress.com'
            );
            $spoofVerdict = $coreGuard->evaluate_runtime_request($spoofedCtx);
            $this->assertNotNull($spoofVerdict);
            $this->assertSame('WAF-XMLRPC-DISABLED', $spoofVerdict->ruleId);

            // 5. Even Automattic IP without ?for=jetpack & signed params MUST be blocked when waf_disable_xmlrpc=true
            $plainXmlrpcCtx = new RequestContext(
                ip: $jetpackIp,
                method: 'POST',
                uri: '/xmlrpc.php',
                headers: ['host' => $validHost],
                server: [
                    'HTTP_HOST'      => $validHost,
                    'REQUEST_METHOD' => 'POST',
                    'REQUEST_URI'    => '/xmlrpc.php',
                    'REMOTE_ADDR'    => $jetpackIp,
                ],
                userAgent: 'Mozilla/5.0'
            );
            $plainVerdict = $coreGuard->evaluate_runtime_request($plainXmlrpcCtx);
            $this->assertNotNull($plainVerdict);
            $this->assertSame('WAF-XMLRPC-DISABLED', $plainVerdict->ruleId);

            // 6. Disabling waf_allow_jetpack_xmlrpc cleanly blocks Jetpack XML-RPC requests again
            $settings['waf_allow_jetpack_xmlrpc'] = false;
            update_option('webcareproscan_settings', $settings);
            SettingsManager::reset_settings_cache();

            $disabledPassVerdict = $coreGuard->evaluate_runtime_request($jetpackCtx);
            $this->assertNotNull($disabledPassVerdict);
            $this->assertSame('WAF-XMLRPC-DISABLED', $disabledPassVerdict->ruleId);

            // 7. Learning mode logs XML-RPC access without returning a terminal 403 block verdict
            $settings['waf_mode'] = 'learning';
            update_option('webcareproscan_settings', $settings);
            SettingsManager::reset_settings_cache();
            $this->assertNull($coreGuard->evaluate_runtime_request($plainXmlrpcCtx), 'Learning mode must not return a terminal 403 verdict.');
        } finally {
            BehavioralCampaignEngine::reset_bucket_for_testing($jetpackIp);
            BehavioralCampaignEngine::reset_bucket_for_testing($spoofedIp);
            BlocklistRepository::remove_blocked_ip($jetpackIp);
            BlocklistRepository::remove_blocked_ip($spoofedIp);
        }
    }
}
