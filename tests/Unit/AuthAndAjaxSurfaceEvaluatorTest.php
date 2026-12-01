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
use WebCareProScanner\Firewall\Core\RequestBodyReader;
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
        if (function_exists('webcare_purge_test_storage')) {
            \webcare_purge_test_storage();
        }
        \wp_set_current_user(0);
    }

    protected function tearDown(): void {
        $_SERVER = $this->origServer;
        $_GET = $this->origGet;
        $_POST = $this->origPost;
        if (function_exists('webcare_purge_test_storage')) {
            \webcare_purge_test_storage();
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

    private function buildSignedJetpackUri(
        string $rawBody = '',
        string $tokenKey = 'testjpkey',
        string $tokenSecret = 'testjpsecret',
        ?int $timestamp = null,
        string $nonce = 'nonce12345',
        string $path = '/xmlrpc.php',
        string $host = '',
        string $scheme = 'http',
        string $userId = '0'
    ): string {
        $ts       = $timestamp ?? time();
        $hostName = $host !== '' ? $host : (string) (wp_parse_url(site_url('xmlrpc.php'), PHP_URL_HOST) ?: 'example.com');
        $token    = $tokenKey . ':1:' . $userId;
        $bodyHash = $rawBody !== '' ? base64_encode(sha1($rawBody, true)) : '';

        $query = [
            'for'       => 'jetpack',
            'token'     => $token,
            'timestamp' => (string) $ts,
            'nonce'     => $nonce,
        ];
        if ($bodyHash !== '') {
            $query['body-hash'] = $bodyHash;
        }
        $baseUri = $path . '?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986);
        $signer  = new \Jetpack_Signature($tokenKey . '.' . $tokenSecret, 0);
        $sig     = $signer->sign_current_request([
            'method' => 'POST',
            'url'    => $scheme . '://' . $hostName . $baseUri,
            'body'   => ($rawBody === '' ? null : $rawBody),
        ]);
        $query['signature'] = $sig;

        return $path . '?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986);
    }

    public function test_disabled_xmlrpc_blocked_while_verified_jetpack_passes(): void {
        $evaluator = new AuthAndAjaxSurfaceEvaluator();
        $settings = SettingsManager::get_settings();
        $settings['waf_enabled'] = true;
        $settings['waf_mode'] = 'enabled';
        $settings['waf_disable_xmlrpc'] = true;
        $settings['waf_allow_jetpack_xmlrpc'] = true;
        update_option('webcareproscan_settings', $settings);
        update_option('jetpack_private_options', ['blog_token' => 'testjpkey.testjpsecret']);

        try {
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

            // 2. Official Automattic Jetpack CIDR (e.g. 192.0.64.1) with valid cryptographic HMAC signature -> passes
            $rawXml = '<?xml version="1.0"?><methodCall><methodName>jetpack.verifyAction</methodName></methodCall>';
            RequestBodyReader::$mock_raw_body = $rawXml;
            $signedUri = $this->buildSignedJetpackUri($rawXml, 'testjpkey', 'testjpsecret');
            $hostName  = (string) (wp_parse_url(site_url('xmlrpc.php'), PHP_URL_HOST) ?: 'example.com');

            $jetpackCtx = new RequestContext(
                ip: '192.0.64.1',
                method: 'POST',
                uri: $signedUri,
                headers: ['host' => $hostName]
            );
            $jetpackVerdict = $evaluator->evaluate_runtime_request($jetpackCtx);
            $this->assertNull($jetpackVerdict);
        } finally {
            RequestBodyReader::reset();
            delete_option('jetpack_private_options');
        }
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
        update_option('jetpack_private_options', ['blog_token' => 'testjpkey.testjpsecret']);
        $jetpackXml = '<?xml version="1.0"?><methodCall><methodName>jetpack.syncObject</methodName></methodCall>';
        RequestBodyReader::$mock_raw_body = $jetpackXml;
        $jetpackUri = $this->buildSignedJetpackUri($jetpackXml, 'testjpkey', 'testjpsecret', null, 'xyz999', '/xmlrpc.php', $validHost);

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
            RequestBodyReader::reset();
            delete_option('jetpack_private_options');
            BehavioralCampaignEngine::reset_bucket_for_testing($jetpackIp);
            BehavioralCampaignEngine::reset_bucket_for_testing($spoofedIp);
            BlocklistRepository::remove_blocked_ip($jetpackIp);
            BlocklistRepository::remove_blocked_ip($spoofedIp);
        }
    }

    public function test_jetpack_smart_pass_rejects_empty_stale_fake_malformed_and_non_xmlrpc_requests(): void {
        $evaluator = new AuthAndAjaxSurfaceEvaluator();
        $settings  = SettingsManager::get_settings();
        $settings['waf_enabled']               = true;
        $settings['waf_mode']                  = 'enabled';
        $settings['waf_disable_xmlrpc']        = true;
        $settings['waf_allow_jetpack_xmlrpc']  = true;
        $settings['waf_rate_limit_enabled']    = true;
        $settings['waf_rate_limit_threshold']  = 12;
        update_option('webcareproscan_settings', $settings);
        update_option('jetpack_private_options', ['blog_token' => 'testjpkey.testjpsecret']);

        $jetpackIp = '192.0.64.25';
        $hostName  = (string) (wp_parse_url(site_url('xmlrpc.php'), PHP_URL_HOST) ?: 'example.com');
        $rawXml    = '<?xml version="1.0"?><methodCall><methodName>jetpack.syncActions</methodName></methodCall>';
        $now       = time();

        try {
            RequestBodyReader::$mock_raw_body = $rawXml;
            $validSignedUri = $this->buildSignedJetpackUri($rawXml, 'testjpkey', 'testjpsecret', $now, 'nonce_01', '/xmlrpc.php', $hostName);

            // Baseline sanity: genuine signed request is allowed
            $this->assertTrue(FirewallEngine::is_verified_jetpack_request(
                $jetpackIp,
                $validSignedUri,
                $settings,
                new RequestContext(ip: $jetpackIp, method: 'POST', uri: $validSignedUri, headers: ['host' => $hostName])
            ));

            // 1. Empty timestamp fails
            $emptyTsUri = preg_replace('/timestamp=\d+/', 'timestamp=', $validSignedUri);
            $ctxEmptyTs = new RequestContext(ip: $jetpackIp, method: 'POST', uri: (string) $emptyTsUri, headers: ['host' => $hostName]);
            $this->assertFalse(FirewallEngine::is_verified_jetpack_request($jetpackIp, (string) $emptyTsUri, $settings, $ctxEmptyTs));
            $this->assertSame('WAF-XMLRPC-DISABLED', $evaluator->evaluate_runtime_request($ctxEmptyTs)?->ruleId);

            // 2. Expired / stale timestamp (> 600s old) fails
            $staleUri = $this->buildSignedJetpackUri($rawXml, 'testjpkey', 'testjpsecret', $now - 900, 'nonce_02', '/xmlrpc.php', $hostName);
            $ctxStale = new RequestContext(ip: $jetpackIp, method: 'POST', uri: $staleUri, headers: ['host' => $hostName]);
            $this->assertFalse(FirewallEngine::is_verified_jetpack_request($jetpackIp, $staleUri, $settings, $ctxStale));
            $this->assertSame('WAF-XMLRPC-DISABLED', $evaluator->evaluate_runtime_request($ctxStale)?->ruleId);

            // 3. Timestamp-only request (missing token/nonce/signature) fails
            $tsOnlyUri = '/xmlrpc.php?for=jetpack&timestamp=' . $now;
            $ctxTsOnly = new RequestContext(ip: $jetpackIp, method: 'POST', uri: $tsOnlyUri, headers: ['host' => $hostName]);
            $this->assertFalse(FirewallEngine::is_verified_jetpack_request($jetpackIp, $tsOnlyUri, $settings, $ctxTsOnly));
            $this->assertSame('WAF-XMLRPC-DISABLED', $evaluator->evaluate_runtime_request($ctxTsOnly)?->ruleId);

            // 4. Fake signature fails
            $fakeSigUri = preg_replace('/signature=[^&]+/', 'signature=AAAAFakeSignature123', $validSignedUri);
            $ctxFakeSig = new RequestContext(ip: $jetpackIp, method: 'POST', uri: (string) $fakeSigUri, headers: ['host' => $hostName]);
            $this->assertFalse(FirewallEngine::is_verified_jetpack_request($jetpackIp, (string) $fakeSigUri, $settings, $ctxFakeSig));
            $this->assertSame('WAF-XMLRPC-DISABLED', $evaluator->evaluate_runtime_request($ctxFakeSig)?->ruleId);

            // 5. Unknown token key / wrong secret fails
            $wrongSecretUri = $this->buildSignedJetpackUri($rawXml, 'testjpkey', 'wrong_secret', $now, 'nonce_03', '/xmlrpc.php', $hostName);
            $this->assertFalse(FirewallEngine::is_verified_jetpack_request(
                $jetpackIp,
                $wrongSecretUri,
                $settings,
                new RequestContext(ip: $jetpackIp, method: 'POST', uri: $wrongSecretUri, headers: ['host' => $hostName])
            ));

            // 6. Tampered body (body-hash mismatch) fails
            RequestBodyReader::reset();
            RequestBodyReader::$mock_raw_body = $rawXml . '<!-- tampered -->';
            $this->assertFalse(FirewallEngine::is_verified_jetpack_request(
                $jetpackIp,
                $validSignedUri,
                $settings,
                new RequestContext(ip: $jetpackIp, method: 'POST', uri: $validSignedUri, headers: ['host' => $hostName])
            ));
            RequestBodyReader::reset();
            RequestBodyReader::$mock_raw_body = $rawXml;

            // 7. Malformed 'for' parameters (?for=jetpack2, ?xfor=jetpack, ?for[]=jetpack) fail
            foreach (['jetpack2', 'wordpress'] as $badFor) {
                $badForUri = str_replace('for=jetpack', 'for=' . $badFor, $validSignedUri);
                $this->assertFalse(FirewallEngine::is_verified_jetpack_request(
                    $jetpackIp,
                    $badForUri,
                    $settings,
                    new RequestContext(ip: $jetpackIp, method: 'POST', uri: $badForUri, headers: ['host' => $hostName])
                ));
            }
            $xforUri = str_replace('?for=jetpack', '?xfor=jetpack', $validSignedUri);
            $this->assertFalse(FirewallEngine::is_verified_jetpack_request(
                $jetpackIp,
                $xforUri,
                $settings,
                new RequestContext(ip: $jetpackIp, method: 'POST', uri: $xforUri, headers: ['host' => $hostName])
            ));
            $arrayForUri = str_replace('for=jetpack', 'for[]=jetpack', $validSignedUri);
            $this->assertFalse(FirewallEngine::is_verified_jetpack_request(
                $jetpackIp,
                $arrayForUri,
                $settings,
                new RequestContext(ip: $jetpackIp, method: 'POST', uri: $arrayForUri, headers: ['host' => $hostName])
            ));

            // 8. Non-xmlrpc paths and non-POST methods fail even with cryptographic signature
            foreach (['/wp-json/jetpack/v4/verify', '/index.php', '/old/xmlrpc.php'] as $wrongPath) {
                $wrongPathUri = $this->buildSignedJetpackUri($rawXml, 'testjpkey', 'testjpsecret', $now, 'nonce_04', $wrongPath, $hostName);
                $this->assertFalse(FirewallEngine::is_verified_jetpack_request(
                    $jetpackIp,
                    $wrongPathUri,
                    $settings,
                    new RequestContext(ip: $jetpackIp, method: 'POST', uri: $wrongPathUri, headers: ['host' => $hostName])
                ));
            }
            $this->assertFalse(FirewallEngine::is_verified_jetpack_request(
                $jetpackIp,
                $validSignedUri,
                $settings,
                new RequestContext(ip: $jetpackIp, method: 'GET', uri: $validSignedUri, headers: ['host' => $hostName])
            ));

            // 9. Missing local secret fails closed
            delete_option('jetpack_private_options');
            $this->assertFalse(FirewallEngine::is_verified_jetpack_request(
                $jetpackIp,
                $validSignedUri,
                $settings,
                new RequestContext(ip: $jetpackIp, method: 'POST', uri: $validSignedUri, headers: ['host' => $hostName])
            ));
            update_option('jetpack_private_options', ['blog_token' => 'testjpkey.testjpsecret']);

            // 10. ProtocolAndBotEvaluator still enforces global rate cap on verified Jetpack sync bursts (unique nonces per HTTP request)
            $protocol = new ProtocolAndBotEvaluator();
            $rateHit  = null;
            for ($i = 1; $i <= 20; $i++) {
                $burstUri = $this->buildSignedJetpackUri($rawXml, 'testjpkey', 'testjpsecret', $now, 'burst_' . $i, '/xmlrpc.php', $hostName);
                $res = $protocol->evaluate_runtime_request(new RequestContext(
                    ip: $jetpackIp,
                    method: 'POST',
                    uri: $burstUri,
                    headers: [
                        'host'       => $hostName,
                        'user-agent' => 'Jetpack by WordPress.com',
                    ]
                ));
                if ($res !== null) {
                    $rateHit = $res;
                    break;
                }
            }
            $this->assertInstanceOf(WafVerdict::class, $rateHit, 'Verified Jetpack sync must still remain subject to BUCKET_GLOBAL rate limits.');

            // 11. ExploitSignatureEngine::check_xmlrpc_guard() preserves percent-encoded tokens/signatures and blocks invalid ones
            $guardSignedUri = $this->buildSignedJetpackUri($rawXml, 'testjpkey', 'testjpsecret', $now, 'guard_ok_01', '/xmlrpc.php', $hostName);
            \WebCareProScanner\Firewall\Core\ClientIpResolver::reset_cache();
            $_SERVER['REMOTE_ADDR']    = $jetpackIp;
            $_SERVER['REQUEST_METHOD'] = 'POST';
            $_SERVER['HTTP_HOST']      = $hostName;
            $_SERVER['REQUEST_URI']    = $guardSignedUri;
            ob_start();
            \WebCareProScanner\Firewall\Core\ExploitSignatureEngine::check_xmlrpc_guard();
            $allowedOut = (string) ob_get_clean();
            $this->assertSame('', $allowedOut);

            \WebCareProScanner\Firewall\Core\ClientIpResolver::reset_cache();
            $_SERVER['REQUEST_URI'] = (string) $fakeSigUri;
            ob_start();
            \WebCareProScanner\Firewall\Core\ExploitSignatureEngine::check_xmlrpc_guard();
            $blockedOut = (string) ob_get_clean();
            $this->assertStringContainsString('XML-RPC services are disabled', $blockedOut);
        } finally {
            \WebCareProScanner\Firewall\Core\ClientIpResolver::reset_cache();
            FirewallEngine::$real_ip = null;
            RequestBodyReader::reset();
            delete_option('jetpack_private_options');
        }
    }

    public function test_jetpack_smart_pass_rejects_nonce_replay_and_scopes_threat_score(): void {
        $coreGuard = new AlwaysOnCoreGuard();
        $authEval  = new AuthAndAjaxSurfaceEvaluator();
        $protoEval = new ProtocolAndBotEvaluator();
        $settings  = SettingsManager::get_defaults();
        $settings['waf_enabled']              = true;
        $settings['waf_mode']                 = 'enabled';
        $settings['waf_disable_xmlrpc']       = true;
        $settings['waf_allow_jetpack_xmlrpc'] = true;
        $settings['caf_threat_score_enabled'] = true;
        update_option('webcareproscan_settings', $settings);
        SettingsManager::reset_settings_cache();
        update_option('jetpack_private_options', ['blog_token' => 'testjpkey.testjpsecret']);

        $jetpackIp = '192.0.64.42';
        $hostName  = (string) (wp_parse_url(site_url('xmlrpc.php'), PHP_URL_HOST) ?: 'example.com');
        $rawXml    = '<?xml version="1.0"?><methodCall><methodName>jetpack.syncObject</methodName></methodCall>';
        $now       = time();

        \WebCareProScanner\Firewall\CAF\ThreatScoreTracker::reset_ip($jetpackIp);

        try {
            RequestBodyReader::$mock_raw_body = $rawXml;
            $signedUri = $this->buildSignedJetpackUri($rawXml, 'testjpkey', 'testjpsecret', $now, 'replay_nonce_1', '/xmlrpc.php', $hostName);

            // 1. Multi-layer evaluation sharing ONE RequestContext passes without double-consuming its nonce
            $singleCtx = new RequestContext(
                ip: $jetpackIp,
                method: 'POST',
                uri: $signedUri,
                headers: ['host' => $hostName, 'user-agent' => 'Jetpack by WordPress.com'],
                userAgent: 'Jetpack by WordPress.com'
            );
            $this->assertNull($coreGuard->evaluate_runtime_request($singleCtx));
            $this->assertNull($protoEval->evaluate_runtime_request($singleCtx));
            $this->assertNull($authEval->evaluate_runtime_request($singleCtx));

            // 2. Replaying the captured signed (token, timestamp, nonce) in a separate RequestContext fails closed
            $replayCtx = new RequestContext(
                ip: $jetpackIp,
                method: 'POST',
                uri: $signedUri,
                headers: ['host' => $hostName, 'user-agent' => 'Jetpack by WordPress.com'],
                userAgent: 'Jetpack by WordPress.com'
            );
            $this->assertFalse(FirewallEngine::is_verified_jetpack_request($jetpackIp, $signedUri, $settings, $replayCtx));
            $this->assertSame('WAF-XMLRPC-DISABLED', $authEval->evaluate_runtime_request($replayCtx)?->ruleId);
            $this->assertSame('WAF-XMLRPC-DISABLED', $coreGuard->evaluate_runtime_request($replayCtx)?->ruleId);

            // Direct $ctx=null replay check also rejects even with POST globals set
            $_SERVER['REQUEST_METHOD'] = 'POST';
            $_SERVER['HTTP_HOST']      = $hostName;
            $_SERVER['REQUEST_URI']    = $signedUri;
            $this->assertFalse(FirewallEngine::is_verified_jetpack_request($jetpackIp, $signedUri, $settings));

            // 3. Invalid HMAC NEVER burns an unused nonce
            $freshUri = $this->buildSignedJetpackUri($rawXml, 'testjpkey', 'testjpsecret', $now, 'unburned_nonce_2', '/xmlrpc.php', $hostName);
            $tamperedSigUri = (string) preg_replace('/signature=[^&]+/', 'signature=AAAAInvalidSignature999', $freshUri);
            $_SERVER['REQUEST_URI'] = $tamperedSigUri;
            $this->assertFalse(FirewallEngine::is_verified_jetpack_request($jetpackIp, $tamperedSigUri, $settings));
            $_SERVER['REQUEST_URI'] = $freshUri;
            $this->assertTrue(FirewallEngine::is_verified_jetpack_request($jetpackIp, $freshUri, $settings));
            // Immediate second call with $ctx=null rejects as nonce replay
            $this->assertFalse(FirewallEngine::is_verified_jetpack_request($jetpackIp, $freshUri, $settings));

            // 4. Scoped ThreatScore: moderate score (40 <= score < 85) challenges browser traffic while skipping PoW for verified Jetpack,
            // and severe ThreatScore (>= 85) STILL triggers WAF-BEHAVIORAL-THREAT-SCORE rate limit for verified Jetpack!
            \WebCareProScanner\Firewall\CAF\ThreatScoreTracker::record_event($jetpackIp, 'header_anomaly', 25.0);
            \WebCareProScanner\Firewall\CAF\ThreatScoreTracker::record_event($jetpackIp, 'header_anomaly', 25.0);

            $browserModerateVerdict = $protoEval->evaluate_runtime_request(new RequestContext(
                ip: $jetpackIp,
                method: 'GET',
                uri: '/',
                headers: ['host' => $hostName, 'user-agent' => 'Mozilla/5.0'],
                userAgent: 'Mozilla/5.0'
            ));
            $this->assertSame('WAF-THREAT-SCORE-POW-CHALLENGE', $browserModerateVerdict?->ruleId);

            $moderateUri = $this->buildSignedJetpackUri($rawXml, 'testjpkey', 'testjpsecret', $now, 'ts_moderate_1', '/xmlrpc.php', $hostName);
            $moderateCtx = new RequestContext(
                ip: $jetpackIp,
                method: 'POST',
                uri: $moderateUri,
                headers: ['host' => $hostName, 'user-agent' => 'Jetpack by WordPress.com'],
                userAgent: 'Jetpack by WordPress.com'
            );
            $this->assertNull($protoEval->evaluate_runtime_request($moderateCtx), 'Moderate ThreatScore should skip browser-only PoW challenge on verified Jetpack XML-RPC.');

            // Escalate ThreatScore >= 85 threshold -> ThreatScoreTracker must STILL rate-limit verified Jetpack traffic
            \WebCareProScanner\Firewall\CAF\ThreatScoreTracker::record_event($jetpackIp, 'header_anomaly', 25.0);
            \WebCareProScanner\Firewall\CAF\ThreatScoreTracker::record_event($jetpackIp, 'header_anomaly', 25.0);
            $severeUri = $this->buildSignedJetpackUri($rawXml, 'testjpkey', 'testjpsecret', $now, 'ts_severe_1', '/xmlrpc.php', $hostName);
            $severeCtx = new RequestContext(
                ip: $jetpackIp,
                method: 'POST',
                uri: $severeUri,
                headers: ['host' => $hostName, 'user-agent' => 'Jetpack by WordPress.com'],
                userAgent: 'Jetpack by WordPress.com'
            );
            $severeVerdict = $protoEval->evaluate_runtime_request($severeCtx);
            $this->assertInstanceOf(WafVerdict::class, $severeVerdict);
            $this->assertSame('WAF-BEHAVIORAL-THREAT-SCORE', $severeVerdict->ruleId);
            $this->assertSame(429, $severeVerdict->statusCode);

            // 5. Threat-state unavailability on verified Jetpack XML-RPC returns 429 (fail-closed API/machine fallback, not open)
            \WebCareProScanner\Firewall\CAF\ThreatScoreTracker::$simulate_lock_failure_in_tests = true;
            try {
                $unavailUri = $this->buildSignedJetpackUri($rawXml, 'testjpkey', 'testjpsecret', $now, 'ts_unavail_1', '/xmlrpc.php', $hostName);
                $unavailCtx = new RequestContext(
                    ip: $jetpackIp,
                    method: 'POST',
                    uri: $unavailUri,
                    headers: ['host' => $hostName, 'user-agent' => 'Jetpack by WordPress.com'],
                    userAgent: 'Jetpack by WordPress.com'
                );
                $unavailVerdict = $protoEval->evaluate_runtime_request($unavailCtx);
                $this->assertInstanceOf(WafVerdict::class, $unavailVerdict);
                $this->assertSame('WAF-THREAT-SCORE-UNAVAILABLE', $unavailVerdict->ruleId);
                $this->assertSame(429, $unavailVerdict->statusCode);
            } finally {
                \WebCareProScanner\Firewall\CAF\ThreatScoreTracker::$simulate_lock_failure_in_tests = false;
            }

            // 6. Real WooCommerce/Jetpack special-char token key + 3-part user_tokens + Cloudflare HTTPS proxy termination (443 -> origin 80)
            $specialKey    = 'l6&)tCv5aFfcmgj5O!VdgbPp)Ir@GeQ';
            $specialSecret = 'Zp9#mK2!qR8$wX4^vB6&nL0*yT3(uJ5)';
            update_option('jetpack_private_options', [
                'blog_token'  => $specialKey . '.' . $specialSecret,
                'user_tokens' => [1 => 'usrKey$99.usrSec!88.1'],
            ]);
            \WebCareProScanner\Firewall\CAF\ThreatScoreTracker::reset_ip($jetpackIp);

            $cfSignedUri = $this->buildSignedJetpackUri($rawXml, $specialKey, $specialSecret, $now, 'kXdoNS0Lvw', '/xmlrpc.php', $hostName, 'https', '0');
            $cfCtx = new RequestContext(
                ip: $jetpackIp,
                method: 'POST',
                uri: $cfSignedUri,
                headers: ['host' => $hostName, 'user-agent' => 'Jetpack by WordPress.com'],
                server: [
                    'HTTP_HOST'              => $hostName,
                    'SERVER_PORT'            => '80',
                    'HTTP_X_FORWARDED_PROTO' => 'https',
                    'HTTP_CF_VISITOR'        => '{"scheme":"https"}',
                    'REQUEST_METHOD'         => 'POST',
                    'REQUEST_URI'            => $cfSignedUri,
                    'REMOTE_ADDR'            => $jetpackIp,
                ],
                userAgent: 'Jetpack by WordPress.com'
            );
            $this->assertNull($coreGuard->evaluate_runtime_request($cfCtx), 'Cloudflare HTTPS-terminated Jetpack connection with special-char blog_token must pass AlwaysOnCoreGuard.');
            $this->assertNull($protoEval->evaluate_runtime_request($cfCtx));
            $this->assertNull($authEval->evaluate_runtime_request($cfCtx));

            // 3-part user_tokens (`key.secret.user_id`) also verifies cleanly
            $userSignedUri = $this->buildSignedJetpackUri($rawXml, 'usrKey$99', 'usrSec!88', $now, 'uTokNonce1', '/xmlrpc.php', $hostName, 'https', '1');
            $userCtx = new RequestContext(
                ip: $jetpackIp,
                method: 'POST',
                uri: $userSignedUri,
                headers: ['host' => $hostName, 'user-agent' => 'Jetpack by WordPress.com'],
                server: ['HTTP_HOST' => $hostName, 'SERVER_PORT' => '80', 'HTTP_X_FORWARDED_PROTO' => 'https'],
                userAgent: 'Jetpack by WordPress.com'
            );
            $this->assertNull($coreGuard->evaluate_runtime_request($userCtx));

            // 7. Simulated RequestBodyReader stream read failure MUST fail closed (never treated as valid empty body or recovered via multipart)
            $emptyBodySignedUri = $this->buildSignedJetpackUri('', $specialKey, $specialSecret, $now, 'readFailNonce1', '/xmlrpc.php', $hostName, 'https', '0');
            RequestBodyReader::reset();
            RequestBodyReader::$mock_read_failed = true;
            $_POST['_jetpack_is_multipart'] = '1';
            try {
                $readFailCtx = new RequestContext(
                    ip: $jetpackIp,
                    method: 'POST',
                    uri: $emptyBodySignedUri,
                    headers: ['host' => $hostName, 'user-agent' => 'Jetpack by WordPress.com'],
                    server: ['HTTP_HOST' => $hostName, 'SERVER_PORT' => '80', 'HTTP_X_FORWARDED_PROTO' => 'https'],
                    userAgent: 'Jetpack by WordPress.com'
                );
                $this->assertTrue(RequestBodyReader::has_read_failed());
                $this->assertFalse(FirewallEngine::is_verified_jetpack_request($jetpackIp, $emptyBodySignedUri, $settings, $readFailCtx));
                $this->assertSame('WAF-XMLRPC-DISABLED', $coreGuard->evaluate_runtime_request($readFailCtx)?->ruleId);
            } finally {
                unset($_POST['_jetpack_is_multipart']);
                RequestBodyReader::reset();
            }

            // Once stream read succeeds (genuinely empty body), the unburned nonce verifies cleanly
            RequestBodyReader::$mock_raw_body = '';
            $emptyOkCtx = new RequestContext(
                ip: $jetpackIp,
                method: 'POST',
                uri: $emptyBodySignedUri,
                headers: ['host' => $hostName, 'user-agent' => 'Jetpack by WordPress.com'],
                server: ['HTTP_HOST' => $hostName, 'SERVER_PORT' => '80', 'HTTP_X_FORWARDED_PROTO' => 'https'],
                userAgent: 'Jetpack by WordPress.com'
            );
            $this->assertNull($coreGuard->evaluate_runtime_request($emptyOkCtx));
        } finally {
            \WebCareProScanner\Firewall\CAF\ThreatScoreTracker::$simulate_lock_failure_in_tests = false;
            \WebCareProScanner\Firewall\CAF\ThreatScoreTracker::reset_ip($jetpackIp);
            \WebCareProScanner\Firewall\Core\ClientIpResolver::reset_cache();
            RequestBodyReader::reset();
            delete_option('jetpack_private_options');
        }
    }
}
