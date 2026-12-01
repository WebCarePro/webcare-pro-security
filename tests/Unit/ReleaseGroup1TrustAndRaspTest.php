<?php
declare(strict_types=1);

namespace WebCareProScanner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WebCareProScanner\Contracts\RequestContext;
use WebCareProScanner\Firewall\Core\ClientIpResolver;
use WebCareProScanner\Firewall\Core\CommerceSessionGuard;
use WebCareProScanner\Firewall\Evaluators\ProtocolAndBotEvaluator;
use WebCareProScanner\Firewall\MicroWafCompiler;
use WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine;

class ReleaseGroup1TrustAndRaspTest extends TestCase {

    /** @var string[] */
    private array $tempPathsToClean = [];

    protected function setUp(): void {
        parent::setUp();
        if (function_exists('webcare_purge_test_storage')) {
            webcare_purge_test_storage();
        }
        $GLOBALS['wp_mock_options'] = [];
        RuntimeSqlRaspEngine::reset_runtime_auth_state();
        ClientIpResolver::reset_cache();
        $_GET    = [];
        $_POST   = [];
        $_SERVER = ['HTTP_HOST' => 'example.com', 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/'];
        $pluginRoot = defined('WP_PLUGIN_DIR') ? rtrim(str_replace('\\', '/', WP_PLUGIN_DIR), '/') : '';
        if ($pluginRoot !== '' && !is_dir($pluginRoot)) {
            mkdir($pluginRoot, 0777, true);
        }
    }

    protected function tearDown(): void {
        foreach (array_reverse($this->tempPathsToClean) as $path) {
            if (is_file($path)) {
                @unlink($path);
            } elseif (is_dir($path)) {
                @rmdir($path);
            }
        }
        $this->tempPathsToClean = [];
        RuntimeSqlRaspEngine::reset_runtime_auth_state();
        ClientIpResolver::reset_cache();
        parent::tearDown();
    }

    private function createTempFile(string $fullPath): string {
        $dir = dirname($fullPath);
        if (!is_dir($dir)) {
            $partsToTrack = [];
            $cur = $dir;
            while ($cur !== '' && !is_dir($cur) && $cur !== dirname($cur)) {
                $partsToTrack[] = $cur;
                $cur = dirname($cur);
            }
            mkdir($dir, 0777, true);
            foreach (array_reverse($partsToTrack) as $createdDir) {
                $this->tempPathsToClean[] = $createdDir;
            }
        }
        file_put_contents($fullPath, "<?php\n");
        $this->tempPathsToClean[] = $fullPath;
        return $fullPath;
    }

    public function test_logged_in_subscriber_cannot_mutate_admin_other_customer_or_unverified_self_password(): void {
        $admin = new \WP_User(1, 'admin');
        $admin->roles = ['administrator'];
        $subscriber = new \WP_User(42, 'subscriber42');
        $subscriber->roles = ['subscriber'];
        $otherCustomer = new \WP_User(43, 'customer43');
        $otherCustomer->roles = ['customer'];

        $GLOBALS['wp_mock_users'] = [
            1  => $admin,
            42 => $subscriber,
            43 => $otherCustomer,
        ];
        $GLOBALS['wp_mock_current_user'] = $subscriber;
        unset($GLOBALS['wp_mock_current_user_can']);

        $coreUserFile = $this->createTempFile(ABSPATH . 'wp-includes/user.php');
        if (!function_exists('wcp_test_emit_signon_cookie')) {
            $corePluggable = $this->createTempFile(ABSPATH . 'wp-includes/pluggable.php');
            file_put_contents(
                $corePluggable,
                "<?php\nfunction wcp_test_emit_signon_cookie(int \$uid): void {\n    \\WebCareProScanner\\Firewall\\NextGen\\RuntimeSqlRaspEngine::observe_verified_signon_cookie('tok', time() + 3600, time() + 3600, \$uid, 'auth', 'sess');\n}\n"
            );
            require_once $corePluggable;
        }
        $coreFrames   = [['file' => $coreUserFile, 'function' => 'wp_update_user']];

        // 1. Subscriber tries to overwrite Administrator password via Core-origin SQL -> MUST fail closed
        $this->assertFalse(
            RuntimeSqlRaspEngine::is_legitimate_users_table_mutation(
                "UPDATE wp_users SET user_pass = '\$wp\$2y\$10\$attackerhash' WHERE ID = 1",
                $coreFrames
            )
        );

        // 2. Subscriber tries to overwrite another Customer's password via Core-origin SQL -> MUST fail closed
        $this->assertFalse(
            RuntimeSqlRaspEngine::is_legitimate_users_table_mutation(
                "UPDATE wp_users SET user_pass = '\$wp\$2y\$10\$attackerhash' WHERE ID = 43",
                $coreFrames
            )
        );

        // 3. Subscriber tries to overwrite their OWN password WITHOUT password check / reset verification -> MUST fail closed
        $this->assertFalse(
            RuntimeSqlRaspEngine::is_legitimate_users_table_mutation(
                "UPDATE wp_users SET user_pass = '\$wp\$2y\$10\$attackerhash' WHERE ID = 42",
                $coreFrames
            )
        );

        // 4. Plugin-triggered wp_set_auth_cookie() alone MUST NOT authorize self user_pass updates (G1.2)
        \wcp_test_emit_signon_cookie(42);
        $this->assertFalse(
            RuntimeSqlRaspEngine::is_legitimate_users_table_mutation(
                "UPDATE wp_users SET user_pass = '\$wp\$2y\$10\$forgedhash' WHERE ID = 42",
                $coreFrames
            ),
            'Bare wp_set_auth_cookie() without verified password/2FA/WebAuthn/SSO auth transition must NOT permit user_pass writes.'
        );

        // 5. Explicitly opted-in verified authentication transition (or Core wp_check_password) DOES authorize self user_pass change
        add_filter('webcareproscan_rasp_verified_auth_transition', static fn($ok, $uid) => ((int) $uid === 42), 10, 2);
        RuntimeSqlRaspEngine::observe_verified_wp_login('subscriber42', $subscriber);
        $this->assertTrue(
            RuntimeSqlRaspEngine::is_legitimate_users_table_mutation(
                "UPDATE wp_users SET user_pass = '\$wp\$2y\$10\$newrealhash' WHERE ID = 42",
                $coreFrames
            )
        );
    }

    public function test_woocommerce_checkout_login_activation_key_clear_remains_allowed_when_verified(): void {
        $customer = new \WP_User(77, 'shopper77');
        $customer->roles = ['customer'];
        $GLOBALS['wp_mock_users'] = [77 => $customer];
        $GLOBALS['wp_mock_current_user'] = $customer;
        unset($GLOBALS['wp_mock_current_user_can']);

        $wcHandler = $this->createTempFile(WP_PLUGIN_DIR . '/woocommerce/includes/class-wc-form-handler.php');
        $frames    = [['file' => $wcHandler, 'function' => 'process_login']];

        // Simulate successful wp_set_auth_cookie() / login inside WooCommerce checkout login flow
        if (!function_exists('wcp_test_emit_signon_cookie')) {
            $corePluggable = $this->createTempFile(ABSPATH . 'wp-includes/pluggable.php');
            file_put_contents(
                $corePluggable,
                "<?php\nfunction wcp_test_emit_signon_cookie(int \$uid): void {\n    \\WebCareProScanner\\Firewall\\NextGen\\RuntimeSqlRaspEngine::observe_verified_signon_cookie('tok', time() + 3600, time() + 3600, \$uid, 'auth', 'sess');\n}\n"
            );
            require_once $corePluggable;
        }
        \wcp_test_emit_signon_cookie(77);

        $this->assertTrue(
            RuntimeSqlRaspEngine::is_legitimate_users_table_mutation(
                "UPDATE wp_users SET user_activation_key = '' WHERE ID = 77",
                $frames
            )
        );

        // Without prior password/signon verification in the same request, activation clear MUST fail
        RuntimeSqlRaspEngine::reset_runtime_auth_state();
        $this->assertFalse(
            RuntimeSqlRaspEngine::is_legitimate_users_table_mutation(
                "UPDATE wp_users SET user_activation_key = '' WHERE ID = 77",
                $frames
            )
        );
    }

    public function test_sql_rasp_detects_ctes_dml_modifiers_and_schema_qualified_tables(): void {
        $coreUser = new \WP_User(1, 'admin');
        $coreUser->roles = ['administrator'];
        $GLOBALS['wp_mock_users'] = [1 => $coreUser];

        // Nested / recursive CTE UPDATE targeting wp_users
        $this->assertSame(
            'UNAUTH_USERS_TABLE_MUTATION',
            RuntimeSqlRaspEngine::detect_sql_anomaly(
                "WITH RECURSIVE cte(n) AS (SELECT 1), c2 AS (SELECT (1+1)) UPDATE wp_users SET user_pass = 'pwned' WHERE ID = 1"
            )
        );

        // DML priority modifiers + schema-qualified table targeting wp_users
        $this->assertSame(
            'UNAUTH_USERS_TABLE_MUTATION',
            RuntimeSqlRaspEngine::detect_sql_anomaly(
                "UPDATE LOW_PRIORITY IGNORE `prod_db`.`wp_users` SET user_pass = 'pwned' WHERE ID = 1"
            )
        );

        // INSERT HIGH_PRIORITY IGNORE INTO schema.wp_users
        $this->assertSame(
            'UNAUTH_USERS_TABLE_MUTATION',
            RuntimeSqlRaspEngine::detect_sql_anomaly(
                "INSERT HIGH_PRIORITY IGNORE INTO `prod_db`.`wp_users` (`user_login`, `user_pass`) VALUES ('evil', 'hash')"
            )
        );

        // CTE-prefixed DELETE FROM wp_posts without top-level WHERE (CTE has WHERE inside parens!)
        $this->assertSame(
            'UNAUTH_MASS_POST_DELETE',
            RuntimeSqlRaspEngine::detect_sql_anomaly(
                "WITH harmless AS (SELECT 1 WHERE 1=1) DELETE QUICK IGNORE FROM wp_posts"
            )
        );

        // CTE-prefixed critical wp_options mutation
        $this->assertSame(
            'UNAUTH_CRITICAL_OPTION_SQL_MUTATION',
            RuntimeSqlRaspEngine::detect_sql_anomaly(
                "WITH c AS (SELECT 1) UPDATE LOW_PRIORITY wp_options SET option_value = 'administrator' WHERE option_name = 'default_role'"
            )
        );

        // Multi-table UPDATE JOIN targeting wp_users as secondary table MUST invoke UNAUTH_USERS_TABLE_MUTATION (G1.1)
        $this->assertSame(
            'UNAUTH_USERS_TABLE_MUTATION',
            RuntimeSqlRaspEngine::detect_sql_anomaly(
                "UPDATE wp_plugin_cache c JOIN wp_users u ON u.ID = c.user_id SET u.user_pass = 'attacker_hash' WHERE u.ID = 1"
            )
        );

        // Multi-table comma-join UPDATE & multi-table DELETE targeting wp_users MUST also be caught
        $this->assertSame(
            'UNAUTH_USERS_TABLE_MUTATION',
            RuntimeSqlRaspEngine::detect_sql_anomaly(
                "UPDATE wp_plugin_cache c, wp_users u SET u.user_pass = 'pwn' WHERE u.ID = 1"
            )
        );
        $this->assertSame(
            'UNAUTH_USERS_TABLE_MUTATION',
            RuntimeSqlRaspEngine::detect_sql_anomaly(
                "DELETE u FROM wp_plugin_cache c INNER JOIN wp_users u ON u.ID = c.user_id WHERE u.ID = 1"
            )
        );

        // >32 CTE definitions (33 CTEs) before UPDATE wp_users MUST fail closed with OVERSIZED_DML_CTE_LIMIT
        $cte33 = [];
        for ($i = 1; $i <= 33; $i++) {
            $cte33[] = "c{$i} AS (SELECT 1)";
        }
        $this->assertSame(
            'OVERSIZED_DML_CTE_LIMIT',
            RuntimeSqlRaspEngine::detect_sql_anomaly(
                'WITH ' . implode(', ', $cte33) . " UPDATE wp_users SET user_pass = 'pwn' WHERE ID = 1"
            )
        );

        // >64 KB CTE prelude before sensitive DML MUST fail closed cleanly; benign huge SELECT stays null
        $hugePadding = str_repeat('a + ', 18000) . '1';
        $this->assertSame(
            'OVERSIZED_OR_INCOMPLETE_CTE_DML',
            RuntimeSqlRaspEngine::detect_sql_anomaly(
                "WITH pad AS (SELECT {$hugePadding}) UPDATE wp_users SET user_pass = 'pwn' WHERE ID = 1"
            )
        );
        $hugeInList = implode(', ', range(1, 15000));
        $this->assertNull(
            RuntimeSqlRaspEngine::detect_sql_anomaly("SELECT ID FROM wp_posts WHERE ID IN ({$hugeInList})"),
            'Large benign read-only SELECT IN(...) queries must never false-positive.'
        );
    }

    public function test_commerce_form_webhook_substring_and_dormant_path_bypasses_are_blocked(): void {
        // Spoofed commerce query parameters on system endpoints must NEVER pass
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $this->assertFalse(CommerceSessionGuard::is_commerce_or_membership_request('/wp-login.php?wc-ajax=1'));
        $this->assertFalse(CommerceSessionGuard::is_commerce_or_membership_request('/wp-login.php?wc-api=1'));
        $this->assertFalse(CommerceSessionGuard::is_commerce_or_membership_request('/wp-json/wp/v2/users?wc-ajax=1'));
        $this->assertFalse(CommerceSessionGuard::is_commerce_or_membership_request('/?paypal_ipn=1'));

        // Unverified webhook signature header from arbitrary IP must NEVER grant exemption
        $_SERVER['REMOTE_ADDR'] = '198.51.100.77';
        $_SERVER['HTTP_X_WC_WEBHOOK_SIGNATURE'] = 'forged-signature';
        $this->assertFalse(CommerceSessionGuard::is_commerce_or_membership_request('/wp-json/wc/store/fake?wc-api=test'));
        $this->assertFalse(CommerceSessionGuard::is_commerce_or_membership_request('/wp-json/mollie/v1/webhook?wc-api=1'));

        // Spoofed form GET / POST parameters on system routes must NEVER grant form exemptions
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_SERVER['QUERY_STRING'] = 'contact-form-7=1&_wpcf7=1';
        $this->assertFalse(CommerceSessionGuard::is_form_submission_request('/wp-admin/admin-ajax.php?contact-form-7=1'));
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $_POST['_wpcf7'] = '1';
        $_POST['_wpcf7_unit_tag'] = 'u1';
        $this->assertFalse(CommerceSessionGuard::is_form_submission_request('/wp-login.php'));
        $this->assertFalse(CommerceSessionGuard::is_form_submission_request('/xmlrpc.php'));

        // Empty User-Agent with ?wc-api=1 targeting wp-admin MUST NOT bypass WAF-EMPTY-UA
        $GLOBALS['wp_mock_options']['webcareproscan_settings'] = [
            'waf_enabled'                => true,
            'waf_mode'                   => 'enabled',
            'waf_block_empty_user_agent' => true,
        ];
        if (class_exists('\\WebCareProScanner\\System\\SettingsManager') && method_exists('\\WebCareProScanner\\System\\SettingsManager', 'reset_settings_cache')) {
            \WebCareProScanner\System\SettingsManager::reset_settings_cache();
        }
        $evaluator = new ProtocolAndBotEvaluator();
        $emptyUaCtx = new RequestContext(
            ip: '198.51.100.88',
            method: 'GET',
            uri: '/wp-admin/?wc-api=1',
            userAgent: '',
            queryParams: ['wc-api' => '1']
        );
        $verdict = $evaluator->evaluate_runtime_request($emptyUaCtx);
        $this->assertNotNull($verdict);
        $this->assertSame('WAF-EMPTY-USER-AGENT', $verdict->ruleId);

        // Dormant surface evasion via double-slashes, dot-segments, and dotted plugin slugs MUST still block
        $GLOBALS['wp_mock_options']['webcareproscan_caf_lock_dormant_surface'] = true;
        $GLOBALS['wp_mock_options']['webcareproscan_caf_stack_snapshot'] = [
            'inactive_plugins' => ['my.inactive.plugin' => true],
        ];
        $dormantCtx = new RequestContext(
            ip: '198.51.100.89',
            method: 'GET',
            uri: '///wp-content/./plugins/my.inactive.plugin/vuln.php',
            userAgent: 'Mozilla/5.0'
        );
        $dormantVerdict = $evaluator->evaluate_runtime_request($dormantCtx);
        $this->assertNotNull($dormantVerdict);
        $this->assertSame('WAF-CAF-DORMANT-SURFACE', $dormantVerdict->ruleId);
    }

    public function test_cloudflare_origin_secret_failure_never_falls_back_to_xff_and_syncs_micro_waf_parity(): void {
        $GLOBALS['wp_mock_options']['webcareproscan_settings'] = [
            'waf_enabled'                     => true,
            'cloudflare_enabled'              => true,
            'waf_cloudflare_proxy_trust_mode' => 'enabled',
            'waf_cloudflare_origin_secret'    => 'super-secret-edge-token',
        ];

        // Cloudflare peer sends invalid origin secret AND a forged X-Forwarded-For header
        $_SERVER['REMOTE_ADDR']          = '104.16.0.10';
        $_SERVER['HTTP_CF_RAY']          = '8f1234abcd-LAX';
        $_SERVER['HTTP_CF_CONNECTING_IP']= '198.51.100.50';
        $_SERVER['HTTP_X_ORIGIN_SECRET'] = 'wrong-secret';
        $_SERVER['HTTP_X_FORWARDED_FOR'] = '1.2.3.4';
        ClientIpResolver::reset_cache();

        $resolved = ClientIpResolver::get_client_ip();
        $contract = ClientIpResolver::get_trust_contract();

        // Must NEVER fall through to 1.2.3.4 or trust 198.51.100.50
        $this->assertSame('104.16.0.10', $resolved);
        $this->assertSame('104.16.0.10', $contract['remote_peer_ip']);
        $this->assertSame('', $contract['verified_client_ip']);
        $this->assertSame('unverified_cf', $contract['proxy_trust_state']);
        $this->assertFalse(ClientIpResolver::is_client_identity_verified());

        // Valid origin secret restores trust cleanly
        $_SERVER['HTTP_X_ORIGIN_SECRET'] = 'super-secret-edge-token';
        ClientIpResolver::reset_cache();
        $this->assertSame('198.51.100.50', ClientIpResolver::get_client_ip());
        $this->assertTrue(ClientIpResolver::is_client_identity_verified());
        $this->assertSame('trusted_cf', ClientIpResolver::get_trust_contract()['proxy_trust_state']);

        // Compiled Micro-WAF must enforce origin secret HMAC & prevent XFF fallthrough on CF peers
        MicroWafCompiler::compile();
        $compiled = (string) file_get_contents(MicroWafCompiler::get_compiled_file_path());
        $this->assertStringContainsString('$cf_secret_hmac =', $compiled);
        $this->assertStringContainsString("elseif (!\$is_cf_ip && (\$is_custom_proxy || \$is_local_proxy))", $compiled);
        $this->assertStringContainsString("\$pre_cf_verified ? strtoupper((string) (\$_SERVER['HTTP_CF_IPCOUNTRY']", $compiled);

        // Disabled trust mode or missing CF-Connecting-IP on Cloudflare peer MUST resolve unverified_cf + empty verified IP,
        // return false from is_client_identity_verified() & is_trusted_cloudflare_request(), and never poison visitor buckets (G1.3).
        $GLOBALS['wp_mock_options']['webcareproscan_settings'] = [
            'waf_enabled'                     => true,
            'cloudflare_enabled'              => false,
            'waf_cloudflare_proxy_trust_mode' => 'disabled',
            'waf_whitelisted_ips'             => '104.16.0.10',
        ];
        if (class_exists('\\WebCareProScanner\\System\\SettingsManager')) {
            \WebCareProScanner\System\SettingsManager::reset_settings_cache();
        }
        $_SERVER['REMOTE_ADDR'] = '104.16.0.10';
        unset($_SERVER['HTTP_CF_CONNECTING_IP'], $_SERVER['HTTP_X_ORIGIN_SECRET'], $_SERVER['HTTP_X_FORWARDED_FOR']);
        $_SERVER['HTTP_CF_RAY'] = '8f9999abcd-LAX';
        ClientIpResolver::reset_cache();

        $this->assertSame('104.16.0.10', ClientIpResolver::get_client_ip());
        $disabledContract = ClientIpResolver::get_trust_contract();
        $this->assertSame('unverified_cf', $disabledContract['proxy_trust_state']);
        $this->assertSame('', $disabledContract['verified_client_ip']);
        $this->assertFalse(ClientIpResolver::is_client_identity_verified());
        $this->assertFalse(ClientIpResolver::is_trusted_cloudflare_request());
        $this->assertFalse(\WebCareProScanner\Firewall\Core\AllowlistManager::is_ip_whitelisted('104.16.0.10'));

        // Edge IP behind unverified_cf must NEVER become a shared IP visitor rate-limit or ThreatScore identity
        for ($n = 0; $n < 15; $n++) {
            $rl = \WebCareProScanner\Firewall\AdaptiveRateLimiter::check_bucket_velocity('global_unv_cf_test', '104.16.0.10', 2, 60);
            $this->assertTrue($rl['allowed']);
            $this->assertTrue((bool) ($rl['unverified_cf_skipped'] ?? false));
        }
        $ts = \WebCareProScanner\Firewall\CAF\ThreatScoreTracker::record_event('104.16.0.10', 'probe_404', 25.0);
        $this->assertSame(0.0, (float) ($ts['score'] ?? -1.0));

        // G1.4: Arbitrary path suffix '/evil/wp-json/stripe/webhook' & spoofed '?action=wc_evil' on custom URLs must not bypass
        $this->assertFalse(ProtocolAndBotEvaluator::is_strict_payment_webhook_route('/evil/wp-json/stripe/webhook'));
        $this->assertFalse(ProtocolAndBotEvaluator::is_strict_payment_webhook_route('/checkout/?wc-api=evil'));
        $this->assertTrue(ProtocolAndBotEvaluator::is_strict_payment_webhook_route('/wp-json/stripe/webhook'));
        $this->assertSame(
            \WebCareProScanner\Firewall\NextGen\IntentChainSentinel::STAGE_UNAUTH_MUTATION,
            \WebCareProScanner\Firewall\NextGen\IntentChainSentinel::classify_stage(new RequestContext(
                ip: '198.51.100.77',
                method: 'POST',
                uri: '/wp-json/custom-plugin/v1/explode?action=wc_arbitrary_spoof',
                userAgent: 'Mozilla/5.0',
                params: ['action' => 'wc_arbitrary_spoof']
            ))
        );
    }

    public function test_commerce_velocity_guard_unverified_cf_isolation_atomicity_and_strict_wc_api_validation(): void {
        // 1. Strict wc-api & active commerce REST route validation (P3):
        // With ONLY WooCommerce core active (no Stripe/EDD/BuddyBoss plugins installed):
        $GLOBALS['wp_mock_options']['active_plugins'] = ['woocommerce/woocommerce.php'];
        \WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor::reset_runtime_cache();

        $_SERVER['REQUEST_METHOD'] = 'POST';
        $_SERVER['REQUEST_URI']    = '/?wc-api=woocommerce_nonexistent_handler';
        $this->assertFalse(CommerceSessionGuard::is_commerce_or_membership_request('/?wc-api=woocommerce_nonexistent_handler'));
        $this->assertFalse(ProtocolAndBotEvaluator::is_strict_payment_webhook_route('/?wc-api=woocommerce_nonexistent_handler'));
        $this->assertFalse(ProtocolAndBotEvaluator::is_strict_payment_webhook_route('/wc-api/wc_gateway_nonexistent'));
        $this->assertFalse(CommerceSessionGuard::is_commerce_or_membership_request('/?wc-api=wc_stripe_fake'));

        // Uninstalled plugin REST namespaces & fake sub-routes must NEVER inherit commerce exemptions (even before rest_api_init)
        $GLOBALS['wp_mock_options']['active_plugins'] = [
            'woocommerce/woocommerce.php',
            'bigcommerce/bigcommerce.php',
            'memberpress/memberpress.php',
            'suremembers/suremembers.php',
        ];
        \WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor::reset_runtime_cache();

        $_SERVER['REQUEST_METHOD'] = 'GET';
        $this->assertFalse(CommerceSessionGuard::is_commerce_or_membership_request('/wp-json/wc/store/fake'));
        $this->assertFalse(CommerceSessionGuard::is_commerce_or_membership_request('/wp-json/wc/store/v1/cart/nonexistent-handler'));
        $this->assertFalse(CommerceSessionGuard::is_commerce_or_membership_request('/wp-json/wc/store/v1/checkout/fake'));
        $this->assertFalse(CommerceSessionGuard::is_commerce_or_membership_request('/wp-json/bigcommerce/nonexistent-handler'));
        $this->assertFalse(CommerceSessionGuard::is_commerce_or_membership_request('/wp-json/suremembers/nonexistent-handler'));
        $this->assertFalse(CommerceSessionGuard::is_commerce_or_membership_request('/wp-json/mp/v1/members/nonexistent-descendant'));
        $this->assertFalse(CommerceSessionGuard::is_commerce_or_membership_request('/?rest_route=/wc/store/v1/cart/nonexistent-handler'));
        $this->assertFalse(CommerceSessionGuard::is_commerce_or_membership_request('/wp-json/edd/v1/products'));
        $this->assertFalse(CommerceSessionGuard::is_commerce_or_membership_request('/wp-json/buddyboss/v1/members'));

        // Live WP_REST_Server registered route + HTTP method enforcement (post-rest_api_init)
        $GLOBALS['wp_mock_did_action']['rest_api_init'] = 1;
        $GLOBALS['wp_rest_server'] = new class {
            public function get_routes(): array {
                return [
                    '/wc/store/v1/cart'                 => [['methods' => ['GET' => true, 'POST' => true]]],
                    '/wc/store/v1/checkout'             => [['methods' => ['GET' => true, 'POST' => true]]],
                    '/mp/v1/members/(?P<id>[\d]+)'      => [['methods' => ['GET' => true]]],
                    '/suremembers/v1/plans/(?P<id>\d+)' => [['methods' => ['GET' => true]]],
                    '/bigcommerce/v1/cart'              => [['methods' => ['GET' => true, 'POST' => true]]],
                ];
            }
        };
        try {
            $this->assertTrue(CommerceSessionGuard::is_commerce_or_membership_request('/wp-json/wc/store/v1/cart'));
            $_SERVER['REQUEST_METHOD'] = 'POST';
            $this->assertTrue(CommerceSessionGuard::is_commerce_or_membership_request('/wp-json/wc/store/v1/checkout'));
            $_SERVER['REQUEST_METHOD'] = 'DELETE';
            $this->assertFalse(CommerceSessionGuard::is_commerce_or_membership_request('/wp-json/wc/store/v1/cart'), 'Unregistered HTTP method must fail REST route check.');
            $_SERVER['REQUEST_METHOD'] = 'GET';
            $this->assertTrue(CommerceSessionGuard::is_commerce_or_membership_request('/wp-json/mp/v1/members/42'));
            $this->assertTrue(CommerceSessionGuard::is_commerce_or_membership_request('/wp-json/bigcommerce/v1/cart'));
            $this->assertFalse(CommerceSessionGuard::is_commerce_or_membership_request('/wp-json/wc/store/v1/cart/nonexistent-handler'));
            $this->assertFalse(CommerceSessionGuard::is_commerce_or_membership_request('/wp-json/wc/store/v1/checkout/fake'));
            $this->assertFalse(CommerceSessionGuard::is_commerce_or_membership_request('/wp-json/bigcommerce/nonexistent-handler'));
            $this->assertFalse(CommerceSessionGuard::is_commerce_or_membership_request('/wp-json/suremembers/nonexistent-handler'));
            $this->assertFalse(CommerceSessionGuard::is_commerce_or_membership_request('/wp-json/mp/v1/members/nonexistent-descendant'));
            $this->assertFalse(CommerceSessionGuard::is_commerce_or_membership_request('/wp-json/wc/store/v1/products'), 'Unregistered route inside active namespace must fail live REST check.');
        } finally {
            unset($GLOBALS['wp_rest_server']);
            $GLOBALS['wp_mock_did_action']['rest_api_init'] = 0;
        }

        // Canonical WooCommerce core gateway & Store API route (pre-rest_api_init) + dynamically registered hook succeed
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $this->assertTrue(CommerceSessionGuard::is_commerce_or_membership_request('/?wc-api=wc_gateway_paypal'));
        $this->assertTrue(CommerceSessionGuard::is_commerce_or_membership_request('/wp-json/wc/store/v1/cart'));
        add_action('woocommerce_api_custom_gateway_xyz', '__return_true');
        $this->assertTrue(CommerceSessionGuard::is_commerce_or_membership_request('/?wc-api=custom_gateway_xyz'));
        $this->assertTrue(ProtocolAndBotEvaluator::is_strict_payment_webhook_route('/?wc-api=custom_gateway_xyz'));

        // 2. CommerceVelocityGuard unverified Cloudflare isolation & atomic checkout/coupon counters (P2):
        $GLOBALS['wp_mock_options']['webcareproscan_settings'] = [
            'waf_enabled'                      => true,
            'cloudflare_enabled'               => false,
            'waf_cloudflare_proxy_trust_mode'  => 'disabled',
            'waf_woo_carding_protection'       => true,
            'waf_woo_checkout_max_attempts'    => 3,
            'waf_woo_carding_lockout_duration' => 30,
            'waf_woo_coupon_protection'        => true,
            'waf_woo_coupon_max_failures'      => 3,
            'waf_woo_coupon_lockout_duration'  => 15,
        ];
        \WebCareProScanner\System\SettingsManager::reset_settings_cache();
        $_SERVER['REMOTE_ADDR'] = '104.16.0.10';
        unset($_SERVER['HTTP_CF_CONNECTING_IP'], $_SERVER['HTTP_X_ORIGIN_SECRET']);
        ClientIpResolver::reset_cache();
        unset($GLOBALS['wp_mock_current_user']);

        // Anonymous unverified CF visitors never poison shared edge POP counters or trigger 30-min lockout
        for ($i = 0; $i < 6; $i++) {
            \WebCareProScanner\Firewall\Core\CommerceVelocityGuard::record_failed_checkout_attempt('Gateway error');
            \WebCareProScanner\Firewall\Core\CommerceVelocityGuard::record_failed_coupon_attempt('BADCODE', 100);
        }
        $this->assertFalse(\WebCareProScanner\Firewall\Core\CommerceVelocityGuard::check_woo_carding_lockout());
        $this->assertFalse(\WebCareProScanner\Firewall\Core\CommerceVelocityGuard::check_woo_coupon_lockout());

        // Order override IP pointing to a Cloudflare edge IP never locks out the shared POP IP either
        \WebCareProScanner\Firewall\Core\CommerceVelocityGuard::record_failed_checkout_attempt('Order failed', '104.16.0.10');
        \WebCareProScanner\Firewall\Core\CommerceVelocityGuard::record_failed_checkout_attempt('Order failed', '104.16.0.10');
        \WebCareProScanner\Firewall\Core\CommerceVelocityGuard::record_failed_checkout_attempt('Order failed', '104.16.0.10');
        $this->assertFalse(\WebCareProScanner\Firewall\Core\CommerceVelocityGuard::check_woo_carding_lockout());

        // Verified shoppers (customer 101 vs customer 102) on the same unverified CF POP get isolated counters
        $GLOBALS['wp_mock_current_user'] = new class {
            public int $ID = 101;
            public string $user_login = 'cust101';
            public array $roles = ['customer'];
            public function has_cap(string $cap): bool {
                return false;
            }
        };
        for ($i = 0; $i < 3; $i++) {
            \WebCareProScanner\Firewall\Core\CommerceVelocityGuard::record_failed_checkout_attempt('Gateway error');
            \WebCareProScanner\Firewall\Core\CommerceVelocityGuard::record_failed_coupon_attempt('COUPON_' . $i, 100);
        }
        $this->assertInstanceOf(\WP_Error::class, \WebCareProScanner\Firewall\Core\CommerceVelocityGuard::check_woo_carding_lockout());
        $this->assertInstanceOf(\WP_Error::class, \WebCareProScanner\Firewall\Core\CommerceVelocityGuard::check_woo_coupon_lockout());

        $GLOBALS['wp_mock_current_user'] = new class {
            public int $ID = 102;
            public string $user_login = 'cust102';
            public array $roles = ['customer'];
            public function has_cap(string $cap): bool {
                return false;
            }
        };
        $this->assertFalse(\WebCareProScanner\Firewall\Core\CommerceVelocityGuard::check_woo_carding_lockout(), 'Different shopper behind unverified CF POP must remain completely unaffected');
        $this->assertFalse(\WebCareProScanner\Firewall\Core\CommerceVelocityGuard::check_woo_coupon_lockout());
        unset($GLOBALS['wp_mock_current_user']);

        // Direct verified visitor IP increments atomic checkout/coupon counters cleanly & promotes to lockouts
        $_SERVER['REMOTE_ADDR'] = '198.51.100.55';
        ClientIpResolver::reset_cache();
        \WebCareProScanner\Firewall\Core\CommerceVelocityGuard::record_failed_checkout_attempt('Card declined');
        \WebCareProScanner\Firewall\Core\CommerceVelocityGuard::record_failed_checkout_attempt('Card declined');
        $this->assertSame(2, \WebCareProScanner\Firewall\AdaptiveRateLimiter::get_counter_atomic('woo_chk_fail', '198.51.100.55'));
        $this->assertFalse(\WebCareProScanner\Firewall\Core\CommerceVelocityGuard::check_woo_carding_lockout());
        \WebCareProScanner\Firewall\Core\CommerceVelocityGuard::record_failed_checkout_attempt('Card declined');
        $this->assertInstanceOf(\WP_Error::class, \WebCareProScanner\Firewall\Core\CommerceVelocityGuard::check_woo_carding_lockout());

        \WebCareProScanner\Firewall\Core\BlocklistRepository::remove_blocked_ip('198.51.100.55');
        $this->assertFalse(\WebCareProScanner\Firewall\Core\CommerceVelocityGuard::check_woo_carding_lockout());
    }

    public function testWooCommerceProcessLoginActivationKeyClearanceViaWpHookIsAuthorized(): void
    {
        RuntimeSqlRaspEngine::reset_runtime_auth_state();
        RuntimeSqlRaspEngine::reset_query_shape_cache();

        $wpRoot   = defined('ABSPATH') ? rtrim((string) ABSPATH, '/\\') : sys_get_temp_dir();
        $wcFile   = $wpRoot . '/wp-content/plugins/woocommerce/includes/class-wc-form-handler.php';
        $hookFile = $wpRoot . '/wp-includes/class-wp-hook.php';
        $wcDir    = dirname($wcFile);
        $hookDir  = dirname($hookFile);
        if (!is_dir($wcDir)) {
            mkdir($wcDir, 0777, true);
        }
        if (!is_dir($hookDir)) {
            mkdir($hookDir, 0777, true);
        }
        if (!file_exists($wcFile)) {
            file_put_contents($wcFile, "<?php\n");
        }
        if (!file_exists($hookFile)) {
            file_put_contents($hookFile, "<?php\n");
        }

        $mockUser = new class(42, 'customer42', ['customer']) extends \WP_User {
            public string $user_pass = '$P$Bmockhash42';
        };
        $GLOBALS['wp_mock_users'][42] = $mockUser;

        // Simulate verified signon cookie issuance inside wp_set_auth_cookie()
        $ref = new \ReflectionProperty(RuntimeSqlRaspEngine::class, 'verified_login_users');
        $ref->setValue(null, [42 => time()]);

        // Real PHP debug_backtrace shape when WP_Hook invokes WC_Form_Handler::process_login()
        $frames = [
            ['file' => $wcFile, 'line' => 1247, 'class' => 'wpdb', 'function' => 'update'],
            ['file' => $hookFile, 'line' => 324, 'class' => 'WC_Form_Handler', 'function' => 'process_login'],
        ];

        $sql = "UPDATE `wp_users` SET `user_activation_key` = '' WHERE `ID` = 42";
        $this->assertTrue(
            RuntimeSqlRaspEngine::is_legitimate_users_table_mutation($sql, $frames),
            'WooCommerce process_login clearing user_activation_key via WP_Hook must not trigger UNAUTH_USERS_TABLE_MUTATION.'
        );
    }
}
