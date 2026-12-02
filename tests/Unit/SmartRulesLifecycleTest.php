<?php
declare(strict_types=1);

namespace WebCareProScanner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WebCareProScanner\Advisor\SmartRuleCatalog;
use WebCareProScanner\Contracts\SmartRuleClass;
use WebCareProScanner\Firewall\Core\RequestBodyReader;
use WebCareProScanner\Firewall\FirewallEngine;
use WebCareProScanner\Firewall\NextGen\CheckoutSkimmerSentinel;
use WebCareProScanner\System\SettingsManager;

final class SmartRulesLifecycleTest extends TestCase {

    private array $origServer = [];
    private array $origPost = [];
    private mixed $origWpMockOptions = null;

    protected function setUp(): void {
        parent::setUp();
        $this->origServer        = $_SERVER;
        $this->origPost          = $_POST;
        $this->origWpMockOptions = $GLOBALS['wp_mock_options'] ?? null;

        $_SERVER = ['HTTP_HOST' => 'example.com'];
        $_POST   = [];
        $GLOBALS['wp_mock_options']    = [];
        $GLOBALS['wp_mock_transients'] = [];
        RequestBodyReader::reset();
        SettingsManager::reset_settings_cache();
    }

    protected function tearDown(): void {
        $_SERVER = $this->origServer;
        $_POST   = $this->origPost;
        if ($this->origWpMockOptions === null) {
            unset($GLOBALS['wp_mock_options']);
        } else {
            $GLOBALS['wp_mock_options'] = $this->origWpMockOptions;
        }
        RequestBodyReader::reset();
        SettingsManager::reset_settings_cache();
        parent::tearDown();
    }

    public function test_checkout_skimmer_sentinel_not_applicable_on_vanilla_site(): void {
        $sentinel = new CheckoutSkimmerSentinel();
        $expected = class_exists('WooCommerce') || class_exists('Easy_Digital_Downloads') || defined('SURECART_PLUGIN_FILE');
        $this->assertSame($expected, $sentinel->is_applicable());
        $this->assertFalse($sentinel->is_applicable(), 'CheckoutSkimmerSentinel must not unconditionally return true.');
    }

    public function test_central_management_fails_closed_on_spoofed_headers_and_verifies_rsa_signature(): void {
        update_option('active_plugins', ['worker/init.php']);
        $settings = array_merge(SettingsManager::get_defaults(), ['waf_allow_central_management' => true]);

        // Unverified spoofed signature header without matching public key -> must fail closed
        $_SERVER['HTTP_X_MWP_SIGNATURE'] = base64_encode(str_repeat('A', 96));
        $_SERVER['HTTP_X_MWP_MESSAGE_ID'] = 'msg-123';
        $this->assertFalse(
            FirewallEngine::is_verified_central_management_request('/wp-json/mwp/v1/sync', $settings),
            'Bare X-MWP-Signature header without stored RSA public key verification must be rejected.'
        );

        // Generate RSA keypair (passing Windows ephemeral config if needed)
        $cfg = ['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA];
        $res = @openssl_pkey_new($cfg);
        $tmpConf = null;
        if ($res === false && strtoupper(substr(PHP_OS, 0, 3)) === 'WIN') {
            $tmpConf = tempnam(sys_get_temp_dir(), 'wcp_openssl_cnf');
            if ($tmpConf !== false) {
                file_put_contents($tmpConf, "[req]\ndistinguished_name=dn\n[dn]\n");
                $cfg['config'] = $tmpConf;
                $res = openssl_pkey_new($cfg);
            }
        }

        try {
            $this->assertNotFalse($res, 'OpenSSL must generate an RSA test keypair.');
            $priv = '';
            openssl_pkey_export($res, $priv, null, $cfg);
            $details = openssl_pkey_get_details($res);
            $pubPem  = is_array($details) ? (string) ($details['key'] ?? '') : '';

            update_option('mwp_public_keys', [$pubPem], false);
            $payload = '{"action":"worker_sync","ts":1700000000}';
            RequestBodyReader::reset();
            RequestBodyReader::$mock_raw_body = $payload;

            $sigBin = '';
            openssl_sign($payload, $sigBin, $priv, OPENSSL_ALGO_SHA256);
            $_SERVER['HTTP_X_MWP_SIGNATURE'] = base64_encode($sigBin);

            $this->assertTrue(
                FirewallEngine::is_verified_central_management_request('/', $settings),
                'Cryptographically verified OpenSSL RSA-SHA256 ManageWP worker payload must pass.'
            );

            // Tamper payload -> must fail closed
            RequestBodyReader::reset();
            RequestBodyReader::$mock_raw_body = '{"action":"worker_sync","ts":9999999999}';
            $this->assertFalse(
                FirewallEngine::is_verified_central_management_request('/', $settings),
                'Tampered ManageWP payload must fail OpenSSL signature verification.'
            );
        } finally {
            if (is_string($tmpConf) && $tmpConf !== '' && file_exists($tmpConf)) {
                @unlink($tmpConf);
            }
        }
    }

    public function test_clean_site_smart_rule_catalog_separates_four_classes_cleanly(): void {
        update_option('active_plugins', []);
        $payload = SmartRuleCatalog::get_ui_payload(SettingsManager::get_defaults());

        $this->assertSame([], $payload['detected_rules'], 'Clean site with no plugins/themes must return zero ecosystem Smart Rules.');
        $this->assertSame(['waf_allow_uptime_monitors'], $payload['operational_rules']);
        $this->assertGreaterThanOrEqual(8, (int) $payload['universal_core_count']);
        $this->assertSame(
            'No stack-specific rules required — universal core shield active.',
            $payload['empty_state_message']
        );
        $this->assertSame('protective', SmartRuleClass::Protective->value);
        $this->assertSame('scoped_exemption', SmartRuleClass::ScopedCompatibilityExemption->value);
        $this->assertSame('optional_operational', SmartRuleClass::OptionalOperational->value);
        $this->assertSame('universal_core', SmartRuleClass::UniversalCore->value);
    }

    public function test_detected_ecosystems_auto_enable_defaults_and_respect_explicit_optout(): void {
        update_option('active_plugins', [
            'woocommerce/woocommerce.php',
            'elementor/elementor.php',
            'contact-form-7/wp-contact-form-7.php',
            'wp-graphql/wp-graphql.php',
        ]);
        update_option('webcareproscan_settings', array_merge(SettingsManager::get_defaults(), [
            'waf_ecommerce_safe_mode' => false,
            'waf_allow_page_builders' => false,
        ]));
        SettingsManager::reset_settings_cache();

        $payload = SmartRuleCatalog::get_ui_payload();
        $byKey = [];
        foreach ($payload['detected_rules'] as $row) {
            $byKey[$row['setting_key']] = $row;
        }

        $this->assertArrayHasKey('waf_ecommerce_safe_mode', $byKey);
        $this->assertArrayHasKey('waf_woo_carding_protection', $byKey);
        $this->assertArrayHasKey('waf_allow_page_builders', $byKey);
        $this->assertArrayHasKey('waf_forms_safe_mode', $byKey);
        $this->assertArrayHasKey('form_spam_protection_enabled', $byKey);
        $this->assertArrayHasKey('waf_nextgen_modern_api_enabled', $byKey);

        $this->assertTrue($byKey['waf_ecommerce_safe_mode']['enabled'], 'Commerce shield must auto-enable when WooCommerce is detected.');
        $this->assertTrue($byKey['waf_allow_page_builders']['enabled'], 'Page builder smart pass must auto-enable when Elementor is detected.');
        $this->assertTrue($byKey['waf_nextgen_modern_api_enabled']['enabled'], 'GraphQL shield must auto-enable when WPGraphQL is detected.');

        // Explicit admin opt-out must persist and survive subsequent sync_detected_defaults()
        SettingsManager::save_settings(['waf_allow_page_builders' => false]);
        $optouts = get_option(SmartRuleCatalog::OPTION_OPTOUTS, []);
        $this->assertArrayHasKey('waf_allow_page_builders', $optouts);

        $resynced = SmartRuleCatalog::sync_detected_defaults(true);
        $this->assertFalse(!empty($resynced['waf_allow_page_builders']), 'Explicit admin opt-out must prevent re-enabling on sync.');
    }

    public function test_central_management_remains_strict_opt_in_and_jetpack_requires_connection_token(): void {
        update_option('active_plugins', [
            'mainwp-child/mainwp-child.php',
            'jetpack/jetpack.php',
        ]);
        update_option('webcareproscan_settings', array_merge(SettingsManager::get_defaults(), [
            'waf_allow_central_management' => false,
            'waf_allow_jetpack_xmlrpc'     => false,
        ]));
        SettingsManager::reset_settings_cache();

        $payload = SmartRuleCatalog::get_ui_payload();
        $byKey = [];
        foreach ($payload['detected_rules'] as $row) {
            $byKey[$row['setting_key']] = $row;
        }

        $this->assertArrayHasKey('waf_allow_central_management', $byKey);
        $this->assertFalse($byKey['waf_allow_central_management']['enabled'], 'Central management pass must NEVER auto-enable.');
        $this->assertTrue($byKey['waf_allow_central_management']['strict_opt_in']);

        $this->assertArrayHasKey('waf_allow_jetpack_xmlrpc', $byKey);
        $this->assertFalse($byKey['waf_allow_jetpack_xmlrpc']['enabled'], 'Unconnected Jetpack must remain opt-in.');

        // Now connect Jetpack with blog_token -> auto-enables
        update_option('jetpack_private_options', ['blog_token' => 'abc.def']);
        $connectedPayload = SmartRuleCatalog::get_ui_payload();
        $byKey2 = [];
        foreach ($connectedPayload['detected_rules'] as $row) {
            $byKey2[$row['setting_key']] = $row;
        }
        $this->assertTrue($byKey2['waf_allow_jetpack_xmlrpc']['enabled'], 'Verified connected Jetpack must auto-enable Jetpack XML-RPC pass.');
    }

    public function test_deactivating_plugin_revokes_stale_exemption_and_hides_rule(): void {
        update_option('active_plugins', ['elementor/elementor.php']);
        update_option('webcareproscan_settings', array_merge(SettingsManager::get_defaults(), [
            'waf_allow_page_builders' => false,
        ]));
        SettingsManager::reset_settings_cache();

        $activePayload = SmartRuleCatalog::get_ui_payload();
        $this->assertCount(1, $activePayload['detected_rules']);
        $this->assertTrue($activePayload['detected_rules'][0]['enabled']);

        // Simulate plugin deactivation
        update_option('active_plugins', []);
        $afterDeactivatePayload = SmartRuleCatalog::get_ui_payload();
        $this->assertSame([], $afterDeactivatePayload['detected_rules'], 'Rule must disappear after ecosystem plugin is deactivated.');

        $settingsAfter = SettingsManager::get_settings();
        $this->assertFalse(!empty($settingsAfter['waf_allow_page_builders']), 'Deactivating Elementor must revoke stale waf_allow_page_builders exemption.');
    }

    public function test_dead_smart_rule_48_54_and_duplicate_woo_keys_purged_from_controller(): void {
        $controllerSrc = (string) file_get_contents(dirname(__DIR__, 2) . '/includes/Api/Controllers/SystemController.php');
        $this->assertStringNotContainsString('waf_smart_rule_48', $controllerSrc);
        $this->assertStringNotContainsString('waf_smart_rule_54', $controllerSrc);
        $this->assertStringNotContainsString('waf_woo_carding_max_attempts', $controllerSrc);
        $this->assertStringNotContainsString('waf_woo_reg_max_per_hour', $controllerSrc);
        $this->assertStringContainsString('waf_woo_checkout_max_attempts', $controllerSrc);
        $this->assertStringContainsString('waf_woo_reg_max_per_ip', $controllerSrc);
    }

    public function test_misleading_plugin_slugs_do_not_trigger_smart_rules_or_capabilities(): void {
        update_option('active_plugins', [
            'not-woocommerce/custom-plugin.php',
            'not-woocommerce/woocommerce.php',
            'fake-elementor/init.php',
            'my-jetpack-helper/plugin.php',
            'not-affiliate-utility/plugin.php',
            'anti-wp-graphql-cache/cache.php',
        ]);
        delete_transient(\WebCareProScanner\Firewall\Core\AffiliateSecurityEngine::TRANSIENT_AFFILIATE_STACK);
        SettingsManager::reset_settings_cache();

        $payload = SmartRuleCatalog::get_ui_payload(SettingsManager::get_defaults());
        $this->assertSame([], $payload['detected_rules'], 'Misleading non-matching plugin directories must NEVER activate ecosystem Smart Rules.');

        $stack = SmartRuleCatalog::detect_stack();
        $this->assertFalse($stack['ecosystems']['woocommerce']['detected'] ?? true);
        $this->assertFalse($stack['ecosystems']['commerce']['detected'] ?? true);
        $this->assertFalse($stack['ecosystems']['builder']['detected'] ?? true);
        $this->assertFalse($stack['ecosystems']['jetpack']['detected'] ?? true);
        $this->assertFalse($stack['ecosystems']['affiliate']['detected'] ?? true);
        $this->assertFalse($stack['ecosystems']['graphql']['detected'] ?? true);

        $profile = \WebCareProScanner\Advisor\SiteCapabilityProfiler::profile();
        $caps    = $profile['capabilities'] ?? [];
        $this->assertFalse($caps['commerce']['detected'] ?? true);
        $this->assertFalse($caps['forms']['detected'] ?? true);
        $this->assertFalse($caps['builder']['detected'] ?? true);
        $this->assertFalse($caps['membership']['detected'] ?? true);
        $this->assertFalse($caps['lms']['detected'] ?? true);

        \WebCareProScanner\Core\CompiledStackManifest::reset_request_cache();
        $compiled = \WebCareProScanner\Core\CompiledStackManifest::compile();
        $this->assertTrue($compiled['success'] ?? false);
        \WebCareProScanner\Core\CompiledStackManifest::reset_request_cache();
        $loadedManifest = \WebCareProScanner\Core\CompiledStackManifest::load(false);
        $this->assertSame('editorial', $loadedManifest['archetype'] ?? null);
        $this->assertFalse($loadedManifest['ecosystems']['woocommerce'] ?? true);
        $this->assertFalse($loadedManifest['ecosystems']['commerce'] ?? true);
        $this->assertFalse($loadedManifest['ecosystems']['graphql'] ?? true);
        $this->assertFalse($loadedManifest['ecosystems']['affiliate'] ?? true);

        $aff = \WebCareProScanner\Firewall\Core\AffiliateSecurityEngine::get_detected_ecosystem();
        $this->assertFalse($aff['is_active'] ?? true);
    }
}
