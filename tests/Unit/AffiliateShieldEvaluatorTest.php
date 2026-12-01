<?php
declare(strict_types=1);

namespace WebCareProScanner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WebCareProScanner\Api\Controllers\SystemController;
use WebCareProScanner\Contracts\RequestContext;
use WebCareProScanner\Contracts\RouteClass;
use WebCareProScanner\Contracts\WafAction;
use WebCareProScanner\Core\CompiledStackManifest;
use WebCareProScanner\Firewall\AdaptiveRateLimiter;
use WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor;
use WebCareProScanner\Firewall\Core\AffiliateSecurityEngine;
use WebCareProScanner\Firewall\Evaluators\AffiliateShieldEvaluator;
use WebCareProScanner\Firewall\FirewallEngine;
use WebCareProScanner\System\SettingsManager;

final class AffiliateShieldEvaluatorTest extends TestCase {

    protected function setUp(): void {
        parent::setUp();
        $GLOBALS['wp_mock_options'] = [];
        $GLOBALS['wp_mock_transients'] = [];
        $GLOBALS['wp_mock_filters'] = [];
        $GLOBALS['wp_mock_users'] = [];
        $GLOBALS['wp_mock_current_user'] = null;
        $GLOBALS['wp_mock_current_user_can'] = false;
        $GLOBALS['wp_mock_affiliate_wp'] = null;
        $GLOBALS['wp_mock_doing_ajax'] = false;
        $GLOBALS['wp_mock_wc_orders'] = [];
        $GLOBALS['wp_mock_wc'] = null;
        $GLOBALS['wp_mock_edd_payments'] = [];
        $GLOBALS['wp_mock_edd_payment_meta'] = [];
        $GLOBALS['wp_mock_edd_purchase_session'] = false;
        SettingsManager::reset_settings_cache();
        AdaptiveRateLimiter::$simulate_storage_contention_in_tests = false;
        AdaptiveRateLimiter::$simulate_short_write_in_tests = false;
        AdaptiveRateLimiter::$simulate_flush_failure_in_tests = false;
        AdaptiveRateLimiter::$simulate_rename_failure_in_tests = false;
        AdaptiveRateLimiter::$simulate_storage_failure_bucket_in_tests = null;
        AdaptiveRateLimiter::$simulate_commit_failure_bucket_in_tests = null;
        self::purgeRateLimitShardFiles();
        FirewallEngine::reset_client_ip_cache();
        AffiliateSecurityEngine::reset_request_state();
        AffiliateSecurityEngine::invalidate_detection_cache();
        AdaptiveFirewallAdvisor::reset_runtime_cache();
        $ref = new \ReflectionProperty(CompiledStackManifest::class, 'request_cache');
        $ref->setAccessible(true);
        $ref->setValue(null, null);
    }

    protected function tearDown(): void {
        AdaptiveRateLimiter::$simulate_storage_contention_in_tests = false;
        AdaptiveRateLimiter::$simulate_short_write_in_tests = false;
        AdaptiveRateLimiter::$simulate_flush_failure_in_tests = false;
        AdaptiveRateLimiter::$simulate_rename_failure_in_tests = false;
        AdaptiveRateLimiter::$simulate_storage_failure_bucket_in_tests = null;
        AdaptiveRateLimiter::$simulate_commit_failure_bucket_in_tests = null;
        self::purgeRateLimitShardFiles();
        FirewallEngine::reset_client_ip_cache();
        AffiliateSecurityEngine::reset_request_state();
        AffiliateSecurityEngine::invalidate_detection_cache();
        AdaptiveFirewallAdvisor::reset_runtime_cache();
        $ref = new \ReflectionProperty(CompiledStackManifest::class, 'request_cache');
        $ref->setAccessible(true);
        $ref->setValue(null, null);
        $GLOBALS['wp_mock_options'] = [];
        $GLOBALS['wp_mock_transients'] = [];
        $GLOBALS['wp_mock_filters'] = [];
        $GLOBALS['wp_mock_users'] = [];
        $GLOBALS['wp_mock_current_user'] = null;
        $GLOBALS['wp_mock_current_user_can'] = false;
        $GLOBALS['wp_mock_affiliate_wp'] = null;
        $GLOBALS['wp_mock_doing_ajax'] = false;
        $GLOBALS['wp_mock_wc_orders'] = [];
        $GLOBALS['wp_mock_wc'] = null;
        $GLOBALS['wp_mock_edd_payments'] = [];
        $GLOBALS['wp_mock_edd_payment_meta'] = [];
        $GLOBALS['wp_mock_edd_purchase_session'] = false;
        SettingsManager::reset_settings_cache();
        unset(
            $_SERVER['HTTP_USER_AGENT'],
            $_SERVER['HTTP_REFERER'],
            $_SERVER['REQUEST_METHOD'],
            $_SERVER['REMOTE_ADDR'],
            $_SERVER['HTTP_SEC_FETCH_DEST'],
            $_SERVER['HTTP_SEC_FETCH_SITE'],
            $_SERVER['HTTP_SEC_PURPOSE'],
            $_POST['affwp_user_email'],
            $_POST['user_email']
        );
        parent::tearDown();
    }

    private static function purgeRateLimitShardFiles(): void {
        $dir = rtrim((string) ($GLOBALS['wp_mock_upload_dir'] ?? ''), '/\\') . '/webcare-pro-security/rate-limits';
        if ($dir !== '/webcare-pro-security/rate-limits' && is_dir($dir)) {
            foreach (['rl_*.php*', 'claim_*.php*', 'ticket_*.php*', 'tx_*.php*'] as $pattern) {
                foreach (glob($dir . '/' . $pattern) ?: [] as $shard) {
                    @unlink($shard);
                }
            }
        }
    }

    public function test_detected_ecosystem_deduplicates_affiliate_plugin_names(): void {
        update_option('active_plugins', [
            'affiliate-wp/affiliate-wp.php',
            'affiliate-wp-lifetime-commissions/affiliate-wp-lifetime-commissions.php',
            'affiliatewp-affiliate-portal/affiliatewp-affiliate-portal.php',
        ], false);

        AffiliateSecurityEngine::invalidate_detection_cache();
        $eco = AffiliateSecurityEngine::get_detected_ecosystem();

        $this->assertTrue($eco['is_active']);
        $this->assertSame([
            'AffiliateWP Core',
            'AffiliateWP Lifetime Commissions',
            'AffiliateWP Affiliate Portal',
        ], $eco['plugins']);
        $this->assertNotContains('Affiliate Wp Lifetime Commissions', $eco['plugins']);
        $this->assertNotContains('AffiliateWP Core (Runtime)', $eco['plugins']);
    }

    public function test_compiled_manifest_unloads_affiliate_evaluator_when_absent_and_loads_when_present(): void {
        update_option('active_plugins', ['woocommerce/woocommerce.php'], false);
        CompiledStackManifest::compile();
        $manifestNoAff = CompiledStackManifest::load();

        $this->assertFalse($manifestNoAff['ecosystems']['affiliate']);
        foreach ([
            RouteClass::PublicGet->value,
            RouteClass::PublicMutation->value,
            RouteClass::Commerce->value,
            RouteClass::RestApi->value,
            RouteClass::AdminAjax->value,
        ] as $rc) {
            $this->assertNotContains(AffiliateShieldEvaluator::class, $manifestNoAff['routes'][$rc] ?? []);
        }

        update_option('active_plugins', ['affiliate-wp/affiliate-wp.php'], false);
        CompiledStackManifest::compile();
        $manifestWithAff = CompiledStackManifest::load();

        $this->assertTrue($manifestWithAff['ecosystems']['affiliate']);
        foreach ([
            RouteClass::PublicGet->value,
            RouteClass::PublicMutation->value,
            RouteClass::Commerce->value,
            RouteClass::RestApi->value,
            RouteClass::AdminAjax->value,
        ] as $rc) {
            $this->assertContains(AffiliateShieldEvaluator::class, $manifestWithAff['routes'][$rc] ?? []);
        }

        $evalMeta = $manifestWithAff['evaluators'][AffiliateShieldEvaluator::class] ?? [];
        $this->assertSame(['affiliate'], $evalMeta['capabilities'] ?? []);
    }

    public function test_evaluator_blocks_referral_injection_on_public_get_and_passes_clean_clicks(): void {
        update_option('active_plugins', ['affiliate-wp/affiliate-wp.php'], false);
        AffiliateSecurityEngine::invalidate_detection_cache();
        SettingsManager::update_setting('waf_affiliate_shield_enabled', true);
        SettingsManager::update_setting('waf_affiliate_anti_injection', true);

        $evaluator = new AffiliateShieldEvaluator();
        $this->assertSame(['affiliate'], $evaluator->get_required_capabilities());
        $this->assertContains(RouteClass::PublicGet, $evaluator->get_route_classes());

        $cleanCtx = new RequestContext(
            ip: '198.51.100.31',
            method: 'GET',
            uri: '/product/sample/?ref=179',
            queryParams: ['ref' => '179']
        );
        $this->assertNull($evaluator->evaluate_runtime_request($cleanCtx));

        $attackCtx = new RequestContext(
            ip: '198.51.100.32',
            method: 'GET',
            uri: '/product/sample/?ref=1%27%20UNION%20SELECT%201,2,3--',
            queryParams: ['ref' => "1' UNION SELECT 1,2,3--"]
        );
        $verdict = $evaluator->evaluate_runtime_request($attackCtx);
        $this->assertNotNull($verdict);
        $this->assertSame(WafAction::Block, $verdict->action);
        $this->assertSame('WAF-AFFILIATE-INJECTION', $verdict->ruleId);
    }

    public function test_setup_wizard_auto_enables_affiliate_shield_when_detected_and_disables_when_absent(): void {
        \wp_set_current_user(1);
        $GLOBALS['wp_mock_current_user_can'] = true;

        // 1. Without affiliate plugin -> Rule #43 stays disabled
        update_option('active_plugins', ['woocommerce/woocommerce.php'], false);
        $reqNoAff = new \WP_REST_Request('GET', '/webcare-pro-security/v1/wizard/status');
        $resNoAff = SystemController::get_wizard_status($reqNoAff)->get_data();

        $this->assertFalse($resNoAff['affiliate_telemetry']['is_active']);
        $this->assertFalse($resNoAff['waf_settings']['waf_affiliate_shield_enabled']);

        // 2. With affiliate plugin -> Wizard status detects it live & auto-enables Rule #43
        update_option('active_plugins', ['affiliate-wp/affiliate-wp.php'], false);
        $reqWithAff = new \WP_REST_Request('GET', '/webcare-pro-security/v1/wizard/status');
        $resWithAff = SystemController::get_wizard_status($reqWithAff)->get_data();

        $this->assertTrue($resWithAff['affiliate_telemetry']['is_active']);
        $this->assertContains('affiliate', $resWithAff['stack_snapshot']['detected_ecosystems']);
        $this->assertTrue($resWithAff['waf_settings']['waf_affiliate_shield_enabled']);
        $this->assertTrue($resWithAff['settings']['waf_affiliate_shield_enabled']);

        // 3. Explicit admin opt-out in Wizard save persists and is respected on reload
        $saveReq = new \WP_REST_Request('POST', '/webcare-pro-security/v1/wizard/save');
        $saveReq->set_header('content-type', 'application/json');
        $saveReq->set_body((string) wp_json_encode([
            'archetype'         => 'ecommerce',
            'firewall_settings' => [
                'waf_enabled'                     => true,
                'waf_affiliate_shield_enabled'    => false,
                'waf_affiliate_max_clicks_min'    => 15,
                'waf_affiliate_anti_injection'    => true,
                'waf_affiliate_reg_spam_protection' => false,
                'waf_affiliate_direct_link_armor' => true,
            ],
        ]));
        $saveRes = SystemController::save_wizard_settings($saveReq);
        $this->assertNotInstanceOf(\WP_Error::class, $saveRes);

        $resReloaded = SystemController::get_wizard_status($reqWithAff)->get_data();
        $this->assertFalse($resReloaded['waf_settings']['waf_affiliate_shield_enabled']);
        $this->assertSame(15, $resReloaded['waf_settings']['waf_affiliate_max_clicks_min']);
        $this->assertFalse($resReloaded['waf_settings']['waf_affiliate_reg_spam_protection']);
    }

    public function test_cookie_stuffing_and_prefetch_suppress_visits_without_blocking_shoppers(): void {
        update_option('active_plugins', ['affiliate-wp/affiliate-wp.php'], false);
        AffiliateSecurityEngine::invalidate_detection_cache();
        SettingsManager::save_settings([
            'waf_affiliate_shield_enabled'        => true,
            'waf_affiliate_cookie_stuffing_armor' => true,
            'waf_affiliate_enum_protection'       => false,
        ]);

        $evaluator = new AffiliateShieldEvaluator();

        // 1. Normal browser navigation must NOT be suppressed
        AffiliateSecurityEngine::reset_request_state();
        $navCtx = new RequestContext(
            ip: '198.51.100.41',
            method: 'GET',
            uri: '/shop/?ref=partner01',
            userAgent: 'Mozilla/5.0 Chrome/130.0',
            headers: ['sec-fetch-dest' => 'document', 'sec-fetch-mode' => 'navigate', 'sec-fetch-site' => 'cross-site'],
            queryParams: ['ref' => 'partner01']
        );
        $this->assertNull($evaluator->evaluate_runtime_request($navCtx));
        $this->assertFalse(AffiliateSecurityEngine::is_visit_suppressed());

        // 2. Hidden image pixel (?ref=) suppresses DB visit attribution while allowing HTTP 200
        AffiliateSecurityEngine::reset_request_state();
        $pixelCtx = new RequestContext(
            ip: '198.51.100.42',
            method: 'GET',
            uri: '/shop/?ref=999',
            userAgent: 'Mozilla/5.0 Chrome/130.0',
            headers: ['sec-fetch-dest' => 'image', 'sec-fetch-mode' => 'no-cors', 'sec-fetch-site' => 'cross-site'],
            queryParams: ['ref' => '999']
        );
        $this->assertNull($evaluator->evaluate_runtime_request($pixelCtx));
        $this->assertTrue(AffiliateSecurityEngine::is_visit_suppressed());
        $_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 Chrome/130.0';
        $this->assertFalse(AffiliateSecurityEngine::filter_affwp_is_valid_visit(true));
        $this->assertFalse(AffiliateSecurityEngine::filter_generic_visit_suppression(true));

        // 3. Speculative prefetch suppresses visit DB attribution cleanly
        AffiliateSecurityEngine::reset_request_state();
        $prefetchCtx = new RequestContext(
            ip: '198.51.100.43',
            method: 'GET',
            uri: '/product/?ref=888',
            userAgent: 'Mozilla/5.0 Chrome/130.0',
            headers: ['sec-purpose' => 'prefetch'],
            queryParams: ['ref' => '888']
        );
        $this->assertNull($evaluator->evaluate_runtime_request($prefetchCtx));
        $this->assertTrue(AffiliateSecurityEngine::is_visit_suppressed());
    }

    public function test_referral_enumeration_challenges_scraping_bots_and_self_referral_suppresses_visits(): void {
        update_option('active_plugins', ['affiliate-wp/affiliate-wp.php'], false);
        AffiliateSecurityEngine::invalidate_detection_cache();
        SettingsManager::save_settings([
            'waf_affiliate_shield_enabled'      => true,
            'waf_affiliate_max_clicks_min'      => 100,
            'waf_affiliate_enum_protection'     => true,
            'waf_affiliate_enum_max_ids_min'    => 4,
            'waf_affiliate_self_referral_guard' => true,
        ]);

        $evaluator = new AffiliateShieldEvaluator();
        $ip        = '198.51.100.55';

        // 1. Probing distinct affiliate IDs triggers WebCrypto PoW Challenge on the 4th distinct ID
        for ($i = 1; $i <= 3; $i++) {
            AffiliateSecurityEngine::reset_request_state();
            $ctx = new RequestContext(
                ip: $ip,
                method: 'GET',
                uri: "/?ref=partner{$i}",
                userAgent: 'Mozilla/5.0 Chrome/130.0',
                queryParams: ['ref' => "partner{$i}"]
            );
            $this->assertNull($evaluator->evaluate_runtime_request($ctx));
        }

        AffiliateSecurityEngine::reset_request_state();
        $enumCtx = new RequestContext(
            ip: $ip,
            method: 'GET',
            uri: '/?ref=partner4',
            userAgent: 'Mozilla/5.0 Chrome/130.0',
            queryParams: ['ref' => 'partner4']
        );
        $verdict = $evaluator->evaluate_runtime_request($enumCtx);
        $this->assertNotNull($verdict);
        $this->assertSame(WafAction::Challenge, $verdict->action);
        $this->assertSame('WAF-AFFILIATE-ENUMERATION', $verdict->ruleId);
        $this->assertTrue(AffiliateSecurityEngine::is_visit_suppressed());

        // 2. Self-referral correlation via checkout email matching tracked cookie suppresses visit without blocking order
        AffiliateSecurityEngine::reset_request_state();
        $user             = new \WP_User(77, 'alice_partner');
        $user->user_email = 'alice@partner.test';
        $GLOBALS['wp_mock_users'][77] = $user;

        $selfCheckoutCtx = new RequestContext(
            ip: '198.51.100.56',
            method: 'POST',
            uri: '/checkout/',
            userAgent: 'Mozilla/5.0 Chrome/130.0',
            cookies: ['affwp_ref' => 'alice_partner'],
            formParams: ['billing_email' => 'alice@partner.test']
        );
        $this->assertNull($evaluator->evaluate_runtime_request($selfCheckoutCtx));
        $this->assertTrue(AffiliateSecurityEngine::is_visit_suppressed());
    }

    public function test_payout_abuse_and_direct_link_referer_armor(): void {
        update_option('active_plugins', ['affiliate-wp/affiliate-wp.php'], false);
        AffiliateSecurityEngine::invalidate_detection_cache();
        SettingsManager::save_settings([
            'waf_affiliate_shield_enabled'    => true,
            'waf_affiliate_payout_abuse_guard' => true,
            'waf_affiliate_direct_link_armor' => true,
        ]);

        $evaluator = new AffiliateShieldEvaluator();

        // 1. Unauthenticated guest invoking sensitive financial AJAX handler is blocked
        $guestAjax = new RequestContext(
            ip: '198.51.100.70',
            method: 'POST',
            uri: '/wp-admin/admin-ajax.php',
            userAgent: 'Mozilla/5.0 Chrome/130.0',
            formParams: ['action' => 'affwp_pay_referral', 'referral_id' => '10']
        );
        $guestVerdict = $evaluator->evaluate_runtime_request($guestAjax);
        $this->assertNotNull($guestVerdict);
        $this->assertSame(WafAction::Block, $guestVerdict->action);
        $this->assertSame('WAF-AFFILIATE-PAYOUT-ABUSE', $guestVerdict->ruleId);

        // 2. Direct link tracking rejects missing/self Referer, Fetch Metadata mismatches, and domain mismatches
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 Chrome/130.0';
        $_SERVER['HTTP_REFERER'] = 'http://example.com/blog/';
        $this->assertFalse(AffiliateSecurityEngine::filter_affwp_direct_link_visit(true));

        $_SERVER['HTTP_REFERER'] = 'https://trusted-partner-blog.example/review/';
        $this->assertTrue(AffiliateSecurityEngine::filter_affwp_direct_link_visit(true));

        // Spoofed browser UA + external Referer but hidden pixel Fetch Metadata must drop attribution
        $_SERVER['HTTP_SEC_FETCH_DEST'] = 'image';
        $this->assertFalse(AffiliateSecurityEngine::filter_affwp_direct_link_visit(true));
        unset($_SERVER['HTTP_SEC_FETCH_DEST']);

        // Referer differing from registered affiliate domain in $args must be dropped
        $this->assertFalse(AffiliateSecurityEngine::filter_affwp_direct_link_visit(true, ['domain' => 'other-partner.example']));
        $this->assertTrue(AffiliateSecurityEngine::filter_affwp_direct_link_visit(true, ['domain' => 'trusted-partner-blog.example']));

        // 3. Logged-in subscriber and low-privilege affiliate MUST be blocked on financial AJAX actions
        $subscriberAjax = new RequestContext(
            ip: '198.51.100.71',
            method: 'POST',
            uri: '/wp-admin/admin-ajax.php',
            userAgent: 'Mozilla/5.0 Chrome/130.0',
            formParams: ['action' => 'affwp_pay_referral', 'referral_id' => '10']
        );
        $subscriberAjax->isLoggedIn = true;
        $subscriberAjax->userRoles  = ['subscriber'];
        $subscriberAjax->userCaps   = ['read'];
        $subVerdict = $evaluator->evaluate_runtime_request($subscriberAjax);
        $this->assertNotNull($subVerdict);
        $this->assertSame(WafAction::Block, $subVerdict->action);
        $this->assertSame('WAF-AFFILIATE-PAYOUT-ABUSE', $subVerdict->ruleId);

        // Regular affiliate user calling bulk payout creation MUST also be blocked
        $affiliateAjax = new RequestContext(
            ip: '198.51.100.72',
            method: 'POST',
            uri: '/wp-admin/admin-ajax.php',
            userAgent: 'Mozilla/5.0 Chrome/130.0',
            formParams: ['action' => 'affwp_ajax_bulk_pay_create_batch']
        );
        $affiliateAjax->isLoggedIn = true;
        $affiliateAjax->userRoles  = ['subscriber'];
        $affiliateAjax->userCaps   = ['read', 'affwp_view_portal'];
        $affVerdict = $evaluator->evaluate_runtime_request($affiliateAjax);
        $this->assertNotNull($affVerdict);
        $this->assertSame(WafAction::Block, $affVerdict->action);

        // Authorized payout manager (manage_payouts) passes WAF capability boundary cleanly
        $managerAjax = clone $affiliateAjax;
        $managerAjax->userCaps = ['manage_payouts'];
        $this->assertNull($evaluator->evaluate_runtime_request($managerAjax));

        // Real AffiliateWP batch AJAX actions (process_batch_request / process_batch_import) require exact per-batch capability
        $visitExporterPayoutBatch = new RequestContext(
            ip: '198.51.100.73',
            method: 'POST',
            uri: '/wp-admin/admin-ajax.php',
            userAgent: 'Mozilla/5.0 Chrome/130.0',
            formParams: ['action' => 'process_batch_request', 'batch_id' => 'generate-payouts']
        );
        $visitExporterPayoutBatch->isLoggedIn = true;
        $visitExporterPayoutBatch->userRoles  = ['affiliate_manager'];
        $visitExporterPayoutBatch->userCaps   = ['export_visit_data'];
        $payoutBatchBlocked = $evaluator->evaluate_runtime_request($visitExporterPayoutBatch);
        $this->assertNotNull($payoutBatchBlocked);
        $this->assertSame(WafAction::Block, $payoutBatchBlocked->action);

        // Authorized visit exporter running export-visits batch passes
        $visitExportAllowed = clone $visitExporterPayoutBatch;
        $visitExportAllowed->formParams = ['action' => 'process_batch_request', 'batch_id' => 'export-visits'];
        $this->assertNull($evaluator->evaluate_runtime_request($visitExportAllowed));

        // Unknown / extension batch_id requires manage_affiliate_options (blocked for export-only roles)
        $unknownImportBatch = clone $visitExporterPayoutBatch;
        $unknownImportBatch->formParams = ['action' => 'process_batch_import', 'batch_id' => 'custom-extension-import'];
        $unknownBlocked = $evaluator->evaluate_runtime_request($unknownImportBatch);
        $this->assertNotNull($unknownBlocked);
        $this->assertSame(WafAction::Block, $unknownBlocked->action);
    }

    public function test_multi_alias_enumeration_bypass_prevention_atomic_sets_and_fail_closed_buckets(): void {
        update_option('active_plugins', ['slicewp/slicewp.php'], false);
        AffiliateSecurityEngine::invalidate_detection_cache();
        SettingsManager::save_settings([
            'waf_affiliate_shield_enabled'        => true,
            'waf_affiliate_max_clicks_min'        => 100,
            'waf_affiliate_enum_protection'       => true,
            'waf_affiliate_enum_max_ids_min'      => 4,
            'waf_affiliate_reg_spam_protection'   => true,
            'waf_affiliate_payout_abuse_guard'    => true,
        ]);

        $evaluator = new AffiliateShieldEvaluator();

        // 1. Pre-registration SliceWP filter hook check (never post-creation slicewp_register_affiliate)
        AffiliateSecurityEngine::init();
        $this->assertTrue((bool) has_filter('slicewp_allow_affiliate_registration'));
        $this->assertFalse((bool) has_action('slicewp_register_affiliate'));

        $_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 Chrome/130.0';
        $_SERVER['REMOTE_ADDR']     = '198.51.100.80';
        FirewallEngine::reset_client_ip_cache();
        $blockedSliceWp = AffiliateSecurityEngine::filter_slicewp_allow_registration(true, ['email' => 'spammer@mailinator.com']);
        $this->assertFalse($blockedSliceWp);

        $allowedSliceWp = AffiliateSecurityEngine::filter_slicewp_allow_registration(true, ['email' => 'legit.partner@example.org']);
        $this->assertTrue($allowedSliceWp);

        // 2. Multi-alias decoy bypass prevented: constant ?ref=decoy + changing ?aff=s1..s3 triggers challenge!
        $ip = '198.51.100.81';
        for ($i = 1; $i <= 2; $i++) {
            AffiliateSecurityEngine::reset_request_state();
            $ctx = new RequestContext(
                ip: $ip,
                method: 'GET',
                uri: "/?ref=decoy&aff=s{$i}",
                userAgent: 'Mozilla/5.0 Chrome/130.0',
                queryParams: ['ref' => 'decoy', 'aff' => "s{$i}"]
            );
            // Request 1 records (ref:decoy, aff:s1) = 2; Request 2 adds (aff:s2) = 3 (< 4)
            $this->assertNull($evaluator->evaluate_runtime_request($ctx));
        }

        AffiliateSecurityEngine::reset_request_state();
        $decoyEnumCtx = new RequestContext(
            ip: $ip,
            method: 'GET',
            uri: '/?ref=decoy&aff=s3',
            userAgent: 'Mozilla/5.0 Chrome/130.0',
            queryParams: ['ref' => 'decoy', 'aff' => 's3']
        );
        // Adds aff:s3 -> total unique hashes = 4 (>= max_distinct 4) despite constant first param ?ref=decoy!
        $decoyVerdict = $evaluator->evaluate_runtime_request($decoyEnumCtx);
        $this->assertNotNull($decoyVerdict);
        $this->assertSame(WafAction::Challenge, $decoyVerdict->action);
        $this->assertSame('WAF-AFFILIATE-ENUMERATION', $decoyVerdict->ruleId);

        // 3. Simulated rate-limit storage contention: sensitive affiliate buckets MUST fail closed
        AdaptiveRateLimiter::$simulate_storage_contention_in_tests = true;

        $regRes = AdaptiveRateLimiter::check_bucket_velocity(AdaptiveRateLimiter::BUCKET_AFFILIATE_REG, '198.51.100.82', 3, 3600);
        $this->assertFalse($regRes['allowed']);

        $payoutRes = AdaptiveRateLimiter::check_bucket_velocity(AdaptiveRateLimiter::BUCKET_AFFILIATE_PAYOUT, '198.51.100.82', 5, 600);
        $this->assertFalse($payoutRes['allowed']);

        // SliceWP registration & Payout portal REST mutation both enforce fail-closed under contention
        $this->assertFalse(AffiliateSecurityEngine::filter_slicewp_allow_registration(true, ['email' => 'clean.applicant@example.org']));

        $portalCtx = new RequestContext(
            ip: '198.51.100.82',
            method: 'POST',
            uri: '/wp-json/affwp-portal/v1/payouts/request',
            userAgent: 'Mozilla/5.0 Chrome/130.0'
        );
        $portalCtx->isLoggedIn = true;
        $portalVerdict = $evaluator->evaluate_runtime_request($portalCtx);
        $this->assertNotNull($portalVerdict);
        $this->assertSame(WafAction::RateLimit, $portalVerdict->action);
        $this->assertSame('WAF-AFFILIATE-PAYOUT-ABUSE', $portalVerdict->ruleId);

        // Ordinary affiliate_click velocity stays shopper-safe (allowed) under contention
        $clickRes = AdaptiveRateLimiter::check_bucket_velocity('affiliate_click', '198.51.100.82', 10, 60);
        $this->assertTrue($clickRes['allowed']);
    }

    public function test_affiliatewp_nopriv_tracking_ajax_actions_including_get_affiliate_id_pass(): void {
        update_option('active_plugins', ['affiliate-wp/affiliate-wp.php'], false);
        AffiliateSecurityEngine::invalidate_detection_cache();
        CompiledStackManifest::compile();

        foreach ([
            'affwp_track_visit',
            'affwp_get_affiliate_id',
            'affwp_check_js',
            'affwp_get_direct_link_affiliate',
            'affwp_maybe_insert_paypal_referral',
            'affwp_cf7_ajax',
        ] as $affAction) {
            $this->assertTrue(
                AffiliateSecurityEngine::is_public_affiliate_ajax_action($affAction),
                "Legitimate AffiliateWP nopriv AJAX action {$affAction} must be allowlisted."
            );
        }

        // Conversion tracking can mint referrals and must NOT be unconditionally allowlisted for guests
        $this->assertFalse(
            AffiliateSecurityEngine::is_public_affiliate_ajax_action('affwp_track_conversion'),
            'affwp_track_conversion must not bypass waf_guest_ajax_policy=block unconditionally.'
        );

        $authEval = new \WebCareProScanner\Firewall\Evaluators\AuthAndAjaxSurfaceEvaluator();
        SettingsManager::save_settings([
            'waf_enabled'           => true,
            'waf_mode'              => 'enabled',
            'waf_guest_ajax_policy' => 'block',
        ]);

        $ctx = new RequestContext(
            ip: '198.51.100.88',
            method: 'POST',
            uri: '/wp-admin/admin-ajax.php',
            headers: ['referer' => 'https://example.org/ref/partner/'],
            formParams: ['action' => 'affwp_get_affiliate_id', 'affiliate' => 'partner']
        );
        $ctx->referer = 'https://example.org/ref/partner/';
        $this->assertNull($authEval->evaluate_runtime_request($ctx), 'affwp_get_affiliate_id must not trigger WAF-GUEST-AJAX-PROBE.');

        // Guest affwp_track_conversion is blocked by the Guest AJAX policy matrix when set to block
        $convGuestCtx = new RequestContext(
            ip: '198.51.100.88',
            method: 'POST',
            uri: '/wp-admin/admin-ajax.php',
            formParams: [
                'action'    => 'affwp_track_conversion',
                'affiliate' => '7',
                'amount'    => '99.00',
                'status'    => 'paid',
                'md5'       => md5('99.00paid'),
            ]
        );
        $convMatrixVerdict = $authEval->evaluate_runtime_request($convGuestCtx);
        $this->assertNotNull($convMatrixVerdict);
        $this->assertSame('WAF-GUEST-AJAX-PROBE', $convMatrixVerdict->ruleId);

        // Even under permissive guest AJAX settings, AffiliateSecurityEngine rejects legacy 32-char MD5 conversion forgeries
        $affiliateEval = new AffiliateShieldEvaluator();
        $convBypassAttempt = new RequestContext(
            ip: '198.51.100.88',
            method: 'POST',
            uri: '/wp-admin/admin-ajax.php',
            formParams: [
                'action'    => 'affwp_track_conversion',
                'affiliate' => '7',
                'amount'    => '250.00',
                'status'    => 'paid',
                'md5'       => md5('legacy-client-md5-checksum'),
            ]
        );
        $convVerdict = $affiliateEval->evaluate_runtime_request($convBypassAttempt);
        $this->assertNotNull($convVerdict);
        $this->assertSame(WafAction::Block, $convVerdict->action);
        $this->assertSame('WAF-AFFILIATE-PAYOUT-ABUSE', $convVerdict->ruleId);

        // Unregistered action still blocks cleanly in block mode
        $probeCtx = new RequestContext(
            ip: '198.51.100.88',
            method: 'POST',
            uri: '/wp-admin/admin-ajax.php',
            formParams: ['action' => 'evil_unregistered_probe']
        );
        $probeVerdict = $authEval->evaluate_runtime_request($probeCtx);
        $this->assertNotNull($probeVerdict);
        $this->assertSame('WAF-GUEST-AJAX-PROBE', $probeVerdict->ruleId);

        // Conversion verification against mock AffiliateWP installs (< 2.35.3 vs 2.36.4+ signed visits, replay, empty Referer, dynamic amount, decoupled gating)
        $trackingHelper = new class {
            public int $visitId = 42;
            public bool $signedVisit = true;
            public string $salt = 'unit-test-affwp-auth-salt';

            public function get_conversion_hash($amount, $description, $reference, $context, $status, $campaign, $type = 'sale'): string {
                $data = '';
                foreach ([(string) $amount, (string) $description, (string) $reference, (string) $context, (string) $status, (string) $campaign, (string) $type] as $val) {
                    $data .= strlen($val) . ':' . $val . '|';
                }
                return hash_hmac('sha256', $data, $this->salt);
            }

            public function get_visit_id(): int {
                return $this->visitId;
            }

            public function visit_id_is_signed($visit_id): bool {
                return $this->signedVisit && (int) $visit_id === $this->visitId;
            }

            public function get_expiration_time(): int {
                return 60;
            }
        };

        $validHmac = $trackingHelper->get_conversion_hash('49.00', 'Order #1001', '1001', 'woocommerce', 'unpaid', 'spring', 'sale');
        $baseForm = [
            'action'      => 'affwp_track_conversion',
            'amount'      => '49.00',
            'description' => 'Order #1001',
            'reference'   => '1001',
            'context'     => 'woocommerce',
            'status'      => 'unpaid',
            'campaign'    => 'spring',
            'type'        => 'sale',
            'md5'         => $validHmac,
        ];
        $origReq = $_REQUEST;

        try {
            // 1) AffiliateWP < 2.35.3 (e.g. 2.35.1) must be rejected even with 64-char HMAC
            $GLOBALS['wp_mock_affiliate_wp'] = (object) ['version' => '2.35.1', 'tracking' => $trackingHelper];
            $oldVerVerdict = $affiliateEval->evaluate_runtime_request(new RequestContext(
                ip: '198.51.100.89',
                method: 'POST',
                uri: '/wp-admin/admin-ajax.php',
                formParams: $baseForm
            ));
            $this->assertNotNull($oldVerVerdict, 'AffiliateWP < 2.35.3 must fail closed on guest conversions.');
            $this->assertSame('WAF-AFFILIATE-PAYOUT-ABUSE', $oldVerVerdict->ruleId);

            // 2) AffiliateWP 2.36.4 with forged/unsigned visit cookie must be rejected even with valid 64-char HMAC
            $GLOBALS['wp_mock_affiliate_wp'] = (object) ['version' => '2.36.4', 'tracking' => $trackingHelper];
            $trackingHelper->signedVisit = false;
            $forgedVisitVerdict = $affiliateEval->evaluate_runtime_request(new RequestContext(
                ip: '198.51.100.89',
                method: 'POST',
                uri: '/wp-admin/admin-ajax.php',
                formParams: $baseForm
            ));
            $this->assertNotNull($forgedVisitVerdict, 'Valid HMAC without signed visit cookie must be rejected.');
            $this->assertSame('WAF-AFFILIATE-PAYOUT-ABUSE', $forgedVisitVerdict->ruleId);

            // 3) Empty Referer without server-rendered ticket must fail closed (cannot bypass URL guard by omitting Referer)
            $trackingHelper->signedVisit = true;
            $emptyRefNoTicket = $affiliateEval->evaluate_runtime_request(new RequestContext(
                ip: '198.51.100.89',
                method: 'POST',
                uri: '/wp-admin/admin-ajax.php',
                formParams: $baseForm
            ));
            $this->assertNotNull($emptyRefNoTicket, 'Direct POST with empty Referer and no server ticket must fail closed.');
            $this->assertSame('WAF-AFFILIATE-PAYOUT-ABUSE', $emptyRefNoTicket->ruleId);

            // 4) Dynamic URL amount (?amount=100) blocked by default policy even after shortcode hook renders
            $_REQUEST = ['amount' => '100.00'];
            $dynHmac = $trackingHelper->get_conversion_hash('100.00', 'Dynamic', '1002', 'custom', 'pending', '', 'sale');
            AffiliateSecurityEngine::record_conversion_script_provenance([
                'amount' => '100.00', 'description' => 'Dynamic', 'reference' => '1002', 'context' => 'custom', 'status' => 'pending',
            ], $dynHmac);
            $_REQUEST = [];
            $dynBlockedVerdict = $affiliateEval->evaluate_runtime_request(new RequestContext(
                ip: '198.51.100.89',
                method: 'POST',
                uri: '/wp-admin/admin-ajax.php',
                formParams: array_merge($baseForm, ['amount' => '100.00', 'description' => 'Dynamic', 'reference' => '1002', 'context' => 'custom', 'status' => 'pending', 'campaign' => '', 'md5' => $dynHmac])
            ));
            $this->assertNotNull($dynBlockedVerdict, 'URL-supplied dynamic amount must fail closed under default strict policy.');
            $this->assertSame('WAF-AFFILIATE-PAYOUT-ABUSE', $dynBlockedVerdict->ruleId);

            // 5) Explicit opt-in (waf_affiliate_allow_dynamic_conversion_amount=true) allows URL amount with server ticket (even with empty Referer) ONCE, then replay blocks
            SettingsManager::save_settings([
                'waf_enabled'                                 => true,
                'waf_mode'                                    => 'enabled',
                'waf_affiliate_shield_enabled'                => true,
                'waf_affiliate_allow_dynamic_conversion_amount' => true,
            ]);
            SettingsManager::reset_settings_cache();
            $trackingHelper->visitId = 43;
            $_REQUEST = ['amount' => '100.00'];
            AffiliateSecurityEngine::record_conversion_script_provenance([
                'amount' => '100.00', 'description' => 'Dynamic', 'reference' => '1002', 'context' => 'custom', 'status' => 'pending',
            ], $dynHmac);
            $_REQUEST = [];
            $dynAllowedCtx = new RequestContext(
                ip: '198.51.100.89',
                method: 'POST',
                uri: '/wp-admin/admin-ajax.php',
                formParams: array_merge($baseForm, ['amount' => '100.00', 'description' => 'Dynamic', 'reference' => '1002', 'context' => 'custom', 'status' => 'pending', 'campaign' => '', 'md5' => $dynHmac])
            );
            $this->assertNull($affiliateEval->evaluate_runtime_request($dynAllowedCtx), 'Opted-in dynamic URL amount with server ticket must pass once.');
            $dynReplayVerdict = $affiliateEval->evaluate_runtime_request($dynAllowedCtx);
            $this->assertNotNull($dynReplayVerdict, 'Replayed opted-in dynamic conversion must fail atomically.');
            $this->assertSame('WAF-AFFILIATE-PAYOUT-ABUSE', $dynReplayVerdict->ruleId);

            // 6) Verify atomic replay TTL matches AffiliateWP cookie expiration (60 days > fixed 24h) in isolated claim shards
            $rfDir = new \ReflectionMethod(AdaptiveRateLimiter::class, 'get_rate_limit_storage_dir');
            $rfDir->setAccessible(true);
            $rlDir = (string) $rfDir->invoke(null);
            $claimFiles = glob($rlDir . '/claim_*.php') ?: [];
            $found60DayClaim = false;
            foreach ($claimFiles as $cf) {
                $rawClaim = (string) file_get_contents($cf);
                $decClaim = str_starts_with($rawClaim, "<?php exit; ?>\n") ? json_decode(substr($rawClaim, 15), true) : [];
                if (is_array($decClaim)) {
                    foreach ($decClaim as $rk => $rv) {
                        if (str_contains((string) $rk, 'once_affwp_conv_') && (int) ($rv['exp'] ?? 0) > time() + (45 * 86400)) {
                            $found60DayClaim = true;
                        }
                    }
                }
            }
            $this->assertTrue($found60DayClaim, 'Conversion replay reservation TTL must scale with AffiliateWP get_expiration_time() (60 days) inside claim_* shards.');

            // 7) Server-fixed conversion shortcode ticket works cleanly once (even with empty Referer), fails under storage contention, and stays enforced even when payout guard is disabled
            SettingsManager::save_settings([
                'waf_enabled'                                 => true,
                'waf_mode'                                    => 'enabled',
                'waf_affiliate_shield_enabled'                => true,
                'waf_affiliate_payout_abuse_guard'            => false,
                'waf_affiliate_allow_dynamic_conversion_amount' => false,
            ]);
            SettingsManager::reset_settings_cache();

            $trackingHelper->visitId = 44;
            AffiliateSecurityEngine::record_conversion_script_provenance([
                'amount' => '49.00', 'description' => 'Order #1001', 'reference' => '1001', 'context' => 'woocommerce', 'status' => 'unpaid',
            ], $validHmac);

            AdaptiveRateLimiter::$simulate_storage_contention_in_tests = true;
            try {
                $contendedVerdict = $affiliateEval->evaluate_runtime_request(new RequestContext(
                    ip: '198.51.100.89',
                    method: 'POST',
                    uri: '/wp-admin/admin-ajax.php',
                    formParams: $baseForm
                ));
                $this->assertNotNull($contendedVerdict, 'Conversion replay claim contention must fail closed.');
                $this->assertSame('WAF-AFFILIATE-PAYOUT-ABUSE', $contendedVerdict->ruleId);
            } finally {
                AdaptiveRateLimiter::$simulate_storage_contention_in_tests = false;
            }

            // Mint fresh ticket now that storage recovered; even with payout guard=false, forged/no-ticket fails while genuine passes once
            AffiliateSecurityEngine::record_conversion_script_provenance([
                'amount' => '49.00', 'description' => 'Order #1001', 'reference' => '1001', 'context' => 'woocommerce', 'status' => 'unpaid',
            ], $validHmac);
            $cleanCtx = new RequestContext(
                ip: '198.51.100.89',
                method: 'POST',
                uri: '/wp-admin/admin-ajax.php',
                formParams: $baseForm
            );
            $this->assertNull($affiliateEval->evaluate_runtime_request($cleanCtx), 'Verified conversion passes once when payout_abuse_guard=false.');
            $replayVerdict = $affiliateEval->evaluate_runtime_request($cleanCtx);
            $this->assertNotNull($replayVerdict, 'Replay blocks even when waf_affiliate_payout_abuse_guard=false.');
            $this->assertSame('WAF-AFFILIATE-PAYOUT-ABUSE', $replayVerdict->ruleId);
        } finally {
            $_REQUEST = $origReq;
            $GLOBALS['wp_mock_affiliate_wp'] = null;
            AdaptiveRateLimiter::$simulate_storage_contention_in_tests = false;
        }
    }

    public function test_conversion_ticket_is_visit_bound_and_cannot_be_stolen_across_visits(): void {
        SettingsManager::save_settings([
            'waf_enabled'                  => true,
            'waf_mode'                     => 'enabled',
            'waf_affiliate_shield_enabled' => true,
        ]);
        SettingsManager::reset_settings_cache();
        update_option('active_plugins', ['affiliate-wp/affiliate-wp.php'], false);
        AffiliateSecurityEngine::invalidate_detection_cache();
        CompiledStackManifest::compile();

        $affiliateEval = new AffiliateShieldEvaluator();
        $trackingHelper = new class {
            public int $visitId = 0;
            public array $signedVisits = [42 => true, 99 => true];
            public string $salt = 'visit-bound-ticket-salt';

            public function get_conversion_hash($amount, $description, $reference, $context, $status, $campaign, $type = 'sale'): string {
                $data = '';
                foreach ([(string) $amount, (string) $description, (string) $reference, (string) $context, (string) $status, (string) $campaign, (string) $type] as $val) {
                    $data .= strlen($val) . ':' . $val . '|';
                }
                return hash_hmac('sha256', $data, $this->salt);
            }

            public function get_visit_id(): int {
                return $this->visitId;
            }

            public function visit_id_is_signed($visit_id): bool {
                return !empty($this->signedVisits[(int) $visit_id]) && (int) $visit_id === $this->visitId;
            }

            public function get_expiration_time(): int {
                return 30;
            }
        };

        $sharedHmac = $trackingHelper->get_conversion_hash('10.00', 'Static Promo', '', '', 'pending', '', 'sale');
        $form = [
            'action'      => 'affwp_track_conversion',
            'amount'      => '10.00',
            'description' => 'Static Promo',
            'reference'   => '',
            'context'     => '',
            'status'      => 'pending',
            'campaign'    => '',
            'type'        => 'sale',
            'md5'         => $sharedHmac,
        ];

        try {
            $GLOBALS['wp_mock_affiliate_wp'] = (object) ['version' => '2.36.4', 'tracking' => $trackingHelper];

            // 1) Rendering without a valid signed visit ID (visitId=0 or unsigned 41) must NOT mint any ticket
            $trackingHelper->visitId = 0;
            AffiliateSecurityEngine::record_conversion_script_provenance([
                'amount' => '10.00', 'description' => 'Static Promo', 'reference' => '', 'context' => '', 'status' => 'pending',
            ], $sharedHmac);
            $trackingHelper->visitId = 99;
            $noTicketVerdict = $affiliateEval->evaluate_runtime_request(new RequestContext(
                ip: '198.51.100.89',
                method: 'POST',
                uri: '/wp-admin/admin-ajax.php',
                formParams: $form
            ));
            $this->assertNotNull($noTicketVerdict, 'Render without signed visit must never issue a usable conversion ticket.');
            $this->assertSame('WAF-AFFILIATE-PAYOUT-ABUSE', $noTicketVerdict->ruleId);

            // 2) Victim visit 42 renders shortcode and receives visit-bound ticket (42)
            $trackingHelper->visitId = 42;
            AffiliateSecurityEngine::record_conversion_script_provenance([
                'amount' => '10.00', 'description' => 'Static Promo', 'reference' => '', 'context' => '', 'status' => 'pending',
            ], $sharedHmac);

            // 3) Attacker visit 99 (different signed visit cookie!) attempts to hijack victim's shared HMAC -> MUST FAIL and NOT consume victim ticket
            $trackingHelper->visitId = 99;
            $hijackVerdict = $affiliateEval->evaluate_runtime_request(new RequestContext(
                ip: '198.51.100.90',
                method: 'POST',
                uri: '/wp-admin/admin-ajax.php',
                formParams: $form
            ));
            $this->assertNotNull($hijackVerdict, 'Signed visit 99 must not redeem conversion ticket rendered for visit 42.');
            $this->assertSame('WAF-AFFILIATE-PAYOUT-ABUSE', $hijackVerdict->ruleId);

            // 4) Original visit 42 can still redeem its intact visit-bound ticket ONCE, then replay blocks
            $trackingHelper->visitId = 42;
            $victimCtx = new RequestContext(
                ip: '198.51.100.89',
                method: 'POST',
                uri: '/wp-admin/admin-ajax.php',
                formParams: $form
            );
            $this->assertNull($affiliateEval->evaluate_runtime_request($victimCtx), 'Genuine visit 42 ticket remains intact and succeeds once.');
            $replayVerdict = $affiliateEval->evaluate_runtime_request($victimCtx);
            $this->assertNotNull($replayVerdict, 'Victim replay after ticket redemption must fail.');
            $this->assertSame('WAF-AFFILIATE-PAYOUT-ABUSE', $replayVerdict->ruleId);
        } finally {
            $GLOBALS['wp_mock_affiliate_wp'] = null;
        }
    }

    public function test_commerce_order_attribution_requires_matching_visit_or_customer_session(): void {
        SettingsManager::save_settings([
            'waf_enabled'                  => true,
            'waf_mode'                     => 'enabled',
            'waf_affiliate_shield_enabled' => true,
        ]);
        SettingsManager::reset_settings_cache();
        update_option('active_plugins', ['affiliate-wp/affiliate-wp.php'], false);
        AffiliateSecurityEngine::invalidate_detection_cache();
        CompiledStackManifest::compile();

        $affiliateEval = new AffiliateShieldEvaluator();
        $trackingHelper = new class {
            public int $visitId = 99;
            public string $salt = 'order-attr-salt';

            public function get_conversion_hash($amount, $description, $reference, $context, $status, $campaign, $type = 'sale'): string {
                $data = '';
                foreach ([(string) $amount, (string) $description, (string) $reference, (string) $context, (string) $status, (string) $campaign, (string) $type] as $val) {
                    $data .= strlen($val) . ':' . $val . '|';
                }
                return hash_hmac('sha256', $data, $this->salt);
            }

            public function get_visit_id(): int {
                return $this->visitId;
            }

            public function visit_id_is_signed($visit_id): bool {
                return (int) $visit_id === $this->visitId && $this->visitId > 0;
            }

            public function get_expiration_time(): int {
                return 30;
            }
        };

        $makeWcOrder = static function (string $status, string $total, int $customerId, int $metaVisitId, int $createdTs = 0): object {
            return new class($status, $total, $customerId, $metaVisitId, $createdTs) {
                public function __construct(
                    private string $status,
                    private string $total,
                    private int $customerId,
                    private int $metaVisitId,
                    public int $created_ts
                ) {}
                public function get_status(): string { return $this->status; }
                public function get_total(): string { return $this->total; }
                public function get_customer_id(): int { return $this->customerId; }
                public function get_meta(string $key, bool $single = true): mixed {
                    return $key === '_affwp_visit_id' ? $this->metaVisitId : '';
                }
            };
        };

        $visitTimes = [
            99  => time() - 300,
            100 => time() - 300,
            101 => time() - 300,
        ];
        $visitsRepo = new class($visitTimes) {
            public function __construct(private array $visitTimes) {}
            public function get(int $visit_id): ?object {
                if (!isset($this->visitTimes[$visit_id])) {
                    return null;
                }
                return (object) ['visit_id' => $visit_id, 'created_ts' => $this->visitTimes[$visit_id]];
            }
        };

        try {
            $GLOBALS['wp_mock_affiliate_wp'] = (object) ['version' => '2.36.4', 'tracking' => $trackingHelper, 'visits' => $visitsRepo];

            // Order 5555 is a historical order created 10 days BEFORE visit 99, owned by customer 501, with NO _affwp_visit_id meta
            $oldOrderTs = time() - 864000;
            $freshOrderTs = time() - 60;
            $GLOBALS['wp_mock_wc_orders'][5555] = $makeWcOrder('completed', '99.00', 501, 0, $oldOrderTs);
            $hmac5555 = $trackingHelper->get_conversion_hash('99.00', 'WC #5555', '5555', 'woocommerce', 'unpaid', '', 'sale');
            $ctx5555 = new RequestContext(
                ip: '198.51.100.89',
                method: 'POST',
                uri: '/wp-admin/admin-ajax.php',
                formParams: [
                    'action'      => 'affwp_track_conversion',
                    'amount'      => '99.00',
                    'description' => 'WC #5555',
                    'reference'   => '5555',
                    'context'     => 'woocommerce',
                    'status'      => 'unpaid',
                    'campaign'    => '',
                    'type'        => 'sale',
                    'md5'         => $hmac5555,
                ]
            );

            // 1) Guest without ticket & without matching _affwp_visit_id / session MUST be rejected!
            $unattributed = $affiliateEval->evaluate_runtime_request($ctx5555);
            $this->assertNotNull($unattributed, 'Unattributed WC order without ticket, visit meta, or session binding must be blocked.');
            $this->assertSame('WAF-AFFILIATE-PAYOUT-ABUSE', $unattributed->ruleId);

            // 2) Logged-in customer 501 revisiting historical pre-visit order #5555 under new signed visit 99:
            // customer ownership alone must NOT authorize ticket issuance OR conversion attribution!
            $GLOBALS['wp_mock_current_user'] = (object) ['ID' => 501, 'user_login' => 'cust501', 'roles' => ['customer']];
            AffiliateSecurityEngine::record_conversion_script_provenance([
                'amount' => '99.00', 'description' => 'WC #5555', 'reference' => '5555', 'context' => 'woocommerce', 'status' => 'unpaid',
            ], $hmac5555);
            $historicalCustomerOnly = $affiliateEval->evaluate_runtime_request($ctx5555);
            $this->assertNotNull($historicalCustomerOnly, 'Customer ownership alone on pre-visit order #5555 must NOT attribute new visit 99.');
            $this->assertSame('WAF-AFFILIATE-PAYOUT-ABUSE', $historicalCustomerOnly->ruleId);

            // 3) Order tagged with a DIFFERENT _affwp_visit_id (41 !== 99) must STILL be rejected even for logged-in customer 501
            $GLOBALS['wp_mock_wc_orders'][5555] = $makeWcOrder('completed', '99.00', 501, 41, $freshOrderTs);
            $mismatchedMeta = $affiliateEval->evaluate_runtime_request($ctx5555);
            $this->assertNotNull($mismatchedMeta, 'Order attributed to visit 41 must not authorize conversion for visit 99.');
            $this->assertSame('WAF-AFFILIATE-PAYOUT-ABUSE', $mismatchedMeta->ruleId);

            // 4) Session matching visit 99 ONLY (with DIFFERENT order_awaiting_payment=7777 or missing order ID) MUST be rejected for order #5558!
            $GLOBALS['wp_mock_wc_orders'][5558] = $makeWcOrder('processing', '88.00', 501, 0, $freshOrderTs);
            $hmac5558 = $trackingHelper->get_conversion_hash('88.00', 'WC #5558', '5558', 'woocommerce', 'unpaid', '', 'sale');
            $ctx5558 = new RequestContext(
                ip: '198.51.100.89',
                method: 'POST',
                uri: '/wp-admin/admin-ajax.php',
                formParams: [
                    'action'      => 'affwp_track_conversion',
                    'amount'      => '88.00',
                    'description' => 'WC #5558',
                    'reference'   => '5558',
                    'context'     => 'woocommerce',
                    'status'      => 'unpaid',
                    'campaign'    => '',
                    'type'        => 'sale',
                    'md5'         => $hmac5558,
                ]
            );
            $GLOBALS['wp_mock_wc'] = (object) [
                'session' => new class {
                    public array $data = ['affwp_visit_id' => 99, 'order_awaiting_payment' => 7777];
                    public function get(string $k): mixed { return $this->data[$k] ?? null; }
                },
            ];
            $sessionWrongOrder = $affiliateEval->evaluate_runtime_request($ctx5558);
            $this->assertNotNull($sessionWrongOrder, 'WC session matching visit_id but bound to a different order ID (7777 !== 5558) must be rejected.');
            $this->assertSame('WAF-AFFILIATE-PAYOUT-ABUSE', $sessionWrongOrder->ruleId);

            // Session with visit_id=99 and NO order ID must also fail
            $GLOBALS['wp_mock_wc']->session->data = ['affwp_visit_id' => 99];
            $sessionNoOrder = $affiliateEval->evaluate_runtime_request($ctx5558);
            $this->assertNotNull($sessionNoOrder, 'WC session matching visit_id without matching order_id must be rejected.');

            // 5) Active WC session binding BOTH order_awaiting_payment=5558 AND affwp_visit_id=99 (owned by logged-in customer 501) passes ONCE, then replay blocks
            $GLOBALS['wp_mock_wc']->session->data = ['affwp_visit_id' => 99, 'order_awaiting_payment' => 5558];
            $this->assertNull($affiliateEval->evaluate_runtime_request($ctx5558), 'Session binding both WC order #5558 and visit 99 passes once.');
            $this->assertNotNull($affiliateEval->evaluate_runtime_request($ctx5558), 'Replay of session-attributed WC order #5558 must block.');

            // 6) Order #5557 tagged with _affwp_visit_id = 101 whose creation timestamp predates visit 101 must STILL be rejected!
            $GLOBALS['wp_mock_current_user'] = null;
            $GLOBALS['wp_mock_wc'] = null;
            $trackingHelper->visitId = 101;
            $GLOBALS['wp_mock_wc_orders'][5557] = $makeWcOrder('completed', '35.00', 0, 101, $visitTimes[101] - 3600);
            $hmac5557 = $trackingHelper->get_conversion_hash('35.00', 'WC #5557', '5557', 'woocommerce', 'unpaid', '', 'sale');
            $preVisitOrder = $affiliateEval->evaluate_runtime_request(new RequestContext(
                ip: '198.51.100.89',
                method: 'POST',
                uri: '/wp-admin/admin-ajax.php',
                formParams: [
                    'action'      => 'affwp_track_conversion',
                    'amount'      => '35.00',
                    'description' => 'WC #5557',
                    'reference'   => '5557',
                    'context'     => 'woocommerce',
                    'status'      => 'unpaid',
                    'campaign'    => '',
                    'type'        => 'sale',
                    'md5'         => $hmac5557,
                ]
            ));
            $this->assertNotNull($preVisitOrder, 'Order created before visit timestamp must not authorize conversion even if _affwp_visit_id matches.');

            // 7) Guest order explicitly tagged with matching _affwp_visit_id = 100 created AFTER visit 100 succeeds once for signed visit 100
            $trackingHelper->visitId = 100;
            $GLOBALS['wp_mock_wc_orders'][5556] = $makeWcOrder('processing', '49.50', 0, 100, $freshOrderTs);
            $hmac5556 = $trackingHelper->get_conversion_hash('49.50', 'WC #5556', '5556', 'woocommerce', 'unpaid', '', 'sale');
            $ctx5556 = new RequestContext(
                ip: '198.51.100.89',
                method: 'POST',
                uri: '/wp-admin/admin-ajax.php',
                formParams: [
                    'action'      => 'affwp_track_conversion',
                    'amount'      => '49.50',
                    'description' => 'WC #5556',
                    'reference'   => '5556',
                    'context'     => 'woocommerce',
                    'status'      => 'unpaid',
                    'campaign'    => '',
                    'type'        => 'sale',
                    'md5'         => $hmac5556,
                ]
            );
            $this->assertNull($affiliateEval->evaluate_runtime_request($ctx5556), 'Order tagged with matching _affwp_visit_id=100 passes once for visit 100.');
            $this->assertNotNull($affiliateEval->evaluate_runtime_request($ctx5556), 'Replay of visit-attributed order #5556 must block.');
        } finally {
            $GLOBALS['wp_mock_current_user'] = null;
            $GLOBALS['wp_mock_wc_orders'] = [];
            $GLOBALS['wp_mock_wc'] = null;
            $GLOBALS['wp_mock_affiliate_wp'] = null;
        }
    }

    public function test_filter_affwp_skip_conversion_requires_primary_waf_authorization_without_double_consuming(): void {
        SettingsManager::save_settings([
            'waf_enabled'                  => true,
            'waf_mode'                     => 'enabled',
            'waf_affiliate_shield_enabled' => true,
        ]);
        SettingsManager::reset_settings_cache();
        update_option('active_plugins', ['affiliate-wp/affiliate-wp.php'], false);
        AffiliateSecurityEngine::invalidate_detection_cache();
        CompiledStackManifest::compile();

        $affiliateEval = new AffiliateShieldEvaluator();
        $tracking77 = new class {
            public int $visitId = 77;
            public string $salt = 'skip-filter-salt';

            public function get_conversion_hash($amount, $description, $reference, $context, $status, $campaign, $type = 'sale'): string {
                $data = '';
                foreach ([(string) $amount, (string) $description, (string) $reference, (string) $context, (string) $status, (string) $campaign, (string) $type] as $val) {
                    $data .= strlen($val) . ':' . $val . '|';
                }
                return hash_hmac('sha256', $data, $this->salt);
            }

            public function get_visit_id(): int {
                return $this->visitId;
            }

            public function visit_id_is_signed($visit_id): bool {
                return (int) $visit_id === 77;
            }

            public function get_expiration_time(): int {
                return 30;
            }
        };
        $tracking78 = new class {
            public function visit_id_is_signed($visit_id): bool {
                return (int) $visit_id === 78;
            }
        };

        $origPost = $_POST;
        try {
            $GLOBALS['wp_mock_affiliate_wp'] = (object) ['version' => '2.36.4', 'tracking' => $tracking77];
            $GLOBALS['wp_mock_doing_ajax'] = true;
            $_POST = ['action' => 'affwp_track_conversion'];

            AffiliateSecurityEngine::reset_request_state();
            $this->assertTrue(
                AffiliateSecurityEngine::filter_affwp_skip_conversion(false, 1, true, 77, $tracking77),
                'Secondary filter must block conversion when primary WAF authorization has not approved visit 77.'
            );

            $hmac77 = $tracking77->get_conversion_hash('25.00', 'Promo', '', '', 'pending', '', 'sale');
            AffiliateSecurityEngine::record_conversion_script_provenance([
                'amount' => '25.00', 'description' => 'Promo', 'reference' => '', 'context' => '', 'status' => 'pending',
            ], $hmac77);

            $verdict = $affiliateEval->evaluate_runtime_request(new RequestContext(
                ip: '198.51.100.89',
                method: 'POST',
                uri: '/wp-admin/admin-ajax.php',
                formParams: [
                    'action'      => 'affwp_track_conversion',
                    'amount'      => '25.00',
                    'description' => 'Promo',
                    'reference'   => '',
                    'context'     => '',
                    'status'      => 'pending',
                    'campaign'    => '',
                    'type'        => 'sale',
                    'md5'         => $hmac77,
                ]
            ));
            $this->assertNull($verdict, 'Primary WAF verification must allow authorized visit 77 and consume ticket once.');

            // Inside the same authorized request, secondary filter must allow visit 77 without failing on consumed ticket
            $this->assertFalse(
                AffiliateSecurityEngine::filter_affwp_skip_conversion(false, 1, true, 77, $tracking77),
                'Secondary filter must allow the same authorized visit 77 in-request without double-consuming.'
            );

            // Different visit ID 78 within the same process must still be blocked
            $this->assertTrue(
                AffiliateSecurityEngine::filter_affwp_skip_conversion(false, 1, true, 78, $tracking78),
                'Secondary filter must reject mismatched visit 78 when only visit 77 was authorized.'
            );

            // After request reset, unverified visit 77 returns blocked again
            AffiliateSecurityEngine::reset_request_state();
            $this->assertTrue(
                AffiliateSecurityEngine::filter_affwp_skip_conversion(false, 1, true, 77, $tracking77),
                'Resetting request state clears primary WAF authorization.'
            );
        } finally {
            $_POST = $origPost;
            $GLOBALS['wp_mock_doing_ajax'] = false;
            $GLOBALS['wp_mock_affiliate_wp'] = null;
        }
    }

    public function test_conversion_replay_ttl_retains_full_cookie_lifetime_beyond_365_days(): void {
        SettingsManager::save_settings([
            'waf_enabled'                  => true,
            'waf_mode'                     => 'enabled',
            'waf_affiliate_shield_enabled' => true,
        ]);
        SettingsManager::reset_settings_cache();
        update_option('active_plugins', ['affiliate-wp/affiliate-wp.php'], false);
        AffiliateSecurityEngine::invalidate_detection_cache();
        CompiledStackManifest::compile();

        $affiliateEval = new AffiliateShieldEvaluator();
        $trackingLong = new class {
            public int $visitId = 88;
            public string $salt = 'long-ttl-salt';

            public function get_conversion_hash($amount, $description, $reference, $context, $status, $campaign, $type = 'sale'): string {
                $data = '';
                foreach ([(string) $amount, (string) $description, (string) $reference, (string) $context, (string) $status, (string) $campaign, (string) $type] as $val) {
                    $data .= strlen($val) . ':' . $val . '|';
                }
                return hash_hmac('sha256', $data, $this->salt);
            }

            public function get_visit_id(): int {
                return $this->visitId;
            }

            public function visit_id_is_signed($visit_id): bool {
                return (int) $visit_id === 88;
            }

            public function get_expiration_time(): int {
                return 730; // 2 years (> 365 days)
            }
        };

        try {
            $GLOBALS['wp_mock_affiliate_wp'] = (object) ['version' => '2.36.4', 'tracking' => $trackingLong];
            $hmac88 = $trackingLong->get_conversion_hash('15.00', 'Long Cookie', '', '', 'pending', '', 'sale');

            AffiliateSecurityEngine::record_conversion_script_provenance([
                'amount' => '15.00', 'description' => 'Long Cookie', 'reference' => '', 'context' => '', 'status' => 'pending',
            ], $hmac88);

            $verdict = $affiliateEval->evaluate_runtime_request(new RequestContext(
                ip: '198.51.100.89',
                method: 'POST',
                uri: '/wp-admin/admin-ajax.php',
                formParams: [
                    'action'      => 'affwp_track_conversion',
                    'amount'      => '15.00',
                    'description' => 'Long Cookie',
                    'reference'   => '',
                    'context'     => '',
                    'status'      => 'pending',
                    'campaign'    => '',
                    'type'        => 'sale',
                    'md5'         => $hmac88,
                ]
            ));
            $this->assertNull($verdict);

            $rfDir = new \ReflectionMethod(AdaptiveRateLimiter::class, 'get_rate_limit_storage_dir');
            $rfDir->setAccessible(true);
            $rlDir = (string) $rfDir->invoke(null);
            $claimFiles = glob($rlDir . '/claim_*.php') ?: [];
            $foundTwoYearClaim = false;
            foreach ($claimFiles as $cf) {
                $rawClaim = (string) file_get_contents($cf);
                $decClaim = str_starts_with($rawClaim, "<?php exit; ?>\n") ? json_decode(substr($rawClaim, 15), true) : [];
                if (is_array($decClaim)) {
                    foreach ($decClaim as $rk => $rv) {
                        if (str_contains((string) $rk, 'once_affwp_conv_') && (int) ($rv['exp'] ?? 0) > time() + (700 * 86400)) {
                            $foundTwoYearClaim = true;
                        }
                    }
                }
            }
            $this->assertTrue($foundTwoYearClaim, 'Conversion replay reservation TTL must retain full >365-day AffiliateWP lifetime (730 days).');
        } finally {
            $GLOBALS['wp_mock_affiliate_wp'] = null;
        }
    }

    public function test_conversion_partial_replay_failure_rolls_back_cleanly_and_recovers_on_retry(): void {
        SettingsManager::save_settings([
            'waf_enabled'                  => true,
            'waf_mode'                     => 'enabled',
            'waf_affiliate_shield_enabled' => true,
        ]);
        SettingsManager::reset_settings_cache();
        update_option('active_plugins', ['affiliate-wp/affiliate-wp.php'], false);
        AffiliateSecurityEngine::invalidate_detection_cache();
        CompiledStackManifest::compile();

        $affiliateEval = new AffiliateShieldEvaluator();
        $trackingHelper = new class {
            public int $visitId = 120;
            public string $salt = 'rollback-recovery-salt';

            public function get_conversion_hash($amount, $description, $reference, $context, $status, $campaign, $type = 'sale'): string {
                $data = '';
                foreach ([(string) $amount, (string) $description, (string) $reference, (string) $context, (string) $status, (string) $campaign, (string) $type] as $val) {
                    $data .= strlen($val) . ':' . $val . '|';
                }
                return hash_hmac('sha256', $data, $this->salt);
            }

            public function get_visit_id(): int {
                return $this->visitId;
            }

            public function visit_id_is_signed($visit_id): bool {
                return (int) $visit_id === $this->visitId && $this->visitId > 0;
            }

            public function get_expiration_time(): int {
                return 30;
            }
        };

        try {
            $GLOBALS['wp_mock_affiliate_wp'] = (object) ['version' => '2.36.4', 'tracking' => $trackingHelper];

            // Case A: HMAC claim storage fails AFTER ticket lease was acquired -> ticket must roll back cleanly so retry passes!
            $trackingHelper->visitId = 120;
            $hmac120 = $trackingHelper->get_conversion_hash('29.00', 'Recover Hash Fail', '', '', 'pending', '', 'sale');
            AffiliateSecurityEngine::record_conversion_script_provenance([
                'amount' => '29.00', 'description' => 'Recover Hash Fail', 'reference' => '', 'context' => '', 'status' => 'pending',
            ], $hmac120);

            $ctx120 = new RequestContext(
                ip: '198.51.100.89',
                method: 'POST',
                uri: '/wp-admin/admin-ajax.php',
                formParams: [
                    'action'      => 'affwp_track_conversion',
                    'amount'      => '29.00',
                    'description' => 'Recover Hash Fail',
                    'reference'   => '',
                    'context'     => '',
                    'status'      => 'pending',
                    'campaign'    => '',
                    'type'        => 'sale',
                    'md5'         => $hmac120,
                ]
            );

            AdaptiveRateLimiter::$simulate_storage_failure_bucket_in_tests = 'affwp_conv_hash';
            $failedHash = $affiliateEval->evaluate_runtime_request($ctx120);
            AdaptiveRateLimiter::$simulate_storage_failure_bucket_in_tests = null;
            $this->assertNotNull($failedHash, 'Transient hash storage unavailability must fail closed.');
            $this->assertSame('WAF-AFFILIATE-PAYOUT-ABUSE', $failedHash->ruleId);

            // Legitimate retry after storage recovery must succeed using the restored ticket, then block replay
            $this->assertNull($affiliateEval->evaluate_runtime_request($ctx120), 'Restored ticket after HMAC reserve failure must recover on retry.');
            $this->assertNotNull($affiliateEval->evaluate_runtime_request($ctx120), 'Subsequent replay after committed retry must block.');

            // Case B: HMAC claim reserve succeeds, then VISIT claim reserve fails -> BOTH HMAC reservation AND ticket lease must roll back!
            $trackingHelper->visitId = 121;
            $hmac121 = $trackingHelper->get_conversion_hash('39.00', 'Recover Visit Reserve Fail', '', '', 'pending', '', 'sale');
            AffiliateSecurityEngine::record_conversion_script_provenance([
                'amount' => '39.00', 'description' => 'Recover Visit Reserve Fail', 'reference' => '', 'context' => '', 'status' => 'pending',
            ], $hmac121);

            $ctx121 = new RequestContext(
                ip: '198.51.100.89',
                method: 'POST',
                uri: '/wp-admin/admin-ajax.php',
                formParams: [
                    'action'      => 'affwp_track_conversion',
                    'amount'      => '39.00',
                    'description' => 'Recover Visit Reserve Fail',
                    'reference'   => '',
                    'context'     => '',
                    'status'      => 'pending',
                    'campaign'    => '',
                    'type'        => 'sale',
                    'md5'         => $hmac121,
                ]
            );

            AdaptiveRateLimiter::$simulate_storage_failure_bucket_in_tests = 'affwp_conv_visit';
            $failedVisitReserve = $affiliateEval->evaluate_runtime_request($ctx121);
            AdaptiveRateLimiter::$simulate_storage_failure_bucket_in_tests = null;
            $this->assertNotNull($failedVisitReserve, 'Visit reserve failure must fail closed.');
            $this->assertSame('WAF-AFFILIATE-PAYOUT-ABUSE', $failedVisitReserve->ruleId);

            // Both hash claim and ticket must have rolled back cleanly -> retry MUST pass ONCE, then replay blocks!
            $this->assertNull($affiliateEval->evaluate_runtime_request($ctx121), 'Retry after rolled-back hash+ticket on visit reserve failure must succeed once.');
            $this->assertNotNull($affiliateEval->evaluate_runtime_request($ctx121), 'Replay after recovery commit must block.');

            // Case C: Phase-2 commit failure on visit claim AFTER hash already committed -> all three roll back cleanly!
            $trackingHelper->visitId = 122;
            $hmac122 = $trackingHelper->get_conversion_hash('49.00', 'Recover Commit Fail', '', '', 'pending', '', 'sale');
            AffiliateSecurityEngine::record_conversion_script_provenance([
                'amount' => '49.00', 'description' => 'Recover Commit Fail', 'reference' => '', 'context' => '', 'status' => 'pending',
            ], $hmac122);

            $ctx122 = new RequestContext(
                ip: '198.51.100.89',
                method: 'POST',
                uri: '/wp-admin/admin-ajax.php',
                formParams: [
                    'action'      => 'affwp_track_conversion',
                    'amount'      => '49.00',
                    'description' => 'Recover Commit Fail',
                    'reference'   => '',
                    'context'     => '',
                    'status'      => 'pending',
                    'campaign'    => '',
                    'type'        => 'sale',
                    'md5'         => $hmac122,
                ]
            );

            // Case C: Phase-2 visit commit failure AFTER durable coordinator commit succeeds ->
            // coordinator persists & recovers forward (no abort rollback), keeping all 3 participants committed/consumed!
            AdaptiveRateLimiter::$simulate_commit_failure_bucket_in_tests = 'affwp_conv_visit';
            $failedCommit = $affiliateEval->evaluate_runtime_request($ctx122);
            AdaptiveRateLimiter::$simulate_commit_failure_bucket_in_tests = null;
            $this->assertNotNull($failedCommit, 'Phase-2 visit commit failure must fail closed.');

            $this->assertSame('missing', AdaptiveRateLimiter::acquire_atomic_ticket_lease('affwp_conv_ticket', $hmac122 . '|122', 'post_fail_check', 15)['status']);
            $this->assertSame('already_claimed', AdaptiveRateLimiter::claim_single_use_key_atomic('affwp_conv_hash', $hmac122, 3600)['reason']);
            $this->assertSame('already_claimed', AdaptiveRateLimiter::claim_single_use_key_atomic('affwp_conv_visit', '122', 3600)['reason']);
            $this->assertNotNull($affiliateEval->evaluate_runtime_request($ctx122), 'Forward-recovered committed transaction must consistently block retry.');

            // Case D: Durable tx coordinator commit failure (`affwp_conv_tx`) rolls back both pending claims and ticket lease
            $trackingHelper->visitId = 123;
            $hmac123 = $trackingHelper->get_conversion_hash('59.00', 'Recover Tx Commit Fail', '', '', 'pending', '', 'sale');
            AffiliateSecurityEngine::record_conversion_script_provenance([
                'amount' => '59.00', 'description' => 'Recover Tx Commit Fail', 'reference' => '', 'context' => '', 'status' => 'pending',
            ], $hmac123);

            $ctx123 = new RequestContext(
                ip: '198.51.100.89',
                method: 'POST',
                uri: '/wp-admin/admin-ajax.php',
                formParams: [
                    'action'      => 'affwp_track_conversion',
                    'amount'      => '59.00',
                    'description' => 'Recover Tx Commit Fail',
                    'reference'   => '',
                    'context'     => '',
                    'status'      => 'pending',
                    'campaign'    => '',
                    'type'        => 'sale',
                    'md5'         => $hmac123,
                ]
            );

            AdaptiveRateLimiter::$simulate_commit_failure_bucket_in_tests = 'affwp_conv_tx';
            $failedTxCommit = $affiliateEval->evaluate_runtime_request($ctx123);
            AdaptiveRateLimiter::$simulate_commit_failure_bucket_in_tests = null;
            $this->assertNotNull($failedTxCommit, 'Coordinator tx commit failure must fail closed.');

            $this->assertNull($affiliateEval->evaluate_runtime_request($ctx123), 'Retry after coordinator tx commit failure must succeed cleanly.');
            $this->assertNotNull($affiliateEval->evaluate_runtime_request($ctx123), 'Replay after recovered tx conversion must block.');
        } finally {
            AdaptiveRateLimiter::$simulate_storage_failure_bucket_in_tests = null;
            AdaptiveRateLimiter::$simulate_commit_failure_bucket_in_tests = null;
            $GLOBALS['wp_mock_affiliate_wp'] = null;
        }
    }

    public function test_conversion_abrupt_process_crash_recovery_before_and_after_commit_point(): void {
        SettingsManager::save_settings([
            'waf_enabled'                  => true,
            'waf_mode'                     => 'enabled',
            'waf_affiliate_shield_enabled' => true,
        ]);
        SettingsManager::reset_settings_cache();
        update_option('active_plugins', ['affiliate-wp/affiliate-wp.php'], false);
        AffiliateSecurityEngine::invalidate_detection_cache();
        CompiledStackManifest::compile();

        $affiliateEval = new AffiliateShieldEvaluator();
        $trackingHelper = new class {
            public int $visitId = 130;
            public string $salt = 'crash-coordinator-salt';

            public function get_conversion_hash($amount, $description, $reference, $context, $status, $campaign, $type = 'sale'): string {
                $data = '';
                foreach ([(string) $amount, (string) $description, (string) $reference, (string) $context, (string) $status, (string) $campaign, (string) $type] as $val) {
                    $data .= strlen($val) . ':' . $val . '|';
                }
                return hash_hmac('sha256', $data, $this->salt);
            }

            public function get_visit_id(): int {
                return $this->visitId;
            }

            public function visit_id_is_signed($visit_id): bool {
                return (int) $visit_id === $this->visitId && $this->visitId > 0;
            }

            public function get_expiration_time(): int {
                return 30;
            }
        };

        $expirePendingLeasesOnDisk = static function (): void {
            $rfDir = new \ReflectionMethod(AdaptiveRateLimiter::class, 'get_rate_limit_storage_dir');
            $rfDir->setAccessible(true);
            $rlDir = (string) $rfDir->invoke(null);
            foreach (['claim_*.php', 'ticket_*.php'] as $globPat) {
                foreach (glob($rlDir . '/' . $globPat) ?: [] as $shardFile) {
                    $raw = (string) file_get_contents($shardFile);
                    if (!str_starts_with($raw, "<?php exit; ?>\n")) {
                        continue;
                    }
                    $decoded = json_decode(substr($raw, 15), true);
                    if (!is_array($decoded)) {
                        continue;
                    }
                    $changed = false;
                    foreach ($decoded as $k => $v) {
                        if (is_array($v) && isset($v['lease_exp'])) {
                            $decoded[$k]['lease_exp'] = time() - 5;
                            $changed = true;
                        }
                    }
                    if ($changed) {
                        file_put_contents($shardFile, "<?php exit; ?>\n" . json_encode($decoded));
                    }
                }
            }
        };

        try {
            $GLOBALS['wp_mock_affiliate_wp'] = (object) ['version' => '2.36.4', 'tracking' => $trackingHelper];

            // Scenario 1: Abrupt process crash (NO rollback called) AFTER acquiring ticket lease and reserving BOTH hash & visit,
            // strictly BEFORE commit_transaction_atomic() runs!
            $trackingHelper->visitId = 130;
            $hmac130 = $trackingHelper->get_conversion_hash('79.00', 'SIGKILL Before Commit', '', '', 'pending', '', 'sale');
            AffiliateSecurityEngine::record_conversion_script_provenance([
                'amount' => '79.00', 'description' => 'SIGKILL Before Commit', 'reference' => '', 'context' => '', 'status' => 'pending',
            ], $hmac130);

            $txCrashBeforeCommit = 'tx_crash_before_' . bin2hex(random_bytes(8));
            $lease1 = AdaptiveRateLimiter::acquire_atomic_ticket_lease('affwp_conv_ticket', $hmac130 . '|130', $txCrashBeforeCommit, 15);
            $this->assertSame('acquired', $lease1['status']);
            $this->assertTrue(AdaptiveRateLimiter::reserve_single_use_key_atomic('affwp_conv_hash', $hmac130, $txCrashBeforeCommit, 3600, 15)['claimed']);
            $this->assertTrue(AdaptiveRateLimiter::reserve_single_use_key_atomic('affwp_conv_visit', '130', $txCrashBeforeCommit, 3600, 15)['claimed']);

            $ctx130 = new RequestContext(
                ip: '198.51.100.89',
                method: 'POST',
                uri: '/wp-admin/admin-ajax.php',
                formParams: [
                    'action'      => 'affwp_track_conversion',
                    'amount'      => '79.00',
                    'description' => 'SIGKILL Before Commit',
                    'reference'   => '',
                    'context'     => '',
                    'status'      => 'pending',
                    'campaign'    => '',
                    'type'        => 'sale',
                    'md5'         => $hmac130,
                ]
            );

            // While lease is still active, a concurrent request must fail closed
            $this->assertNotNull($affiliateEval->evaluate_runtime_request($ctx130), 'In-flight lease must reject concurrent attempt before expiry.');

            // Simulate lease expiration after abrupt process termination without calling rollback
            $expirePendingLeasesOnDisk();

            // Retry reconciles against tx coordinator (uncommitted -> aborted!) and completes conversion cleanly, then blocks replay
            $this->assertNull($affiliateEval->evaluate_runtime_request($ctx130), 'Retry after pre-commit crash must reclaim pending leases/claims and succeed once.');
            $this->assertNotNull($affiliateEval->evaluate_runtime_request($ctx130), 'Replay after post-crash recovery conversion must block.');

            // Scenario 2: Abrupt process crash AFTER durable commit_transaction_atomic() and committing HMAC ONLY
            // (before committing visit or deleting ticket -> no rollback runs). All 3 must reconcile consistently to committed/consumed!
            $trackingHelper->visitId = 131;
            $hmac131 = $trackingHelper->get_conversion_hash('89.00', 'SIGKILL Mid Commit', '', '', 'pending', '', 'sale');
            AffiliateSecurityEngine::record_conversion_script_provenance([
                'amount' => '89.00', 'description' => 'SIGKILL Mid Commit', 'reference' => '', 'context' => '', 'status' => 'pending',
            ], $hmac131);

            $txCrashAfterCommit = 'tx_crash_after_' . bin2hex(random_bytes(8));
            $this->assertSame('acquired', AdaptiveRateLimiter::acquire_atomic_ticket_lease('affwp_conv_ticket', $hmac131 . '|131', $txCrashAfterCommit, 15)['status']);
            $this->assertTrue(AdaptiveRateLimiter::reserve_single_use_key_atomic('affwp_conv_hash', $hmac131, $txCrashAfterCommit, 3600, 15)['claimed']);
            $this->assertTrue(AdaptiveRateLimiter::reserve_single_use_key_atomic('affwp_conv_visit', '131', $txCrashAfterCommit, 3600, 15)['claimed']);
            $this->assertTrue(AdaptiveRateLimiter::commit_transaction_atomic($txCrashAfterCommit, 3600));
            $this->assertTrue(AdaptiveRateLimiter::commit_single_use_key_atomic('affwp_conv_hash', $hmac131, $txCrashAfterCommit, 3600));

            $expirePendingLeasesOnDisk();

            // Ticket must reconcile as already consumed (cannot be re-leased!), and both hash + visit must stay permanently claimed
            $postCrashTicket = AdaptiveRateLimiter::acquire_atomic_ticket_lease('affwp_conv_ticket', $hmac131 . '|131', 'retry_after_commit', 15);
            $this->assertSame('missing', $postCrashTicket['status'], 'Post-commit crashed ticket lease must reconcile to consumed/missing.');

            $postCrashVisit = AdaptiveRateLimiter::claim_single_use_key_atomic('affwp_conv_visit', '131', 3600);
            $this->assertFalse($postCrashVisit['claimed']);
            $this->assertSame('already_claimed', $postCrashVisit['reason'], 'Post-commit crashed visit pending reservation must promote to committed.');

            $postCrashHash = AdaptiveRateLimiter::claim_single_use_key_atomic('affwp_conv_hash', $hmac131, 3600);
            $this->assertFalse($postCrashHash['claimed']);
            $this->assertSame('already_claimed', $postCrashHash['reason']);

            // Scenario 3: Abrupt process crash IMMEDIATELY after commit_transaction_atomic() before any participant shard materialized!
            $trackingHelper->visitId = 132;
            $hmac132 = $trackingHelper->get_conversion_hash('99.00', 'SIGKILL Immediately After Tx', '', '', 'pending', '', 'sale');
            AffiliateSecurityEngine::record_conversion_script_provenance([
                'amount' => '99.00', 'description' => 'SIGKILL Immediately After Tx', 'reference' => '', 'context' => '', 'status' => 'pending',
            ], $hmac132);

            $txCrashZeroMaterialize = 'tx_crash_zero_mat_' . bin2hex(random_bytes(8));
            $this->assertSame('acquired', AdaptiveRateLimiter::acquire_atomic_ticket_lease('affwp_conv_ticket', $hmac132 . '|132', $txCrashZeroMaterialize, 15)['status']);
            $this->assertTrue(AdaptiveRateLimiter::reserve_single_use_key_atomic('affwp_conv_hash', $hmac132, $txCrashZeroMaterialize, 3600, 15)['claimed']);
            $this->assertTrue(AdaptiveRateLimiter::reserve_single_use_key_atomic('affwp_conv_visit', '132', $txCrashZeroMaterialize, 3600, 15)['claimed']);
            $this->assertTrue(AdaptiveRateLimiter::commit_transaction_atomic($txCrashZeroMaterialize, 3600));

            $expirePendingLeasesOnDisk();

            $this->assertSame('missing', AdaptiveRateLimiter::acquire_atomic_ticket_lease('affwp_conv_ticket', $hmac132 . '|132', 'retry_zero', 15)['status']);
            $zeroMatHash = AdaptiveRateLimiter::claim_single_use_key_atomic('affwp_conv_hash', $hmac132, 3600);
            $this->assertFalse($zeroMatHash['claimed']);
            $this->assertSame('already_claimed', $zeroMatHash['reason']);
            $zeroMatVisit = AdaptiveRateLimiter::claim_single_use_key_atomic('affwp_conv_visit', '132', 3600);
            $this->assertFalse($zeroMatVisit['claimed']);
            $this->assertSame('already_claimed', $zeroMatVisit['reason']);
        } finally {
            AdaptiveRateLimiter::$simulate_storage_failure_bucket_in_tests = null;
            AdaptiveRateLimiter::$simulate_commit_failure_bucket_in_tests = null;
            $GLOBALS['wp_mock_affiliate_wp'] = null;
        }
    }

    public function test_conversion_crash_during_post_commit_rollback_preserves_consistent_transaction_state(): void {
        SettingsManager::save_settings([
            'waf_enabled'                  => true,
            'waf_mode'                     => 'enabled',
            'waf_affiliate_shield_enabled' => true,
        ]);
        SettingsManager::reset_settings_cache();
        update_option('active_plugins', ['affiliate-wp/affiliate-wp.php'], false);
        AffiliateSecurityEngine::invalidate_detection_cache();
        CompiledStackManifest::compile();

        $affiliateEval = new AffiliateShieldEvaluator();
        $trackingHelper = new class {
            public int $visitId = 140;
            public string $salt = 'post-commit-forward-salt';

            public function get_conversion_hash($amount, $description, $reference, $context, $status, $campaign, $type = 'sale'): string {
                $data = '';
                foreach ([(string) $amount, (string) $description, (string) $reference, (string) $context, (string) $status, (string) $campaign, (string) $type] as $val) {
                    $data .= strlen($val) . ':' . $val . '|';
                }
                return hash_hmac('sha256', $data, $this->salt);
            }

            public function get_visit_id(): int {
                return $this->visitId;
            }

            public function visit_id_is_signed($visit_id): bool {
                return (int) $visit_id === $this->visitId && $this->visitId > 0;
            }

            public function get_expiration_time(): int {
                return 30;
            }
        };

        $expirePendingLeasesOnDisk = static function (): void {
            $rfDir = new \ReflectionMethod(AdaptiveRateLimiter::class, 'get_rate_limit_storage_dir');
            $rfDir->setAccessible(true);
            $rlDir = (string) $rfDir->invoke(null);
            foreach (['claim_*.php', 'ticket_*.php'] as $globPat) {
                foreach (glob($rlDir . '/' . $globPat) ?: [] as $shardFile) {
                    $raw = (string) file_get_contents($shardFile);
                    if (!str_starts_with($raw, "<?php exit; ?>\n")) {
                        continue;
                    }
                    $decoded = json_decode(substr($raw, 15), true);
                    if (!is_array($decoded)) {
                        continue;
                    }
                    $changed = false;
                    foreach ($decoded as $k => $v) {
                        if (is_array($v) && isset($v['lease_exp'])) {
                            $decoded[$k]['lease_exp'] = time() - 5;
                            $changed = true;
                        }
                    }
                    if ($changed) {
                        file_put_contents($shardFile, "<?php exit; ?>\n" . json_encode($decoded));
                    }
                }
            }
        };

        try {
            $GLOBALS['wp_mock_affiliate_wp'] = (object) ['version' => '2.36.4', 'tracking' => $trackingHelper];

            // 1) Coordinator commit succeeds, HMAC materialization succeeds, Visit materialization fails,
            //    and process terminates before any cleanup. After lease expiry, forward recovery MUST keep ALL 3 committed/consumed!
            $trackingHelper->visitId = 140;
            $hmac140 = $trackingHelper->get_conversion_hash('65.00', 'Post-Commit Visit Fail', '', '', 'pending', '', 'sale');
            AffiliateSecurityEngine::record_conversion_script_provenance([
                'amount' => '65.00', 'description' => 'Post-Commit Visit Fail', 'reference' => '', 'context' => '', 'status' => 'pending',
            ], $hmac140);

            $ctx140 = new RequestContext(
                ip: '198.51.100.89',
                method: 'POST',
                uri: '/wp-admin/admin-ajax.php',
                formParams: [
                    'action'      => 'affwp_track_conversion',
                    'amount'      => '65.00',
                    'description' => 'Post-Commit Visit Fail',
                    'reference'   => '',
                    'context'     => '',
                    'status'      => 'pending',
                    'campaign'    => '',
                    'type'        => 'sale',
                    'md5'         => $hmac140,
                ]
            );

            AdaptiveRateLimiter::$simulate_commit_failure_bucket_in_tests = 'affwp_conv_visit';
            $postCommitFail = $affiliateEval->evaluate_runtime_request($ctx140);
            AdaptiveRateLimiter::$simulate_commit_failure_bucket_in_tests = null;
            $this->assertNotNull($postCommitFail, 'Failure after durable coordinator commit must fail closed.');
            $this->assertSame('WAF-AFFILIATE-PAYOUT-ABUSE', $postCommitFail->ruleId);

            // Simulate process termination before any cleanup & expire remaining participant leases
            $expirePendingLeasesOnDisk();

            // Retry & reconcile: ALL 3 participants must resolve consistently as committed/consumed!
            $this->assertSame('missing', AdaptiveRateLimiter::acquire_atomic_ticket_lease('affwp_conv_ticket', $hmac140 . '|140', 'retry_140', 15)['status']);
            $hashState = AdaptiveRateLimiter::claim_single_use_key_atomic('affwp_conv_hash', $hmac140, 3600);
            $this->assertFalse($hashState['claimed']);
            $this->assertSame('already_claimed', $hashState['reason']);
            $visitState = AdaptiveRateLimiter::claim_single_use_key_atomic('affwp_conv_visit', '140', 3600);
            $this->assertFalse($visitState['claimed']);
            $this->assertSame('already_claimed', $visitState['reason']);
            $this->assertNotNull($affiliateEval->evaluate_runtime_request($ctx140), 'Retry must remain blocked consistently once coordinator committed.');

            // 2) Case where ticket commit/consumption or cleanup fails AFTER coordinator + hash + visit committed
            $trackingHelper->visitId = 141;
            $hmac141 = $trackingHelper->get_conversion_hash('75.00', 'Post-Commit Ticket Fail', '', '', 'pending', '', 'sale');
            AffiliateSecurityEngine::record_conversion_script_provenance([
                'amount' => '75.00', 'description' => 'Post-Commit Ticket Fail', 'reference' => '', 'context' => '', 'status' => 'pending',
            ], $hmac141);

            $ctx141 = new RequestContext(
                ip: '198.51.100.89',
                method: 'POST',
                uri: '/wp-admin/admin-ajax.php',
                formParams: [
                    'action'      => 'affwp_track_conversion',
                    'amount'      => '75.00',
                    'description' => 'Post-Commit Ticket Fail',
                    'reference'   => '',
                    'context'     => '',
                    'status'      => 'pending',
                    'campaign'    => '',
                    'type'        => 'sale',
                    'md5'         => $hmac141,
                ]
            );

            AdaptiveRateLimiter::$simulate_commit_failure_bucket_in_tests = 'affwp_conv_ticket';
            $ticketFailVerdict = $affiliateEval->evaluate_runtime_request($ctx141);
            AdaptiveRateLimiter::$simulate_commit_failure_bucket_in_tests = null;
            $this->assertNotNull($ticketFailVerdict, 'Ticket finalization failure after commit must fail closed.');

            $expirePendingLeasesOnDisk();

            // Ticket must reconcile forward to consumed/missing (not restored to ready!), and hash+visit remain committed
            $this->assertSame('missing', AdaptiveRateLimiter::acquire_atomic_ticket_lease('affwp_conv_ticket', $hmac141 . '|141', 'retry_141', 15)['status']);
            $this->assertSame('already_claimed', AdaptiveRateLimiter::claim_single_use_key_atomic('affwp_conv_hash', $hmac141, 3600)['reason']);
            $this->assertSame('already_claimed', AdaptiveRateLimiter::claim_single_use_key_atomic('affwp_conv_visit', '141', 3600)['reason']);

            // 3) Case where ticket IS already consumed before visit materialization or cleanup fails
            $trackingHelper->visitId = 142;
            $hmac142 = $trackingHelper->get_conversion_hash('85.00', 'Ticket Consumed Before Visit Fail', '', '', 'pending', '', 'sale');
            AffiliateSecurityEngine::record_conversion_script_provenance([
                'amount' => '85.00', 'description' => 'Ticket Consumed Before Visit Fail', 'reference' => '', 'context' => '', 'status' => 'pending',
            ], $hmac142);

            $tx142 = 'tx_consumed_ticket_' . bin2hex(random_bytes(8));
            $this->assertSame('acquired', AdaptiveRateLimiter::acquire_atomic_ticket_lease('affwp_conv_ticket', $hmac142 . '|142', $tx142, 15)['status']);
            $this->assertTrue(AdaptiveRateLimiter::reserve_single_use_key_atomic('affwp_conv_hash', $hmac142, $tx142, 3600, 15)['claimed']);
            $this->assertTrue(AdaptiveRateLimiter::reserve_single_use_key_atomic('affwp_conv_visit', '142', $tx142, 3600, 15)['claimed']);
            $this->assertTrue(AdaptiveRateLimiter::commit_transaction_atomic($tx142, 3600));
            $this->assertTrue(AdaptiveRateLimiter::commit_atomic_ticket('affwp_conv_ticket', $hmac142 . '|142', $tx142));
            $this->assertTrue(AdaptiveRateLimiter::commit_single_use_key_atomic('affwp_conv_hash', $hmac142, $tx142, 3600));
            // Simulate visit materialization + coordinator compaction failing / crashing before visit commits

            $expirePendingLeasesOnDisk();

            $this->assertSame('missing', AdaptiveRateLimiter::acquire_atomic_ticket_lease('affwp_conv_ticket', $hmac142 . '|142', 'retry_142', 15)['status']);
            $this->assertSame('already_claimed', AdaptiveRateLimiter::claim_single_use_key_atomic('affwp_conv_hash', $hmac142, 3600)['reason']);
            $this->assertSame('already_claimed', AdaptiveRateLimiter::claim_single_use_key_atomic('affwp_conv_visit', '142', 3600)['reason']);
        } finally {
            AdaptiveRateLimiter::$simulate_storage_failure_bucket_in_tests = null;
            AdaptiveRateLimiter::$simulate_commit_failure_bucket_in_tests = null;
            $GLOBALS['wp_mock_affiliate_wp'] = null;
        }
    }
}
