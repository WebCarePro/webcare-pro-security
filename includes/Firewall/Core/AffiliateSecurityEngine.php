<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall\Core;

use WebCareProScanner\Contracts\RequestContext;
use WebCareProScanner\Contracts\WafAction;
use WebCareProScanner\Contracts\WafVerdict;
use WebCareProScanner\Firewall\AdaptiveRateLimiter;
use WebCareProScanner\Firewall\FirewallEngine;
use WebCareProScanner\System\SettingsManager;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Affiliate Ecosystem Shield & Anti-Fraud Armor (Rule #43).
 *
 * Super-smart, zero-overhead firewall defense designed specifically for
 * AffiliateWP (and all official add-ons), SliceWP, Solid Affiliate, Easy Affiliate,
 * Ultimate Affiliate Pro, YITH WooCommerce Affiliates, and affiliate-focused themes.
 *
 * CONDITIONAL ARCHITECTURE:
 * This engine dynamically detects if an affiliate plugin or theme is present.
 * If no affiliate ecosystem exists on the website, evaluation skips in O(1) time
 * with zero memory, CPU, or database overhead.
 *
 * DEFENSIVE CAPABILITIES:
 * 1. Referral Parameter Anti-Injection & Sanitization Guard (SQLi, XSS, Path Traversal in ?ref=, ?aff=, etc.)
 * 2. Click-Fraud & High-Velocity Visit Rate Limiting (Default: 10 referral clicks/min per IP)
 * 3. Silent Database Bloat Suppression (prevents millions of fake rows in affwp_visits)
 * 4. Direct Link Tracking & Referer Integrity Verification (AffiliateWP Addon)
 * 5. Affiliate Registration Anti-Spam Gate & Honeypot Protection
 * 6. Zero False-Positive Adapters for Affiliate Portal & REST API routes (affwp/v1, slicewp/v1, etc.)
 *
 * @package WebCareProScanner\Firewall\Core
 */
class AffiliateSecurityEngine {

    /**
     * Option recording explicit admin opt-out so auto-detection does not override intentional disabling.
     */
    public const OPTION_USER_DISABLED = 'webcareproscan_affiliate_shield_disabled_by_user';

    /**
     * Cache key for detected affiliate stack in transients.
     */
    public const TRANSIENT_AFFILIATE_STACK = 'webcareproscan_affiliate_detected_stack';

    /**
     * Transient prefix for sliding-window referral click tracking.
     */
    public const TRANSIENT_CLICK_PREFIX = 'webcareproscan_aff_clk_';

    /**
     * Transient prefix for distinct referral ID enumeration tracking per IP.
     */
    public const TRANSIENT_ENUM_PREFIX = 'webcareproscan_aff_enum_';

    /**
     * Transient prefix for affiliate registration velocity tracking per IP.
     */
    public const TRANSIENT_REG_PREFIX = 'webcareproscan_aff_reg_';

    /**
     * Transient prefix for payout/portal request rate limiting per IP.
     */
    public const TRANSIENT_PAYOUT_PREFIX = 'webcareproscan_aff_pay_';

    /**
     * Non-navigation Fetch Destinations indicative of hidden cookie-stuffing pixels/frames.
     *
     * @var array<int, string>
     */
    private const COOKIE_STUFFING_DESTS = [
        'image',
        'iframe',
        'frame',
        'script',
        'style',
        'audio',
        'video',
        'object',
        'embed',
        'font',
        'track',
        'worker',
        'sharedworker',
        'serviceworker',
    ];

    /**
     * Sensitive affiliate financial/payout admin AJAX actions mapped to required WP capabilities.
     * Note: CSRF nonce verification remains enforced by the upstream plugin AJAX handler.
     *
     * @var array<string, array<int, string>>
     */
    public const SENSITIVE_FINANCIAL_AJAX_ACTIONS = [
        'affwp_pay_referral'                 => ['manage_payouts'],
        'affwp_pay_referral_preview'         => ['manage_payouts'],
        'affwp_ajax_bulk_pay_drawer_preview' => ['manage_payouts'],
        'affwp_ajax_bulk_pay_create_batch'   => ['manage_payouts'],
        'affwp_ajax_payout_eligibility'      => ['manage_payouts'],
        'affwp_ajax_preview_payout_load_more'=> ['manage_payouts'],
        'affwp_ajax_set_affiliate_status'    => ['manage_affiliates'],
        'affwp_set_referral_status'          => ['manage_referrals'],
        'process_batch_request'              => ['manage_affiliate_options'],
        'process_batch_import'               => ['manage_affiliate_options'],
    ];

    /**
     * Exact per-batch-process capability requirements for AffiliateWP's
     * wp_ajax_process_batch_request and wp_ajax_process_batch_import dispatchers.
     *
     * @var array<string, array<int, string>>
     */
    public const AFFWP_BATCH_PROCESS_CAPABILITIES = [
        'generate-payouts'                   => ['manage_payouts'],
        'export-payouts'                     => ['export_payout_data', 'manage_payouts'],
        'export-referrals'                   => ['export_referral_data'],
        'export-affiliates'                  => ['export_affiliate_data'],
        'export-visits'                      => ['export_visit_data'],
        'import-affiliates'                  => ['manage_affiliates', 'import_affiliate_data'],
        'import-referrals'                   => ['manage_referrals'],
        'recount-affiliate-stats'            => ['manage_affiliates'],
        'recalculate-campaigns'              => ['manage_affiliates'],
        'create-dynamic-coupons'             => ['manage_affiliates'],
        'set-creative-type'                  => ['manage_creatives'],
        'update-creative-names'              => ['manage_creatives'],
        'migrate-users'                      => ['manage_affiliate_options'],
        'migrate-wp-affiliate'               => ['manage_affiliate_options'],
        'clean-empty-registration-form-meta' => ['manage_affiliate_options'],
        'create-login-registration-pages'    => ['manage_affiliate_options'],
    ];

    /**
     * Non-identity referral tracking metadata parameters excluded from affiliate ID enumeration counting.
     *
     * @var array<int, string>
     */
    private const NON_IDENTITY_REFERRAL_KEYS = [
        'affwp_campaign',
    ];

    /**
     * Affiliate referral tracking cookies checked during checkout self-referral correlation.
     *
     * @var array<int, string>
     */
    public const REFERRAL_COOKIE_KEYS = [
        'affwp_ref',
        'affwp_campaign',
        'slicewp_aff',
        'solid_affiliate_ref',
        'yith_wcaf_referral_token',
        'uap_referral',
        'waf_aff_ref',
    ];

    /**
     * Known referral query parameters used across major affiliate suites.
     */
    public const REFERRAL_PARAM_KEYS = [
        'ref',             // AffiliateWP, standard referral parameter
        'affwp_ref',       // AffiliateWP fallback explicit param
        'aff',             // SliceWP, general affiliate param
        'slice',           // SliceWP alternative param
        'sld',             // Solid Affiliate default param
        'solid_aff',       // Solid Affiliate alternative param
        'ea',              // Easy Affiliate (MemberPress) default param
        'easy_affiliate',  // Easy Affiliate alternative param
        'yith_aff',        // YITH WooCommerce Affiliates param
        'yith_ref',        // YITH WooCommerce Affiliates alternative param
        'uap_aff',         // Ultimate Affiliate Pro param
        'iaff',            // Ultimate Affiliate Pro short param
        'affiliate',       // Generic affiliate param
        'affwp_campaign',  // AffiliateWP campaign tracking
        'affwp_slug',      // AffiliateWP custom slug tracking
    ];

    /**
     * Documented legitimate public guest REST API routes for affiliate suites mapped to allowed HTTP methods.
     */
    public const PUBLIC_REST_ROUTES = [
        'affwp/v1/visits'                    => ['POST'],
        'affwp-portal/v1/creatives/generate' => ['POST'],
        'affwp-portal/v1/urls/generate'      => ['POST'],
        'affwp-portal/v1/payouts/request'    => ['POST'],
        'slicewp/v1/visits'                  => ['POST'],
        'solid-affiliate/v1/track'           => ['POST'],
    ];

    /**
     * Allowed guest mutation methods for each documented affiliate REST route.
     * Maintained for backward compatibility.
     */
    public const PUBLIC_REST_ROUTE_METHODS = self::PUBLIC_REST_ROUTES;

    /**
     * Documented legitimate guest AJAX actions for affiliate suites.
     */
    public const PUBLIC_AJAX_ACTIONS = [
        'affwp_track_visit',
        'affwp_get_affiliate_id',
        'affwp_check_js',
        'affwp_get_direct_link_affiliate',
        'affwp_maybe_insert_paypal_referral',
        'affwp_cf7_ajax',
        'affwp_check_username',
        'affwp_generate_ref_url',
        'affwp_get_payout_methods',
        'affwp_record_click',
        'slicewp_track_visit',
        'sld_track_visit',
        'uap_track_visit',
        'yith_wc_af_track_visit',
    ];

    /**
     * Runtime static cache to avoid repeated checks within the same request.
     * @var array|null
     */
    private static ?array $detected_ecosystem = null;

    /**
     * Whether early firewall inspection has already processed the raw JSON request body.
     */
    private static bool $early_json_inspected = false;

    /**
     * Request-scoped flag tracking visit suppression (resettable in synthetic test suites).
     */
    private static bool $request_visit_suppressed = false;

    /**
     * Request-scoped verified AffiliateWP visit ID authorized for conversion by the early WAF gate.
     */
    private static ?int $authorized_conversion_visit_id = null;

    /**
     * Check whether affiliate visit persistence has been suppressed for the current request.
     */
    public static function is_visit_suppressed(): bool {
        return self::$request_visit_suppressed
            || (!defined('WEBCAREPROSCAN_TESTING') && defined('WEBCAREPROSCAN_SUPPRESS_AFFILIATE_VISIT') && WEBCAREPROSCAN_SUPPRESS_AFFILIATE_VISIT)
            || (defined('WEBCAREPROSCAN_TESTING') && WEBCAREPROSCAN_TESTING && defined('WEBCAREPROSCAN_SUPPRESS_AFFILIATE_VISIT') && WEBCAREPROSCAN_SUPPRESS_AFFILIATE_VISIT);
    }

    /**
     * Reset request-scoped state between synthetic unit tests.
     */
    public static function reset_request_state(): void {
        self::$request_visit_suppressed = false;
        self::$early_json_inspected = false;
        self::$authorized_conversion_visit_id = null;
    }

    /**
     * Check whether early firewall inspection has processed a JSON body on the current request.
     */
    public static function is_early_json_inspected(): bool {
        return self::$early_json_inspected;
    }

    /**
     * Set early JSON inspection state (used by integration tests).
     */
    public static function set_early_json_inspected(bool $state): void {
        self::$early_json_inspected = $state;
    }

    /**
     * Invalidate ecosystem cache when plugins or themes change so activation is detected instantly.
     */
    public static function register_cache_invalidation_hooks(): void {
        add_action('activated_plugin', [__CLASS__, 'invalidate_detection_cache']);
        add_action('deactivated_plugin', [__CLASS__, 'invalidate_detection_cache']);
        add_action('switch_theme', [__CLASS__, 'invalidate_detection_cache']);
    }

    /**
     * Always register detection invalidation hooks, then attach affiliate runtime hooks when enabled and detected.
     */
    public static function init(): void {
        self::register_cache_invalidation_hooks();

        $settings = SettingsManager::get_settings();
        if (empty($settings['waf_affiliate_shield_enabled'])) {
            return;
        }

        $ecosystem = self::get_detected_ecosystem();
        if (empty($ecosystem['is_active'])) {
            return;
        }

        // REST JSON bodies are parsed by WordPress after the early firewall inspection.
        // Inspect affiliate payloads immediately before the endpoint callback runs.
        add_filter('rest_pre_dispatch', [__CLASS__, 'inspect_rest_dispatch'], 9, 3);

        // Hook into AffiliateWP visit validation filter to silently suppress click floods and database bloat
        add_filter('affwp_tracking_is_valid_visit', [__CLASS__, 'filter_affwp_is_valid_visit'], 10, 2);

        // Hook into AffiliateWP direct link tracking validation (addon)
        add_filter('affwp_direct_link_tracking_is_valid_visit', [__CLASS__, 'filter_affwp_direct_link_visit'], 10, 2);

        // Hook into SliceWP visit validation filter
        add_filter('slicewp_is_valid_visit', [__CLASS__, 'filter_slicewp_is_valid_visit'], 10, 2);

        // Hook into Solid Affiliate & YITH WooCommerce Affiliates visit validation filters
        add_filter('solid_affiliate/is_valid_visit', [__CLASS__, 'filter_generic_visit_suppression'], 10, 2);
        add_filter('yith_wcaf_is_valid_visit', [__CLASS__, 'filter_generic_visit_suppression'], 10, 2);

        // Hook into AffiliateWP & SliceWP registration anti-spam validation BEFORE account creation
        add_action('affwp_process_register_form', [__CLASS__, 'validate_affwp_registration'], 5);
        add_filter('slicewp_allow_affiliate_registration', [__CLASS__, 'filter_slicewp_allow_registration'], 10, 2);

        // Capture server-rendered conversion shortcode provenance & enforce skip guard inside AffiliateWP
        add_action('affwp_before_conversion_tracking_script', [__CLASS__, 'record_conversion_script_provenance'], 10, 2);
        add_filter('affwp_tracking_skip_track_conversion', [__CLASS__, 'filter_affwp_skip_conversion'], 10, 5);
    }

    /**
     * Smart Detection: Check if any affiliate plugin or theme is present on the website.
     *
     * Scans active plugins, network plugins, installed classes, and active themes.
     * Cached in runtime memory and a 12-hour transient.
     *
     * @return array Array describing detection state, detected plugins, and themes.
     */
    public static function get_detected_ecosystem(): array {
        if (self::$detected_ecosystem !== null) {
            return self::$detected_ecosystem;
        }

        $cached = get_transient(self::TRANSIENT_AFFILIATE_STACK);
        if (is_array($cached) && isset($cached['is_active'])) {
            self::$detected_ecosystem = $cached;
            return self::$detected_ecosystem;
        }

        $detected_plugins = [];
        $detected_themes  = [];

        // 1. Check Active Plugins (Single site & Multisite network)
        $active_plugins = (array) get_option('active_plugins', []);
        if (is_multisite()) {
            $network_plugins = array_keys((array) get_site_option('active_sitewide_plugins', []));
            $active_plugins  = array_merge($active_plugins, $network_plugins);
        }

        $known_plugin_patterns = [
            'affiliate-wp/affiliate-wp.php'                    => 'AffiliateWP Core',
            'affiliatewp-affiliate-forms-gravity-forms'        => 'AffiliateWP Affiliate Forms for Gravity Forms',
            'affiliatewp-affiliate-info'                       => 'AffiliateWP Affiliate Info',
            'affiliatewp-affiliate-portal'                     => 'AffiliateWP Affiliate Portal',
            'affiliatewp-custom-affiliate-slugs'               => 'AffiliateWP Custom Slugs',
            'affiliatewp-direct-link-tracking'                 => 'AffiliateWP Direct Link Tracking',
            'affiliatewp-leaderboard'                          => 'AffiliateWP Leaderboard',
            'affiliatewp-rest-api-extended'                    => 'AffiliateWP REST API Extended',
            'affiliate-wp-direct-link-tracking'                => 'AffiliateWP Direct Link Tracking',
            'affiliate-wp-rest-api-extended'                   => 'AffiliateWP REST API Extended',
            'affiliate-wp-affiliate-portal'                    => 'AffiliateWP Affiliate Portal',
            'affiliate-wp-payouts-service'                     => 'AffiliateWP Payouts Service',
            'affiliate-wp-recurring-referrals'                 => 'AffiliateWP Recurring Referrals',
            'affiliate-wp-tiered-affiliate-rates'              => 'AffiliateWP Tiered Rates',
            'affiliate-wp-multi-tier-commissions'              => 'AffiliateWP Multi-Tier Commissions',
            'affiliate-wp-lifetime-commissions'                => 'AffiliateWP Lifetime Commissions',
            'affiliate-wp-custom-affiliate-slugs'              => 'AffiliateWP Custom Slugs',
            'slicewp/slicewp.php'                              => 'SliceWP',
            'solid-affiliate/solid-affiliate.php'              => 'Solid Affiliate',
            'easy-affiliate/easy-affiliate.php'                => 'Easy Affiliate',
            'indeed-affiliate-pro/indeed-affiliate-pro.php'    => 'Ultimate Affiliate Pro',
            'yith-woocommerce-affiliates'                      => 'YITH WooCommerce Affiliates',
            'coupon-affiliates/coupon-affiliates.php'          => 'Coupon Affiliates',
            'post-affiliate-pro'                               => 'Post Affiliate Pro',
            'thirstyaffiliates/thirstyaffiliates.php'          => 'ThirstyAffiliates',
            'pretty-link/pretty-link.php'                      => 'Pretty Links',
        ];

        foreach ($active_plugins as $plugin_path) {
            $plugin_str    = (string) $plugin_path;
            $matched_known = false;
            foreach ($known_plugin_patterns as $pattern => $label) {
                if (\WebCareProScanner\Core\CompiledStackManifest::plugin_matches_pattern($plugin_str, (string) $pattern)) {
                    $detected_plugins[$pattern] = $label;
                    $matched_known = true;
                }
            }
            // Broad match for bespoke affiliate plugins anchored on the plugin slug (excluding negated slugs)
            if (
                !$matched_known
                && class_exists(\WebCareProScanner\Core\CompiledStackManifest::class)
                && method_exists(\WebCareProScanner\Core\CompiledStackManifest::class, 'matches_affiliate_plugin_slug')
                && \WebCareProScanner\Core\CompiledStackManifest::matches_affiliate_plugin_slug($plugin_str)
            ) {
                $dir_name = basename(dirname($plugin_str));
                $detected_plugins[$plugin_str] = ucwords(str_replace(['-', '_'], ' ', $dir_name !== '.' ? $dir_name : basename($plugin_str, '.php')));
            }
        }

        // 2. Check Defined Constants & Classes (skip runtime fallback when core plugin entry is already listed)
        if ((defined('AFFILIATEWP_VERSION') || class_exists('Affiliate_WP', false)) && !isset($detected_plugins['affiliate-wp/affiliate-wp.php'])) {
            $detected_plugins['affiliatewp_core'] = 'AffiliateWP Core';
        }
        if ((defined('SLICEWP_VERSION') || class_exists('SliceWP', false)) && !isset($detected_plugins['slicewp/slicewp.php'])) {
            $detected_plugins['slicewp_core'] = 'SliceWP';
        }
        if ((defined('SOLID_AFFILIATE_VERSION') || class_exists('SolidAffiliate', false)) && !isset($detected_plugins['solid-affiliate/solid-affiliate.php'])) {
            $detected_plugins['solid_affiliate_core'] = 'Solid Affiliate';
        }
        if (defined('EASY_AFFILIATE_VERSION') && !isset($detected_plugins['easy-affiliate/easy-affiliate.php'])) {
            $detected_plugins['easy_affiliate_core'] = 'Easy Affiliate';
        }
        if (defined('UAP_PATH') && !isset($detected_plugins['indeed-affiliate-pro/indeed-affiliate-pro.php'])) {
            $detected_plugins['uap_core'] = 'Ultimate Affiliate Pro';
        }
        if (defined('YITH_WCAF_VERSION') && !isset($detected_plugins['yith-woocommerce-affiliates'])) {
            $detected_plugins['yith_wcaf_core'] = 'YITH WooCommerce Affiliates';
        }

        // 3. Check Installed & Active Themes (e.g. ReHub, CouponXL, Kupon)
        if (function_exists('wp_get_theme')) {
            $theme = wp_get_theme();
            if ($theme->exists()) {
                $theme_slug = strtolower((string) $theme->get_template());
                $child_slug = strtolower((string) $theme->get_stylesheet());
                $theme_name = strtolower((string) $theme->get('Name'));
                $theme_tags = array_map('strtolower', (array) $theme->get('Tags'));

                $affiliate_theme_keywords = ['affiliate', 'rehub', 'couponxl', 'kupon', 'affiliatetheme', 'bluchic', 'price-comparison'];
                foreach ($affiliate_theme_keywords as $kw) {
                    if (str_contains($theme_slug, $kw) || str_contains($child_slug, $kw) || str_contains($theme_name, $kw) || in_array($kw, $theme_tags, true)) {
                        $detected_themes[$theme_slug] = (string) $theme->get('Name');
                        break;
                    }
                }
            }
        }

        $plugins_unique = array_values(array_unique(array_values($detected_plugins)));
        $themes_unique  = array_values(array_unique(array_values($detected_themes)));
        $is_active      = (!empty($plugins_unique) || !empty($themes_unique));

        $result = [
            'is_active' => $is_active,
            'plugins'   => $plugins_unique,
            'themes'    => $themes_unique,
            'summary'   => $is_active
                ? sprintf('%d affiliate suite(s) and %d theme(s) active', count($plugins_unique), count($themes_unique))
                : 'No affiliate ecosystem detected',
        ];

        set_transient(self::TRANSIENT_AFFILIATE_STACK, $result, 12 * HOUR_IN_SECONDS);
        self::$detected_ecosystem = $result;

        return $result;
    }

    /**
     * Invalidate cached detection on plugin or theme changes and re-sync auto-enablement state.
     */
    public static function invalidate_detection_cache(): void {
        delete_transient(self::TRANSIENT_AFFILIATE_STACK);
        self::$detected_ecosystem = null;
        self::$request_visit_suppressed = false;
        $fresh = self::get_detected_ecosystem();
        self::sync_auto_activation_with_stack(!empty($fresh['is_active']));
    }

    /**
     * Auto-enable Rule #43 when affiliate plugins are active (unless explicitly opted out by the admin),
     * and disable Rule #43 when no affiliate ecosystem exists on the site (zero-waste loading).
     */
    public static function sync_auto_activation_with_stack(?bool $is_active = null): bool {
        if ($is_active === null) {
            $is_active = !empty(self::get_detected_ecosystem()['is_active']);
        }

        $user_disabled = (bool) get_option(self::OPTION_USER_DISABLED, false);
        $target_state  = $is_active ? !$user_disabled : false;

        $settings         = SettingsManager::get_settings();
        $current_state    = !empty($settings['waf_affiliate_shield_enabled']);
        $waf_settings     = get_option('webcareproscan_waf_settings', []);
        $waf_opt_mismatch = !is_array($waf_settings) || (($waf_settings['waf_affiliate_shield_enabled'] ?? null) !== $target_state);

        if ($current_state !== $target_state) {
            SettingsManager::update_setting('waf_affiliate_shield_enabled', $target_state);
        }
        if ($waf_opt_mismatch) {
            if (!is_array($waf_settings)) {
                $waf_settings = [];
            }
            $waf_settings['waf_affiliate_shield_enabled'] = $target_state;
            update_option('webcareproscan_waf_settings', $waf_settings, false);
        }

        return $target_state;
    }

    /**
     * Evaluate referral parameter anti-injection, cookie-stuffing, self-referral, enumeration,
     * click-flood throttling, and payout abuse for modular RequestPipeline evaluators.
     */
    public static function evaluate_request_verdict(RequestContext $ctx, array $settings): ?WafVerdict {
        if (empty($settings['waf_affiliate_shield_enabled'])) {
            return null;
        }

        $ecosystem = self::get_detected_ecosystem();
        if (empty($ecosystem['is_active'])) {
            return null;
        }

        // 0a. Conversion Forgery & Replay Protection (always enforced under Rule #43 regardless of payout guard toggle)
        $ajax_action  = strtolower(trim($ctx->ajaxAction !== '' ? $ctx->ajaxAction : (string) ($ctx->formParams['action'] ?? $ctx->queryParams['action'] ?? '')));
        $is_logged_in = $ctx->isLoggedIn || (function_exists('is_user_logged_in') && is_user_logged_in());
        if ($ajax_action === 'affwp_track_conversion' && (!$is_logged_in || !self::context_has_any_capability($ctx, ['manage_referrals']))) {
            $conversion_verdict = self::verify_conversion_ajax_authenticity($ctx, $settings);
            if ($conversion_verdict !== null) {
                return $conversion_verdict;
            }
        }

        // 0b. Payout & Portal Financial Abuse Guard (applies even when referral query/form params are absent)
        if ($settings['waf_affiliate_payout_abuse_guard'] ?? true) {
            $payout_verdict = self::check_payout_and_portal_abuse($ctx);
            if ($payout_verdict !== null) {
                return $payout_verdict;
            }
        }

        $found_params = self::collect_referral_parameters(
            (array) $ctx->queryParams,
            (array) $ctx->formParams,
            (array) $ctx->jsonParams
        );

        // Even without URL referral params, correlate checkout emails against affiliate referral cookies
        if (empty($found_params)) {
            if (($settings['waf_affiliate_self_referral_guard'] ?? true) && self::detect_self_referral_context($ctx, [])) {
                self::suppress_visit_recording_if_flooding(true);
                self::log_affiliate_incident(
                    'WAF-AFFILIATE-SELF-REFERRAL',
                    'Affiliate Self-Referral Commission Fraud Shield (Rule #43)',
                    sprintf(
                        /* translators: %1$s: Client IP address */
                        self::can_translate() ? __('Self-referral checkout attempt detected from IP %1$s matching affiliate cookie/account. Visit tracking suppressed cleanly without disrupting checkout.', 'webcare-pro-security') : 'Self-referral checkout attempt detected from IP %1$s matching affiliate cookie/account. Visit tracking suppressed cleanly without disrupting checkout.',
                        $ctx->ip
                    ),
                    'Self-Referral Checkout Correlation',
                    $ctx->ip,
                    "IP: {$ctx->ip} URI: {$ctx->uri}",
                    'throttled'
                );
            }
            return null;
        }

        // 1. Anti-Injection Inspection
        if (!empty($settings['waf_affiliate_anti_injection'])) {
            $injection_violation = self::find_referral_injection($found_params, $ctx->ip, $ctx->uri);
            if ($injection_violation !== null) {
                return new WafVerdict(
                    WafAction::Block,
                    $injection_violation['id'] ?? 'WAF-AFFILIATE-INJECTION',
                    $injection_violation['description'] ?? 'Malicious payload detected in referral parameter.',
                    array_merge($injection_violation, ['category' => 'Affiliate Defense', 'status_code' => 403])
                );
            }
        }

        // 2. Cookie-Stuffing & Prefetch Visit Suppression (Zero-False-Positive: never blocks normal navigation)
        if (($settings['waf_affiliate_cookie_stuffing_armor'] ?? true) && ($stuff_reason = self::detect_cookie_stuffing_or_prefetch($ctx)) !== null) {
            self::suppress_visit_recording_if_flooding(true);
            $first_key = (string) array_key_first($found_params);
            self::log_affiliate_incident(
                'WAF-AFFILIATE-COOKIE-STUFF',
                'Affiliate Cookie-Stuffing & Prefetch Visit Shield (Rule #43)',
                sprintf(
                    /* translators: 1: Speculative prefetch reason, 2: Client IP address */
                    self::can_translate() ? __('Suppressed non-navigation affiliate referral tracking (%1$s) from IP %2$s to block cookie-stuffing pixels and speculative prefetches.', 'webcare-pro-security') : 'Suppressed non-navigation affiliate referral tracking (%1$s) from IP %2$s to block cookie-stuffing pixels and speculative prefetches.',
                    $stuff_reason,
                    $ctx->ip
                ),
                'Fetch Metadata / Prefetch Cookie-Stuffing',
                $stuff_reason,
                "IP: {$ctx->ip} Param: {$first_key} Signal: {$stuff_reason}",
                'throttled'
            );
            return null;
        }

        // 3. Self-Referral Attribution Guard
        if (($settings['waf_affiliate_self_referral_guard'] ?? true) && self::detect_self_referral_context($ctx, $found_params)) {
            self::suppress_visit_recording_if_flooding(true);
            $first_key = (string) array_key_first($found_params);
            self::log_affiliate_incident(
                'WAF-AFFILIATE-SELF-REFERRAL',
                'Affiliate Self-Referral Commission Fraud Shield (Rule #43)',
                sprintf(
                    /* translators: 1: Client IP address, 2: Referral parameter name */
                    self::can_translate() ? __('Self-referral click or signup correlation detected from IP %1$s on parameter %2$s. Affiliate visit attribution suppressed.', 'webcare-pro-security') : 'Self-referral click or signup correlation detected from IP %1$s on parameter %2$s. Affiliate visit attribution suppressed.',
                    $ctx->ip,
                    $first_key
                ),
                'Self-Referral Attribution Correlation',
                $first_key,
                "IP: {$ctx->ip} Param: {$first_key}",
                'throttled'
            );
            return null;
        }

        // 4. Referral ID / Slug Enumeration Guard (distinct affiliate targets across ALL aliases in 60s)
        if ($settings['waf_affiliate_enum_protection'] ?? true) {
            $max_enum_ids = max(3, min(50, (int) ($settings['waf_affiliate_enum_max_ids_min'] ?? 8)));
            if (self::track_referral_enumeration_all($ctx->ip, $found_params, $max_enum_ids)) {
                self::suppress_visit_recording_if_flooding(true);
                $is_api_surface = $ctx->restRoute !== '' || $ctx->ajaxAction !== ''
                    || str_contains($ctx->cleanUri, '/wp-json/')
                    || str_contains($ctx->cleanUri, 'admin-ajax.php');

                $desc = sprintf(
                    /* translators: 1: Client IP address, 2: Maximum distinct referral IDs allowed */
                    self::can_translate() ? __('Affiliate ID enumeration burst detected from IP %1$s (%2$d+ distinct referral codes in 60s). Challenged suspicious bot and suppressed visit attribution.', 'webcare-pro-security') : 'Affiliate ID enumeration burst detected from IP %1$s (%2$d+ distinct referral codes in 60s). Challenged suspicious bot and suppressed visit attribution.',
                    $ctx->ip,
                    $max_enum_ids
                );

                if ($is_api_surface) {
                    return WafVerdict::rate_limit(
                        'WAF-AFFILIATE-ENUMERATION',
                        $desc,
                        [
                            'category'    => 'Affiliate Defense',
                            'status_code' => 429,
                            'rule'        => [
                                'name'        => 'Affiliate Referral ID Enumeration Shield (Rule #43)',
                                'match_type'  => 'Distinct Referral ID Burst',
                                'match_value' => $ctx->ip,
                                'payload'     => "IP: {$ctx->ip} Distinct IDs: >{$max_enum_ids}/min",
                            ],
                        ]
                    );
                }

                return WafVerdict::challenge(
                    'WAF-AFFILIATE-ENUMERATION',
                    $desc,
                    [
                        'category'    => 'Affiliate Defense',
                        'status_code' => 429,
                        'rule'        => [
                            'name'        => 'Affiliate Referral ID Enumeration Shield (Rule #43)',
                            'match_type'  => 'Distinct Referral ID Burst',
                            'match_value' => $ctx->ip,
                            'payload'     => "IP: {$ctx->ip} Distinct IDs: >{$max_enum_ids}/min",
                        ],
                    ]
                );
            }
        }

        // 5. Click-Fraud & High-Velocity Visit Rate Limiter
        $max_clicks  = max(3, min(300, (int) ($settings['waf_affiliate_max_clicks_min'] ?? 10)));
        $is_flooding = self::track_referral_click_velocity($ctx->ip, $max_clicks);

        if (self::suppress_visit_recording_if_flooding($is_flooding)) {
            $first_key = (string) array_key_first($found_params);
            self::log_affiliate_incident(
                'WAF-AFFILIATE-CLICK-FLOOD',
                'Affiliate Referral Click-Flood & Database Bloat Shield (Rule #43)',
                sprintf(
                    /* translators: 1: Client IP address, 2: Maximum clicks per minute allowed */
                    self::can_translate() ? __('High-velocity referral click flood from IP %1$s exceeded safety threshold (%2$d clicks/min). Suppressed database visit logging to prevent table bloat and click-fraud.', 'webcare-pro-security') : 'High-velocity referral click flood from IP %1$s exceeded safety threshold (%2$d clicks/min). Suppressed database visit logging to prevent table bloat and click-fraud.',
                    $ctx->ip,
                    $max_clicks
                ),
                'Referral Velocity Limit',
                $ctx->ip,
                "IP: {$ctx->ip} Param: {$first_key} Clicks: >{$max_clicks}/min",
                'throttled'
            );
        }

        return null;
    }

    /**
     * Resolve whether WordPress translation APIs are initialized for literal gettext calls.
     */
    private static function can_translate(): bool {
        return function_exists('did_action') && did_action('init') && function_exists('__');
    }

    /**
     * Record an affiliate defense incident cleanly into WAF logs.
     */
    private static function log_affiliate_incident(
        string $id,
        string $name,
        string $description,
        string $match_type,
        string $match_value,
        string $payload,
        string $action = 'throttled'
    ): void {
        if (!class_exists(FirewallEngine::class) || !method_exists(FirewallEngine::class, 'log_incident')) {
            return;
        }
        FirewallEngine::log_incident([
            'id'          => $id,
            'name'        => $name,
            'category'    => 'Affiliate Defense',
            'description' => $description,
            'match_type'  => $match_type,
            'match_value' => $match_value,
            'payload'     => $payload,
            'status_code' => ($action === 'throttled') ? 200 : 403,
        ], $action);
    }

    /**
     * Evaluate incoming request against Rule #43 (Affiliate Ecosystem Shield & Anti-Fraud Armor).
     *
     * @param string $client_ip
     * @param string $request_uri
     * @param array $settings
     * @return void
     */
    public static function inspect_request(string $client_ip, string $request_uri, array $settings): void {
        // Fast O(1) conditional check: if master rule is disabled or no affiliate stack exists, exit immediately
        if (empty($settings['waf_affiliate_shield_enabled'])) {
            return;
        }

        $ecosystem = self::get_detected_ecosystem();
        if (empty($ecosystem['is_active'])) {
            return;
        }

        $content_type = isset($_SERVER['CONTENT_TYPE']) ? strtolower(sanitize_text_field(wp_unslash($_SERVER['CONTENT_TYPE']))) : '';
        $json_values  = [];
        $uri_lower    = strtolower($request_uri);
        $is_aff_json  = str_contains($uri_lower, 'affwp')
            || str_contains($uri_lower, 'slicewp')
            || str_contains($uri_lower, 'solid-affiliate')
            || str_contains($uri_lower, 'yith-wcaf')
            || str_contains($uri_lower, 'easy-affiliate')
            || str_contains($uri_lower, '/uap/');
        if (\WebCareProScanner\Contracts\RequestContext::is_json_content_type($content_type) && $is_aff_json) {
            $raw_json = @file_get_contents('php://input');
            if (is_string($raw_json) && $raw_json !== '' && strlen($raw_json) <= 131072) {
                $decoded = json_decode($raw_json, true);
                if (is_array($decoded)) {
                    $json_values = $decoded;
                }
            }
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing -- Low-level firewall inspection before authentication.
        $found_params = self::collect_referral_parameters((array) $_GET, (array) $_POST, $json_values);

        if (empty($found_params)) {
            return;
        }

        self::$early_json_inspected = !empty($json_values);
        self::inspect_referral_values($found_params, $client_ip, $request_uri, $settings);
    }

    /**
     * Collect configured referral values from parsed request sources.
     * GET and POST values are unslashed here; REST JSON values have already been decoded by WordPress.
     *
     * @param array $get_values
     * @param array $post_values
     * @param array $json_values
     * @return array<string, mixed>
     */
    public static function collect_referral_parameters(array $get_values, array $post_values, array $json_values = []): array {
        $found_params = [];
        foreach (['GET' => $get_values, 'POST' => $post_values] as $source => $values) {
            foreach (self::REFERRAL_PARAM_KEYS as $key) {
                if (!isset($values[$key]) || $values[$key] === '') {
                    continue;
                }

                $found_params[$source . ':' . $key] = wp_unslash($values[$key]);
            }
        }

        if (!empty($json_values)) {
            $json_params = self::collect_json_referral_parameters($json_values);
            $found_params = array_merge($found_params, $json_params);
        }

        return $found_params;
    }

    /**
     * Walk a parsed JSON body for configured referral keys with bounded depth and node count.
     *
     * @param array $json_values
     * @return array<string, mixed>
     */
    private static function collect_json_referral_parameters(array $json_values): array {
        $found_params = [];
        $remaining    = 500;
        $known_keys   = array_fill_keys(self::REFERRAL_PARAM_KEYS, true);
        $walk         = static function (array $values, string $prefix, int $depth) use (&$walk, &$found_params, &$remaining, $known_keys): void {
            if ($depth > 8 || $remaining <= 0) {
                return;
            }

            foreach ($values as $key => $value) {
                if ($remaining <= 0) {
                    break;
                }
                --$remaining;
                $key_string = (string) $key;
                $path       = $prefix === '' ? $key_string : $prefix . '.' . $key_string;

                if (isset($known_keys[$key_string])) {
                    if ($value !== '') {
                        $found_params['JSON:' . $path] = $value;
                    }
                    continue;
                }

                if (is_array($value)) {
                    $walk($value, $path, $depth + 1);
                }
            }
        };

        $walk($json_values, '', 0);

        return $found_params;
    }

    /**
     * Inspect parsed affiliate REST JSON before a public endpoint can persist referral data.
     *
     * @param mixed $result
     * @param \WP_REST_Server $server
     * @param \WP_REST_Request $request
     * @return mixed
     */
    public static function inspect_rest_dispatch($result, $server, $request) {
        $settings = SettingsManager::get_settings();
        if (empty($settings['waf_affiliate_shield_enabled']) || empty(self::get_detected_ecosystem()['is_active'])) {
            return $result;
        }

        if (self::$early_json_inspected) {
            return $result;
        }

        if (!self::is_public_affiliate_rest_request((string) $request->get_route(), (string) $request->get_method())) {
            return $result;
        }

        $json_values = $request->get_json_params();
        if (!is_array($json_values)) {
            return $result;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing -- Low-level firewall inspection before endpoint callbacks.
        $found_params = self::collect_referral_parameters((array) $_GET, (array) $_POST, $json_values);
        $json_params = array_filter(
            $found_params,
            static function ($key): bool {
                return str_starts_with((string) $key, 'JSON:');
            },
            ARRAY_FILTER_USE_KEY
        );
        if (empty($json_params)) {
            return $result;
        }

        $request_uri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '/';
        $client_ip   = FirewallEngine::get_client_ip();
        // Early request inspection already counts query/form referral values. Count JSON-only visits here.
        $has_non_json_params = count($found_params) > count($json_params);
        self::inspect_referral_values($json_params, $client_ip, $request_uri, $settings, !$has_non_json_params);

        return $result;
    }

    /**
     * Inspect collected referral parameters and apply click-flood suppression when requested.
     *
     * @param array<string, mixed> $found_params
     * @param string $client_ip
     * @param string $request_uri
     * @param array $settings
     * @param bool $track_click_velocity
     * @return void
     */
    private static function inspect_referral_values(array $found_params, string $client_ip, string $request_uri, array $settings, bool $track_click_velocity = true): void {

        // 1. Inspect EVERY present referral parameter (never break on first match)
        if (!empty($settings['waf_affiliate_anti_injection'])) {
            $injection_violation = self::find_referral_injection($found_params, $client_ip, $request_uri);
            if ($injection_violation !== null) {
                FirewallEngine::handle_rule_violation($injection_violation, $settings, $client_ip, 403);
                return;
            }
        }

        // 2. Referral ID / Slug Enumeration Guard for REST JSON visit submissions (all collected aliases)
        if (($settings['waf_affiliate_enum_protection'] ?? true) && $track_click_velocity) {
            $max_enum_ids = max(3, min(50, (int) ($settings['waf_affiliate_enum_max_ids_min'] ?? 8)));
            if (self::track_referral_enumeration_all($client_ip, $found_params, $max_enum_ids)) {
                self::suppress_visit_recording_if_flooding(true);
                self::log_affiliate_incident(
                    'WAF-AFFILIATE-ENUMERATION',
                    'Affiliate Referral ID Enumeration Shield (Rule #43)',
                    sprintf(
                        /* translators: 1: Client IP address, 2: Maximum distinct referral IDs allowed */
                        self::can_translate() ? __('Affiliate ID enumeration burst detected from IP %1$s (%2$d+ distinct referral codes in 60s). Suppressed visit attribution.', 'webcare-pro-security') : 'Affiliate ID enumeration burst detected from IP %1$s (%2$d+ distinct referral codes in 60s). Suppressed visit attribution.',
                        $client_ip,
                        $max_enum_ids
                    ),
                    'Distinct Referral ID Burst',
                    $client_ip,
                    "IP: {$client_ip} Distinct IDs: >{$max_enum_ids}/min",
                    'throttled'
                );
                return;
            }
        }

        // 3. Click-Fraud & High-Velocity Visit Rate Limiter (Default: 10 referral clicks/min per IP)
        // Gated on waf_affiliate_shield_enabled (active whenever Rule #43 is enabled)
        if (!$track_click_velocity) {
            return;
        }

        $max_clicks  = max(3, min(300, (int) ($settings['waf_affiliate_max_clicks_min'] ?? 10)));
        $is_flooding = self::track_referral_click_velocity($client_ip, $max_clicks);

        if (self::suppress_visit_recording_if_flooding($is_flooding)) {
            $first_key = array_key_first($found_params);
            $rule_triggered = [
                'id'          => 'WAF-AFFILIATE-CLICK-FLOOD',
                'name'        => 'Affiliate Referral Click-Flood & Database Bloat Shield (Rule #43)',
                'category'    => 'Affiliate Defense',
                'description' => sprintf(
                    /* translators: 1: client IP address, 2: max clicks per minute */
                    __('High-velocity referral click flood from IP %1$s exceeded safety threshold (%2$d clicks/min). Suppressed database visit logging to prevent table bloat and click-fraud.', 'webcare-pro-security'),
                    $client_ip,
                    $max_clicks
                ),
                'match_type'  => 'Referral Velocity Limit',
                'match_value' => $client_ip,
                'payload'     => "IP: {$client_ip} Param: {$first_key} Clicks: >{$max_clicks}/min",
            ];

            FirewallEngine::log_incident($rule_triggered, 'throttled');
        }
    }

    /**
     * Return the first hostile value in a collected set of referral parameters.
     *
     * @param array<string, mixed> $found_params
     * @param string $client_ip
     * @param string $request_uri
     * @return array|null
     */
    public static function find_referral_injection(array $found_params, string $client_ip, string $request_uri): ?array {
        foreach ($found_params as $param_source => $raw_val) {
            $param_path = explode(':', (string) $param_source, 2)[1] ?? (string) $param_source;
            $last_dot   = strrpos($param_path, '.');
            $param_key  = $last_dot === false ? $param_path : substr($param_path, $last_dot + 1);
            if (is_array($raw_val)) {
                return [
                    'id'          => 'WAF-AFFILIATE-INJECTION',
                    'name'        => 'Affiliate Referral Array Injection Shield (Rule #43)',
                    'category'    => 'Affiliate Defense',
                    'description' => sprintf('Unexpected array payload supplied for scalar affiliate parameter "%s".', $param_key),
                    'match_type'  => 'Type Confusion / Array Injection',
                    'match_value' => $param_key,
                    'payload'     => "Param: {$param_source} (array) IP: {$client_ip}",
                ];
            }
            if (!is_scalar($raw_val)) {
                continue;
            }

            $violation = self::inspect_referral_parameter_value($param_key, (string) $raw_val, $client_ip, $request_uri);
            if ($violation !== null) {
                return $violation;
            }
        }

        return null;
    }

    /**
     * Set the request-scoped flag consumed by AffiliateWP and SliceWP visit filters.
     *
     * @param bool $is_flooding
     * @return bool True when visit logging is suppressed.
     */
    public static function suppress_visit_recording_if_flooding(bool $is_flooding): bool {
        if (!$is_flooding) {
            return false;
        }

        self::$request_visit_suppressed = true;
        if (!defined('WEBCAREPROSCAN_TESTING') || !WEBCAREPROSCAN_TESTING) {
            if (!defined('WEBCAREPROSCAN_SUPPRESS_AFFILIATE_VISIT')) {
                define('WEBCAREPROSCAN_SUPPRESS_AFFILIATE_VISIT', true);
            }
        }

        return true;
    }

    /**
     * Inspect referral parameter for SQL Injection, XSS, Path Traversal, or control character payloads.
     *
     * @param string $key
     * @param string $val
     * @param string $client_ip
     * @param string $request_uri
     * @return array|null Violation rule array if hostile payload detected, null if clean.
     */
    public static function inspect_referral_parameter_value(string $key, string $val, string $client_ip, string $request_uri): ?array {
        // Exceedingly long affiliate parameter is an anomalous buffer/DoS vector
        if (strlen($val) > 128) {
            return [
                'id'          => 'WAF-AFFILIATE-INJECTION',
                'name'        => 'Affiliate Referral Parameter Buffer Overflow Shield (Rule #43)',
                'category'    => 'Affiliate Defense',
                'description' => sprintf('Anomalous referral parameter length (%d characters) rejected.', strlen($val)),
                'match_type'  => 'Buffer Overflow',
                'match_value' => substr($val, 0, 50),
                'payload'     => "Param: {$key} Length: " . strlen($val) . " IP: {$client_ip}",
            ];
        }

        // Check for control characters and null bytes in raw value
        if (preg_match('/[\0\r\n\t]/', $val)) {
            return [
                'id'          => 'WAF-AFFILIATE-INJECTION',
                'name'        => 'Affiliate Referral Parameter Poison Shield (Rule #43)',
                'category'    => 'Affiliate Defense',
                'description' => 'Disallowed control or null byte character inside affiliate referral parameter.',
                'match_type'  => 'Null Byte / Control Character',
                'match_value' => $key,
                'payload'     => "Param: {$key} IP: {$client_ip}",
            ];
        }

        // Multi-pass canonical decode before inspection (blocks %2527%2520UNION and null-byte smuggling)
        if (method_exists(FirewallEngine::class, 'normalize_inspect_value')) {
            $norm_val = FirewallEngine::normalize_inspect_value($val);
        } else {
            $norm_val = str_replace(["\0", "\r", "\n"], '', $val);
            for ($d = 0; $d < 3; $d++) {
                $decoded = rawurldecode($norm_val);
                if ($decoded === $norm_val) {
                    break;
                }
                $norm_val = str_replace(["\0", "\r", "\n"], '', $decoded);
            }
            if (str_contains($norm_val, '&') && str_contains($norm_val, ';')) {
                $html_decoded = html_entity_decode($norm_val, ENT_QUOTES | ENT_HTML5, 'UTF-8');
                if ($html_decoded !== $norm_val) {
                    $norm_val = str_replace(["\0", "\r", "\n"], '', $html_decoded);
                }
            }
        }

        // Check for SQL Injection signatures
        $sqli_patterns = [
            '/(?:^|[^a-z_]|[\d.eE])union(?:\s+|\/\*.*?\*\/|\()+(?:all\s+)?select(?:\b|\()/i',
            '/\b(union(\s+all)?\s+select|select\s+.*\s+from)\b/i',
            '/\b(benchmark\s*\(|sleep\s*\(|pg_sleep\s*\()/i',
            '/\b(drop|truncate|alter)\s+(table|database)\b/i',
            '/(--|\#|\/\*)/', // SQL comment delimiters
            '/(\'|\")\s*(or|and)\s*(\'|\"|\d|\w)/i', // SQL boolean evasion: ' or '1'='1
            '/\/\*![0-9]*\s*(?:select|union|sleep|benchmark)/i',
        ];

        foreach ($sqli_patterns as $pattern) {
            if (preg_match($pattern, $val) || preg_match($pattern, $norm_val)) {
                return [
                    'id'          => 'WAF-AFFILIATE-INJECTION',
                    'name'        => 'Affiliate Referral Parameter SQLi Armor (Rule #43)',
                    'category'    => 'Affiliate Defense',
                    'description' => sprintf('SQL injection exploit detected inside affiliate parameter "%s".', $key),
                    'match_type'  => 'SQL Injection',
                    'match_value' => substr($norm_val !== '' ? $norm_val : $val, 0, 60),
                    'payload'     => "Param: {$key} Value: {$val} IP: {$client_ip}",
                ];
            }
        }

        // Check for Cross-Site Scripting (XSS) signatures
        $xss_patterns = [
            '/<[^>]*script/i',
            '/javascript\s*:/i',
            '/data\s*:\s*text\/html/i',
            '/on(error|load|click|mouseover|submit)\s*=/i',
            '/<[a-z]+[^>]*>/i', // Raw HTML tags
        ];

        foreach ($xss_patterns as $pattern) {
            if (preg_match($pattern, $val) || preg_match($pattern, $norm_val)) {
                return [
                    'id'          => 'WAF-AFFILIATE-INJECTION',
                    'name'        => 'Affiliate Referral Parameter XSS Armor (Rule #43)',
                    'category'    => 'Affiliate Defense',
                    'description' => sprintf('Cross-Site Scripting (XSS) payload intercepted inside affiliate parameter "%s".', $key),
                    'match_type'  => 'Cross-Site Scripting (XSS)',
                    'match_value' => substr($norm_val !== '' ? $norm_val : $val, 0, 60),
                    'payload'     => "Param: {$key} Value: {$val} IP: {$client_ip}",
                ];
            }
        }

        // Check for Path Traversal / File Inclusion
        $traversal_targets = [$val, $norm_val];
        foreach ($traversal_targets as $t_val) {
            if (str_contains($t_val, '../') || str_contains($t_val, '..\\') || str_starts_with($t_val, 'php://') || str_starts_with($t_val, 'phar://')) {
                return [
                    'id'          => 'WAF-AFFILIATE-INJECTION',
                    'name'        => 'Affiliate Referral Parameter Path Traversal Shield (Rule #43)',
                    'category'    => 'Affiliate Defense',
                    'description' => sprintf('Directory traversal payload detected inside affiliate parameter "%s".', $key),
                    'match_type'  => 'Path Traversal',
                    'match_value' => substr($norm_val !== '' ? $norm_val : $val, 0, 60),
                    'payload'     => "Param: {$key} Value: {$val} IP: {$client_ip}",
                ];
            }
        }

        return null;
    }

    /**
     * Retrieve a normalized HTTP header value from RequestContext or superglobals.
     */
    private static function get_request_header(RequestContext $ctx, string $header_name): string {
        $lower = strtolower($header_name);
        if (isset($ctx->headers[$lower]) && is_string($ctx->headers[$lower])) {
            return trim(sanitize_text_field($ctx->headers[$lower]));
        }

        $server_key = 'HTTP_' . strtoupper(str_replace('-', '_', $lower));
        if (isset($ctx->server[$server_key]) && is_string($ctx->server[$server_key])) {
            return trim(sanitize_text_field($ctx->server[$server_key]));
        }

        if (isset($_SERVER[$server_key]) && is_string($_SERVER[$server_key])) {
            return trim(sanitize_text_field(wp_unslash($_SERVER[$server_key])));
        }

        return '';
    }

    /**
     * Detect invisible cookie-stuffing pixels/iframes (Fetch Metadata) and speculative prefetches.
     */
    public static function detect_cookie_stuffing_or_prefetch(RequestContext $ctx): ?string {
        $sec_dest = strtolower(self::get_request_header($ctx, 'sec-fetch-dest'));
        $sec_site = strtolower(self::get_request_header($ctx, 'sec-fetch-site'));

        $clean_route = trim(strtolower($ctx->restRoute !== '' ? $ctx->restRoute : $ctx->cleanUri), '/');
        if (str_starts_with($clean_route, 'wp-json/')) {
            $clean_route = substr($clean_route, 8);
        }
        $is_api_route = str_contains($clean_route, 'admin-ajax.php')
            || self::is_public_affiliate_rest_route($clean_route, $ctx->method);

        if (!$is_api_route) {
            if ($sec_dest !== '' && in_array($sec_dest, self::COOKIE_STUFFING_DESTS, true)) {
                return 'sec-fetch-dest:' . $sec_dest;
            }
            if ($sec_dest === 'empty' && $sec_site === 'cross-site') {
                return 'cross-site-background-fetch';
            }
        }

        foreach (['sec-purpose', 'purpose', 'x-moz'] as $prefetch_hdr) {
            $val = strtolower(self::get_request_header($ctx, $prefetch_hdr));
            if ($val !== '' && (str_contains($val, 'prefetch') || str_contains($val, 'prerender'))) {
                return $prefetch_hdr . ':' . $val;
            }
        }

        return null;
    }

    /**
     * Detect self-referral attempts across logged-in sessions or checkout billing emails matching affiliate cookies/params.
     *
     * @param RequestContext $ctx
     * @param array<string, mixed> $found_params
     */
    public static function detect_self_referral_context(RequestContext $ctx, array $found_params): bool {
        // Read-only (GET/HEAD) affiliate dashboard/portal & affiliate REST namespace requests
        // (e.g. /affiliates/, /affiliate-area/, /wp-json/affwp/v1/portal/coupons?affiliate_id=...)
        // are normal affiliate portal browsing, not self-referral checkout/commission abuse.
        $req_method = strtoupper($ctx->effectiveMethod !== '' ? $ctx->effectiveMethod : $ctx->method);
        if (in_array($req_method, ['GET', 'HEAD'], true)) {
            $req_path = strtolower(rawurldecode((string) (wp_parse_url($ctx->uri, PHP_URL_PATH) ?: $ctx->uri)));
            if (preg_match('#(?:^|/)(?:affiliates|affiliate-area|affiliate-portal)(?:/|$)#i', $req_path) === 1) {
                return false;
            }
            foreach (['/wp-json/affwp/', '/wp-json/slicewp/', '/wp-json/solid-affiliate/', '/wp-json/yith-wcaf/', '/wp-json/easy-affiliate/', '/wp-json/uap/'] as $aff_rest_ns) {
                if (str_contains($req_path, $aff_rest_ns)) {
                    return false;
                }
            }
        }

        $candidate_refs = [];
        foreach ($found_params as $val) {
            if (is_scalar($val) && trim((string) $val) !== '') {
                $candidate_refs[] = trim((string) $val);
            }
        }
        foreach (self::REFERRAL_COOKIE_KEYS as $cookie_key) {
            if (!empty($ctx->cookies[$cookie_key]) && is_scalar($ctx->cookies[$cookie_key])) {
                $candidate_refs[] = trim((string) $ctx->cookies[$cookie_key]);
            }
        }

        if (empty($candidate_refs)) {
            return false;
        }
        $candidate_refs = array_values(array_unique($candidate_refs));

        // 1. Check current logged-in user against referenced affiliate
        $logged_in_uid = 0;
        if (($ctx->isLoggedIn || (function_exists('is_user_logged_in') && is_user_logged_in())) && function_exists('get_current_user_id')) {
            $logged_in_uid = (int) get_current_user_id();
        }
        if ($logged_in_uid > 0 && self::user_matches_any_affiliate_ref($logged_in_uid, $candidate_refs)) {
            return true;
        }

        // 2. Correlate guest checkout email (WooCommerce / EDD / forms) against tracked affiliate cookies/params
        $checkout_email = '';
        foreach (['billing_email', 'edd_email', 'email', 'user_email'] as $email_key) {
            if (!empty($ctx->formParams[$email_key]) && is_string($ctx->formParams[$email_key])) {
                $checkout_email = sanitize_email($ctx->formParams[$email_key]);
                break;
            }
            if (!empty($ctx->jsonParams[$email_key]) && is_string($ctx->jsonParams[$email_key])) {
                $checkout_email = sanitize_email($ctx->jsonParams[$email_key]);
                break;
            }
        }
        if ($checkout_email === '' && !empty($ctx->jsonParams['billing_address']['email']) && is_string($ctx->jsonParams['billing_address']['email'])) {
            $checkout_email = sanitize_email($ctx->jsonParams['billing_address']['email']);
        }

        if ($checkout_email !== '' && function_exists('get_user_by')) {
            $checkout_user = get_user_by('email', $checkout_email);
            if ($checkout_user && !empty($checkout_user->ID) && self::user_matches_any_affiliate_ref((int) $checkout_user->ID, $candidate_refs)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Resolve whether a WordPress user ID owns or corresponds to any supplied affiliate reference.
     *
     * @param int $user_id
     * @param array<int, string> $refs
     */
    private static function user_matches_any_affiliate_ref(int $user_id, array $refs): bool {
        if ($user_id <= 0 || empty($refs)) {
            return false;
        }

        if (function_exists('affwp_get_affiliate_by')) {
            $aff = affwp_get_affiliate_by('user_id', $user_id);
            if ($aff && is_object($aff)) {
                $aff_id = (string) ($aff->affiliate_id ?? $aff->ID ?? '');
                foreach ($refs as $ref) {
                    if ($aff_id !== '' && strcasecmp($ref, $aff_id) === 0) {
                        return true;
                    }
                }
            }
        }

        if (function_exists('slicewp_get_affiliate_by_user_id')) {
            $slice_aff = slicewp_get_affiliate_by_user_id($user_id);
            if ($slice_aff && is_object($slice_aff) && method_exists($slice_aff, 'get')) {
                $slice_id = (string) $slice_aff->get('id');
                foreach ($refs as $ref) {
                    if ($slice_id !== '' && strcasecmp($ref, $slice_id) === 0) {
                        return true;
                    }
                }
            }
        }

        if (function_exists('get_userdata')) {
            $user = get_userdata($user_id);
            if ($user && !empty($user->user_login)) {
                foreach ($refs as $ref) {
                    if (strcasecmp($ref, (string) $user->user_login) === 0) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * Check whether the current request user holds at least one required WordPress capability.
     *
     * @param RequestContext $ctx
     * @param array<int, string> $required_caps
     */
    private static function context_has_any_capability(RequestContext $ctx, array $required_caps): bool {
        if ($ctx->isAdmin || in_array('administrator', $ctx->userRoles, true) || in_array('manage_options', $ctx->userCaps, true)) {
            return true;
        }
        foreach ($required_caps as $cap) {
            if (in_array($cap, $ctx->userCaps, true)) {
                return true;
            }
        }
        // When roles or capabilities were explicitly populated without matching caps, deny cleanly
        if (!empty($ctx->userRoles) || !empty($ctx->userCaps)) {
            return false;
        }
        if (function_exists('current_user_can')) {
            if (current_user_can('manage_options')) {
                return true;
            }
            foreach ($required_caps as $cap) {
                if (current_user_can($cap)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Extract normalized AffiliateWP batch_id from AJAX request parameters or serialized form data.
     */
    private static function extract_affwp_batch_id(RequestContext $ctx): string {
        $raw = $ctx->formParams['batch_id']
            ?? $ctx->queryParams['batch_id']
            ?? $ctx->params['batch_id']
            ?? '';

        if (!is_string($raw) || trim($raw) === '') {
            $serialized_form = $ctx->formParams['form'] ?? $ctx->queryParams['form'] ?? '';
            if (is_string($serialized_form) && $serialized_form !== '') {
                $parsed = [];
                parse_str($serialized_form, $parsed);
                if (is_array($parsed) && isset($parsed['batch_id']) && is_string($parsed['batch_id'])) {
                    $raw = $parsed['batch_id'];
                }
            }
        }

        return is_string($raw) ? sanitize_key($raw) : '';
    }

    /**
     * Guard high-risk affiliate payout and portal mutation endpoints against unauthorized callers or bursts.
     */
    public static function check_payout_and_portal_abuse(RequestContext $ctx): ?WafVerdict {
        $ajax_action  = strtolower(trim($ctx->ajaxAction !== '' ? $ctx->ajaxAction : (string) ($ctx->formParams['action'] ?? $ctx->queryParams['action'] ?? '')));
        $is_logged_in = $ctx->isLoggedIn || (function_exists('is_user_logged_in') && is_user_logged_in());

        if ($ajax_action !== '' && isset(self::SENSITIVE_FINANCIAL_AJAX_ACTIONS[$ajax_action])) {
            if (!$is_logged_in) {
                return WafVerdict::block(
                    'WAF-AFFILIATE-PAYOUT-ABUSE',
                    sprintf(
                        /* translators: %1$s: Privileged AJAX action name */
                        self::can_translate() ? __('Unauthenticated request to privileged affiliate payout or batch AJAX handler (%1$s) blocked.', 'webcare-pro-security') : 'Unauthenticated request to privileged affiliate payout or batch AJAX handler (%1$s) blocked.',
                        $ajax_action
                    ),
                    [
                        'category'    => 'Affiliate Defense',
                        'status_code' => 403,
                        'rule'        => [
                            'name'        => 'Affiliate Payout & Batch Financial Guard (Rule #43)',
                            'match_type'  => 'Unauthenticated Financial AJAX Probe',
                            'match_value' => $ajax_action,
                            'payload'     => "IP: {$ctx->ip} AJAX: {$ajax_action}",
                        ],
                    ]
                );
            }

            if ($ajax_action === 'process_batch_request' || $ajax_action === 'process_batch_import') {
                $batch_id = self::extract_affwp_batch_id($ctx);
                $required_caps = ($batch_id !== '' && isset(self::AFFWP_BATCH_PROCESS_CAPABILITIES[$batch_id]))
                    ? self::AFFWP_BATCH_PROCESS_CAPABILITIES[$batch_id]
                    : self::SENSITIVE_FINANCIAL_AJAX_ACTIONS[$ajax_action];
            } else {
                $batch_id      = '';
                $required_caps = self::SENSITIVE_FINANCIAL_AJAX_ACTIONS[$ajax_action];
            }

            $has_base_cap  = self::context_has_any_capability($ctx, $required_caps);
            $paid_missing_cap = false;
            if ($has_base_cap && $ajax_action === 'affwp_set_referral_status') {
                $target_status = strtolower(trim((string) ($ctx->formParams['status'] ?? $ctx->queryParams['status'] ?? '')));
                if ($target_status === 'paid' && !self::context_has_any_capability($ctx, ['manage_payouts'])) {
                    $paid_missing_cap = true;
                }
            }

            if (!$has_base_cap || $paid_missing_cap) {
                return WafVerdict::block(
                    'WAF-AFFILIATE-PAYOUT-ABUSE',
                    sprintf(
                        /* translators: 1: Privileged AJAX action name, 2: Client IP address */
                        self::can_translate() ? __('Insufficient privileges for sensitive affiliate financial AJAX action (%1$s) from IP %2$s.', 'webcare-pro-security') : 'Insufficient privileges for sensitive affiliate financial AJAX action (%1$s) from IP %2$s.',
                        $ajax_action,
                        $ctx->ip
                    ),
                    [
                        'category'    => 'Affiliate Defense',
                        'status_code' => 403,
                        'rule'        => [
                            'name'        => 'Affiliate Payout & Batch Financial Guard (Rule #43)',
                            'match_type'  => 'Unauthorized Financial AJAX Capability Check',
                            'match_value' => $ajax_action,
                            'payload'     => "IP: {$ctx->ip} AJAX: {$ajax_action}",
                        ],
                    ]
                );
            }
        }

        $clean_route = trim(strtolower($ctx->restRoute !== '' ? $ctx->restRoute : $ctx->cleanUri), '/');
        if (str_starts_with($clean_route, 'wp-json/')) {
            $clean_route = substr($clean_route, 8);
        }

        $is_payout_portal_route = str_starts_with($clean_route, 'affwp-portal/v1/payouts/request')
            || str_starts_with($clean_route, 'affwp/v1/payouts');
        $method = strtoupper($ctx->method);

        if ($is_payout_portal_route && in_array($method, ['POST', 'PUT', 'PATCH', 'DELETE'], true)) {
            $exceeded = self::track_scoped_velocity(self::TRANSIENT_PAYOUT_PREFIX, 'affiliate_payout', $ctx->ip, 5, 600, true);
            if ($exceeded) {
                return WafVerdict::rate_limit(
                    'WAF-AFFILIATE-PAYOUT-ABUSE',
                    sprintf(
                        /* translators: 1: Client IP address, 2: Route path */
                        self::can_translate() ? __('Excessive affiliate payout mutation velocity from IP %1$s (%2$s). Request throttled for financial safety.', 'webcare-pro-security') : 'Excessive affiliate payout mutation velocity from IP %1$s (%2$s). Request throttled for financial safety.',
                        $ctx->ip,
                        $clean_route
                    ),
                    [
                        'category'    => 'Affiliate Defense',
                        'status_code' => 429,
                        'rule'        => [
                            'name'        => 'Affiliate Payout & Portal Velocity Shield (Rule #43)',
                            'match_type'  => 'Payout API Velocity Limit',
                            'match_value' => $ctx->ip,
                            'payload'     => "IP: {$ctx->ip} Route: {$clean_route}",
                        ],
                    ]
                );
            }
        }

        return null;
    }

    /**
     * Record server-authoritative conversion provenance when [affiliate_conversion_script] renders.
     * Enforces policy on URL-supplied ?amount= / ?status= inputs at the source rather than relying on Referer headers.
     *
     * @param array<string, mixed> $args
     */
    public static function record_conversion_script_provenance(mixed $args, mixed $md5 = ''): void {
        if (!is_array($args) || !is_string($md5) || !preg_match('/^[a-f0-9]{64}$/i', trim($md5))) {
            return;
        }

        $settings = SettingsManager::get_settings();
        if (empty($settings['waf_affiliate_shield_enabled'])) {
            return;
        }

        if (!function_exists('affiliate_wp')) {
            return;
        }

        try {
            $affwp = affiliate_wp();
            $affwp_version = defined('AFFILIATEWP_VERSION')
                ? (string) AFFILIATEWP_VERSION
                : (is_object($affwp) && isset($affwp->version) && is_string($affwp->version) ? $affwp->version : '');

            if (
                $affwp_version === ''
                || version_compare($affwp_version, '2.35.3', '<')
                || !is_object($affwp)
                || !isset($affwp->tracking)
                || !is_object($affwp->tracking)
                || !method_exists($affwp->tracking, 'get_visit_id')
                || !method_exists($affwp->tracking, 'visit_id_is_signed')
            ) {
                return;
            }

            $visit_id = (int) $affwp->tracking->get_visit_id();
            if ($visit_id <= 0 || !$affwp->tracking->visit_id_is_signed($visit_id)) {
                return;
            }
        } catch (\Throwable $e) {
            return;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Server-side render provenance inspection only
        $url_status = isset($_REQUEST['status']);
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Server-side render provenance inspection only
        $url_amount = isset($_REQUEST['amount']);
        $allow_dynamic_amount = !empty($settings['waf_affiliate_allow_dynamic_conversion_amount']);
        $order_check    = self::inspect_commerce_order_attribution($args, $visit_id);
        $order_verified = $order_check['attributed'];

        if ($url_status) {
            return;
        }
        // If conversion args reference an actual WooCommerce/EDD order on disk, never mint a render ticket
        // unless that order is verified for this exact signed visit (prevents old order revisits earning new commissions).
        if ($order_check['exists'] && !$order_verified) {
            return;
        }
        if ($url_amount && !$allow_dynamic_amount && !$order_verified) {
            return;
        }

        $ttl = 1800;
        try {
            $ttl = min($ttl, self::resolve_conversion_replay_ttl($affwp));
        } catch (\Throwable $e) {
            $ttl = 1800;
        }

        $norm_hash = strtolower(trim($md5));
        AdaptiveRateLimiter::store_atomic_ticket(
            'affwp_conv_ticket',
            $norm_hash . '|' . $visit_id,
            [
                'visit_id'       => $visit_id,
                'amount'         => (string) ($args['amount'] ?? ''),
                'status'         => strtolower((string) ($args['status'] ?? 'pending')),
                'reference'      => (string) ($args['reference'] ?? ''),
                'url_amount'     => $url_amount,
                'order_verified' => $order_verified,
            ],
            max(300, $ttl)
        );
    }

    /**
     * Defense-in-depth runtime gate inside AffiliateWP track_conversion(): blocks conversion AJAX
     * submissions unless the early WAF gate verified and authorized this exact signed visit ID.
     */
    public static function filter_affwp_skip_conversion(bool $skip, mixed $affiliate_id, mixed $is_valid, mixed $visit_id, mixed $tracking): bool {
        if ($skip) {
            return true;
        }
        $doing_ajax = function_exists('wp_doing_ajax') ? wp_doing_ajax() : (defined('DOING_AJAX') && DOING_AJAX);
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Checking AJAX action inside WP dispatch after earlier HMAC/visit verification
        $action = isset($_POST['action']) && is_scalar($_POST['action']) ? sanitize_key((string) wp_unslash($_POST['action'])) : '';
        if (!$doing_ajax || $action !== 'affwp_track_conversion') {
            return false;
        }

        $settings = SettingsManager::get_settings();
        if (empty($settings['waf_affiliate_shield_enabled'])) {
            return false;
        }
        if (function_exists('current_user_can') && current_user_can('manage_referrals')) {
            return false;
        }

        $vid = is_numeric($visit_id) ? (int) $visit_id : 0;
        if (
            $vid <= 0
            || self::$authorized_conversion_visit_id !== $vid
            || !is_object($tracking)
            || !method_exists($tracking, 'visit_id_is_signed')
            || !$tracking->visit_id_is_signed($vid)
        ) {
            return true;
        }

        return false;
    }

    /**
     * Resolve AffiliateWP conversion replay retention aligned with the full configured tracking cookie expiration.
     */
    private static function resolve_conversion_replay_ttl(object $affwp): int {
        $day = defined('DAY_IN_SECONDS') ? DAY_IN_SECONDS : 86400;
        $days = 30;
        if (isset($affwp->tracking) && is_object($affwp->tracking) && method_exists($affwp->tracking, 'get_expiration_time')) {
            $exp_days = (int) $affwp->tracking->get_expiration_time();
            if ($exp_days > 0) {
                $days = $exp_days;
            }
        }
        $max_seconds = (int) floor(PHP_INT_MAX / 4);
        $ttl = $days > (int) floor($max_seconds / $day) ? $max_seconds : ($days * $day);
        return max($day, $ttl);
    }

    /**
     * Resolve UTC creation timestamp (Unix seconds) for an AffiliateWP visit when available.
     */
    private static function resolve_visit_created_timestamp(int $visit_id): int {
        if ($visit_id <= 0) {
            return 0;
        }
        $visit = null;
        if (function_exists('affwp_get_visit')) {
            $visit = affwp_get_visit($visit_id);
        } elseif (function_exists('affiliate_wp')) {
            try {
                $affwp = affiliate_wp();
                if (is_object($affwp) && isset($affwp->visits) && is_object($affwp->visits) && method_exists($affwp->visits, 'get')) {
                    $visit = $affwp->visits->get($visit_id);
                }
            } catch (\Throwable $e) {
                $visit = null;
            }
        }
        if (!is_object($visit)) {
            return 0;
        }
        if (isset($visit->created_ts) && is_numeric($visit->created_ts)) {
            return (int) $visit->created_ts;
        }
        if (!empty($visit->date) && is_string($visit->date)) {
            $raw = trim($visit->date);
            $ts  = strtotime($raw . ((str_ends_with($raw, 'Z') || str_contains($raw, '+')) ? '' : ' UTC'));
            return $ts !== false ? $ts : 0;
        }
        return 0;
    }

    /**
     * Inspect whether conversion fields reference an existing WooCommerce or EDD order, and whether
     * that order is strictly transaction-bound to $visit_id (never accepting customer ownership alone
     * or visit-only session values unrelated to $order_id).
     *
     * @param array<string, mixed> $fields
     * @return array{exists: bool, attributed: bool}
     */
    private static function inspect_commerce_order_attribution(array $fields, int $visit_id = 0): array {
        $context   = strtolower(trim((string) ($fields['context'] ?? '')));
        $reference = trim((string) ($fields['reference'] ?? ''));
        $amount    = is_numeric($fields['amount'] ?? null) ? (float) $fields['amount'] : null;

        if ($reference === '' || !ctype_digit($reference)) {
            return ['exists' => false, 'attributed' => false];
        }
        $order_id = (int) $reference;
        if ($order_id <= 0) {
            return ['exists' => false, 'attributed' => false];
        }

        $current_user_id = (function_exists('is_user_logged_in') && is_user_logged_in() && function_exists('get_current_user_id'))
            ? (int) get_current_user_id()
            : 0;
        $visit_ts = $visit_id > 0 ? self::resolve_visit_created_timestamp($visit_id) : 0;
        $order_exists = false;

        if (($context === '' || $context === 'woocommerce') && function_exists('wc_get_order')) {
            $order = wc_get_order($order_id);
            if (is_object($order) && method_exists($order, 'get_status') && method_exists($order, 'get_total')) {
                $order_exists = true;
                if ($visit_id <= 0) {
                    return ['exists' => true, 'attributed' => false];
                }

                $status = strtolower((string) $order->get_status());
                if (in_array($status, ['processing', 'completed', 'on-hold'], true)
                    && ($amount === null || abs((float) $order->get_total() - $amount) <= 0.05)
                ) {
                    $order_customer_id = method_exists($order, 'get_customer_id') ? (int) $order->get_customer_id() : 0;
                    if ($order_customer_id > 0 && $current_user_id > 0 && $order_customer_id !== $current_user_id) {
                        return ['exists' => true, 'attributed' => false];
                    }

                    $order_ts = 0;
                    if (isset($order->created_ts) && is_numeric($order->created_ts)) {
                        $order_ts = (int) $order->created_ts;
                    } elseif (method_exists($order, 'get_date_created')) {
                        $created = $order->get_date_created();
                        if (is_object($created) && method_exists($created, 'getTimestamp')) {
                            $order_ts = (int) $created->getTimestamp();
                        }
                    }
                    if ($order_ts > 0 && $visit_ts > 0 && ($order_ts + 60) < $visit_ts) {
                        return ['exists' => true, 'attributed' => false];
                    }

                    $meta_visit_id = method_exists($order, 'get_meta')
                        ? (int) $order->get_meta('_affwp_visit_id', true)
                        : (function_exists('get_post_meta') ? (int) get_post_meta($order_id, '_affwp_visit_id', true) : 0);

                    if ($meta_visit_id > 0) {
                        return ['exists' => true, 'attributed' => $meta_visit_id === $visit_id];
                    }

                    // Active WC session fallback requires BOTH matching order ID AND matching visit ID in session
                    if (function_exists('WC')) {
                        $wc = WC();
                        if (is_object($wc) && isset($wc->session) && is_object($wc->session) && method_exists($wc->session, 'get')) {
                            $sess_order = (int) $wc->session->get('order_awaiting_payment');
                            $sess_draft = (int) $wc->session->get('store_api_draft_order');
                            $sess_visit = (int) $wc->session->get('affwp_visit_id');
                            $session_matches_order = ($sess_order === $order_id || $sess_draft === $order_id);
                            $session_matches_visit = ($sess_visit === $visit_id);
                            $owner_ok = ($order_customer_id <= 0) || ($current_user_id > 0 && $order_customer_id === $current_user_id);
                            if ($session_matches_order && $session_matches_visit && $owner_ok) {
                                return ['exists' => true, 'attributed' => true];
                            }
                        }
                    }
                }
            }
        }

        if (($context === '' || $context === 'edd') && function_exists('edd_get_payment')) {
            $payment = edd_get_payment($order_id);
            if (is_object($payment) && isset($payment->status, $payment->total)) {
                $order_exists = true;
                if ($visit_id <= 0) {
                    return ['exists' => true, 'attributed' => false];
                }

                $status = strtolower((string) $payment->status);
                if (in_array($status, ['publish', 'complete', 'completed'], true)
                    && ($amount === null || abs((float) $payment->total - $amount) <= 0.05)
                ) {
                    $payment_user_id = isset($payment->user_id) ? (int) $payment->user_id : 0;
                    if ($payment_user_id > 0 && $current_user_id > 0 && $payment_user_id !== $current_user_id) {
                        return ['exists' => true, 'attributed' => false];
                    }

                    $order_ts = 0;
                    if (isset($payment->created_ts) && is_numeric($payment->created_ts)) {
                        $order_ts = (int) $payment->created_ts;
                    } elseif (function_exists('get_post_field')) {
                        $gmt = get_post_field('post_date_gmt', $order_id);
                        if (is_string($gmt) && $gmt !== '' && !str_starts_with($gmt, '0000-00-00')) {
                            $ts = strtotime($gmt . ' UTC');
                            if ($ts !== false) {
                                $order_ts = $ts;
                            }
                        }
                    }
                    if ($order_ts > 0 && $visit_ts > 0 && ($order_ts + 60) < $visit_ts) {
                        return ['exists' => true, 'attributed' => false];
                    }

                    $meta_visit_id = function_exists('edd_get_payment_meta')
                        ? (int) edd_get_payment_meta($order_id, '_affwp_visit_id', true)
                        : (isset($payment->affwp_visit_id) ? (int) $payment->affwp_visit_id : 0);

                    if ($meta_visit_id > 0) {
                        return ['exists' => true, 'attributed' => $meta_visit_id === $visit_id];
                    }

                    // Active EDD session fallback requires BOTH matching payment ID/key AND matching session visit ID
                    if (function_exists('edd_get_purchase_session')) {
                        $edd_session = edd_get_purchase_session();
                        if (is_array($edd_session)) {
                            $sess_matches_order = (isset($edd_session['payment_id']) && (int) $edd_session['payment_id'] === $order_id)
                                || (!empty($edd_session['purchase_key']) && is_string($edd_session['purchase_key']) && isset($payment->key) && is_string($payment->key) && hash_equals($payment->key, $edd_session['purchase_key']));
                            $sess_visit = (int) ($edd_session['affwp_visit_id'] ?? 0);
                            $owner_ok   = ($payment_user_id <= 0) || ($current_user_id > 0 && $payment_user_id === $current_user_id);
                            if ($sess_matches_order && $sess_visit === $visit_id && $owner_ok) {
                                return ['exists' => true, 'attributed' => true];
                            }
                        }
                    }
                }
            }
        }

        return ['exists' => $order_exists, 'attributed' => false];
    }

    /**
     * Check whether conversion fields match a paid/processing WooCommerce or EDD order
     * strictly transaction-bound to the submitting signed visit ID.
     *
     * @param array<string, mixed> $fields
     */
    private static function has_verified_commerce_order(array $fields, int $visit_id = 0): bool {
        return self::inspect_commerce_order_attribution($fields, $visit_id)['attributed'];
    }

    /**
     * Independently verify affwp_track_conversion AJAX authenticity against AffiliateWP >= 2.35.3:
     * requires version floor >= 2.35.3, signed visit cookie provenance, server-authoritative ticket or
     * order verification (never trusting optional Referer), 64-char server HMAC-SHA256 verification,
     * and atomic single-use replay reservation aligned with AffiliateWP's cookie expiration.
     *
     * @param array<string, mixed> $settings
     */
    private static function verify_conversion_ajax_authenticity(RequestContext $ctx, array $settings): ?WafVerdict {
        self::$authorized_conversion_visit_id = null;

        if (strtoupper($ctx->method) !== 'POST') {
            return self::conversion_block_verdict($ctx, 'Non-POST affwp_track_conversion request rejected.');
        }

        // Cross-origin CSRF guard when Origin header is present
        $origin_hdr = trim((string) ($ctx->headers['origin'] ?? $ctx->headers['Origin'] ?? ''));
        if ($origin_hdr !== '') {
            $origin_host = strtolower((string) wp_parse_url($origin_hdr, PHP_URL_HOST));
            $home_host   = function_exists('home_url') ? strtolower((string) wp_parse_url((string) home_url(), PHP_URL_HOST)) : '';
            if ($origin_host !== '' && $home_host !== '' && $origin_host !== $home_host) {
                return self::conversion_block_verdict($ctx, 'Cross-origin affwp_track_conversion submission rejected.');
            }
        }

        $allow_dynamic_amount = !empty($settings['waf_affiliate_allow_dynamic_conversion_amount']);

        // Reject status or amount parameters passed directly on the AJAX query string
        if (isset($ctx->queryParams['status']) || isset($ctx->queryParams['amount'])) {
            return self::conversion_block_verdict($ctx, 'Conversion status/amount URL parameter override rejected.');
        }

        // Additional defense when Referer is supplied: reject URL status overrides and disallowed dynamic amounts
        if ($ctx->referer !== '') {
            $ref_query = wp_parse_url($ctx->referer, PHP_URL_QUERY);
            if (is_string($ref_query) && $ref_query !== '') {
                $ref_params = [];
                parse_str($ref_query, $ref_params);
                if (is_array($ref_params)) {
                    if (isset($ref_params['status'])) {
                        return self::conversion_block_verdict($ctx, 'Conversion status Referer query override rejected.');
                    }
                    if (isset($ref_params['amount']) && !$allow_dynamic_amount) {
                        return self::conversion_block_verdict($ctx, 'Dynamic URL amount conversion blocked when dynamic conversion amounts are disabled.');
                    }
                }
            }
        }

        $posted_hash = isset($ctx->formParams['md5']) && is_scalar($ctx->formParams['md5'])
            ? strtolower(trim((string) $ctx->formParams['md5']))
            : '';

        // Strictly reject empty hashes or legacy 32-char client-computable MD5 hashes; require 64-char HMAC-SHA256
        if (!preg_match('/^[a-f0-9]{64}$/', $posted_hash)) {
            return self::conversion_block_verdict($ctx, 'affwp_track_conversion missing server-signed 64-char HMAC-SHA256 conversion token.');
        }

        if (!function_exists('affiliate_wp')) {
            return self::conversion_block_verdict($ctx, 'AffiliateWP conversion verifier unavailable for unprivileged conversion verification.');
        }

        try {
            $affwp = affiliate_wp();
            $affwp_version = defined('AFFILIATEWP_VERSION')
                ? (string) AFFILIATEWP_VERSION
                : (is_object($affwp) && isset($affwp->version) && is_string($affwp->version) ? $affwp->version : '');

            if ($affwp_version === '' || version_compare($affwp_version, '2.35.3', '<')) {
                return self::conversion_block_verdict($ctx, 'AffiliateWP >= 2.35.3 is required for signed conversion and visit-cookie verification.');
            }

            if (
                !is_object($affwp)
                || !isset($affwp->tracking)
                || !is_object($affwp->tracking)
                || !method_exists($affwp->tracking, 'get_conversion_hash')
                || !method_exists($affwp->tracking, 'get_visit_id')
                || !method_exists($affwp->tracking, 'visit_id_is_signed')
            ) {
                return self::conversion_block_verdict($ctx, 'AffiliateWP installation lacks server-keyed HMAC conversion and signed-visit verification.');
            }

            $fields = [];
            foreach (['amount', 'description', 'reference', 'context', 'status', 'campaign', 'type'] as $k) {
                $raw        = isset($ctx->formParams[$k]) && is_scalar($ctx->formParams[$k]) ? (string) $ctx->formParams[$k] : '';
                $fields[$k] = function_exists('wp_unslash') ? (string) wp_unslash($raw) : $raw;
            }
            if ($fields['type'] === '') {
                $fields['type'] = 'sale';
            }

            $expected = strtolower((string) $affwp->tracking->get_conversion_hash(
                $fields['amount'],
                $fields['description'],
                $fields['reference'],
                $fields['context'],
                $fields['status'],
                $fields['campaign'],
                $fields['type']
            ));
            if ($expected === '' || !hash_equals($expected, $posted_hash)) {
                return self::conversion_block_verdict($ctx, 'Invalid or forged AffiliateWP HMAC conversion signature.');
            }

            // Verify upstream AffiliateWP 2.35.3+ signed visit cookie bound to a valid positive visit ID
            $visit_id = (int) $affwp->tracking->get_visit_id();
            if ($visit_id <= 0 || !$affwp->tracking->visit_id_is_signed($visit_id)) {
                return self::conversion_block_verdict($ctx, 'Missing or forged AffiliateWP signed visit cookie.');
            }

            // Verify live DB visit-to-referral uniqueness when AffiliateWP DB API is loaded
            if (function_exists('affwp_get_referral_by')) {
                $existing_referral = affwp_get_referral_by('visit_id', $visit_id);
                if (!is_wp_error($existing_referral) && !empty($existing_referral)) {
                    return self::conversion_block_verdict($ctx, 'Visit has already generated an authoritative AffiliateWP referral.');
                }
            }

            // Server-authoritative provenance check (independent of optional Referer header):
            // requires either a visit-bound single-use server ticket issued by affwp_before_conversion_tracking_script
            // or a commerce order strictly transaction-bound to this signed visit ID.
            $order_check      = self::inspect_commerce_order_attribution($fields, $visit_id);
            $order_attributed = $order_check['attributed'];
            if ($order_check['exists'] && !$order_attributed) {
                return self::conversion_block_verdict($ctx, 'Referenced commerce order is not transaction-bound to the submitting signed AffiliateWP visit.');
            }

            $tx_id        = bin2hex(random_bytes(16));
            $ticket_key   = $posted_hash . '|' . $visit_id;
            $ticket_lease = AdaptiveRateLimiter::acquire_atomic_ticket_lease('affwp_conv_ticket', $ticket_key, $tx_id, 15);
            if ($ticket_lease['status'] === 'in_flight') {
                return self::conversion_block_verdict($ctx, 'Conversion authorization ticket is currently being processed.');
            }
            if ($ticket_lease['status'] === 'storage_unavailable') {
                return self::conversion_block_verdict($ctx, 'Conversion ticket storage unavailable (fail closed).');
            }

            $ticket_acquired = $ticket_lease['status'] === 'acquired';
            $server_ticket   = $ticket_acquired ? ($ticket_lease['payload'] ?? null) : null;

            if ($server_ticket === null && !$order_attributed) {
                return self::conversion_block_verdict($ctx, 'Missing visit-bound server conversion authorization ticket or visit-attributed order.');
            }

            if ($server_ticket !== null) {
                $ticket_visit_id = (int) ($server_ticket['visit_id'] ?? 0);
                if ($ticket_visit_id !== $visit_id) {
                    AdaptiveRateLimiter::commit_atomic_ticket('affwp_conv_ticket', $ticket_key, $tx_id);
                    return self::conversion_block_verdict($ctx, 'Server conversion ticket is not bound to the submitting signed AffiliateWP visit.');
                }
                $url_amount_used = !empty($server_ticket['url_amount']);
                if ($url_amount_used && !$allow_dynamic_amount && !$order_attributed && empty($server_ticket['order_verified'])) {
                    AdaptiveRateLimiter::commit_atomic_ticket('affwp_conv_ticket', $ticket_key, $tx_id);
                    return self::conversion_block_verdict($ctx, 'Dynamic URL amount conversion blocked unless explicitly authorized by policy or order.');
                }
            }

            // Phase 1 & 2 durable-coordinator conversion replay transaction:
            // Before `commit_transaction_atomic()` succeeds, any failure or abort rolls back `$tx_id` leases/pending claims.
            // Once `commit_transaction_atomic()` persists, NEVER undo or delete the coordinator on partial failure:
            // recover forward so all three participants consistently settle as committed/consumed.
            $ttl              = self::resolve_conversion_replay_ttl($affwp);
            $hash_reserved    = false;
            $visit_reserved   = false;
            $tx_committed     = false;
            $abort_pre_commit = static function () use (
                $ticket_acquired,
                $ticket_key,
                $tx_id,
                $posted_hash,
                $visit_id,
                &$hash_reserved,
                &$visit_reserved
            ): void {
                if ($visit_reserved) {
                    AdaptiveRateLimiter::release_single_use_key_atomic('affwp_conv_visit', (string) $visit_id, $tx_id);
                    $visit_reserved = false;
                }
                if ($hash_reserved) {
                    AdaptiveRateLimiter::release_single_use_key_atomic('affwp_conv_hash', $posted_hash, $tx_id);
                    $hash_reserved = false;
                }
                if ($ticket_acquired) {
                    AdaptiveRateLimiter::release_atomic_ticket('affwp_conv_ticket', $ticket_key, $tx_id);
                }
            };

            try {
                $hash_claim = AdaptiveRateLimiter::reserve_single_use_key_atomic('affwp_conv_hash', $posted_hash, $tx_id, $ttl);
                if (empty($hash_claim['claimed'])) {
                    $abort_pre_commit();
                    return self::conversion_claim_block_verdict($ctx, (string) ($hash_claim['reason'] ?? 'hash_claimed'));
                }
                $hash_reserved = true;

                $visit_claim = AdaptiveRateLimiter::reserve_single_use_key_atomic('affwp_conv_visit', (string) $visit_id, $tx_id, $ttl);
                if (empty($visit_claim['claimed'])) {
                    $abort_pre_commit();
                    return self::conversion_claim_block_verdict($ctx, (string) ($visit_claim['reason'] ?? 'visit_claimed'));
                }
                $visit_reserved = true;

                // Single irreversible commit decision; failure here aborts cleanly before commit
                if (!AdaptiveRateLimiter::commit_transaction_atomic($tx_id, $ttl)) {
                    $abort_pre_commit();
                    return self::conversion_claim_block_verdict($ctx, 'storage_unavailable');
                }
                $tx_committed = true;

                // Forward-only participant materialization: never call abort or delete coordinator on partial failure
                $hash_committed   = AdaptiveRateLimiter::commit_single_use_key_atomic('affwp_conv_hash', $posted_hash, $tx_id, $ttl);
                $visit_committed  = AdaptiveRateLimiter::commit_single_use_key_atomic('affwp_conv_visit', (string) $visit_id, $tx_id, $ttl);
                $ticket_committed = !$ticket_acquired || AdaptiveRateLimiter::commit_atomic_ticket('affwp_conv_ticket', $ticket_key, $tx_id);

                if (!$hash_committed || !$visit_committed || !$ticket_committed) {
                    return self::conversion_claim_block_verdict($ctx, 'storage_unavailable');
                }

                // All three participant shards settled; compact finished coordinator entry cleanly (failure is safe to ignore)
                AdaptiveRateLimiter::delete_transaction_atomic($tx_id);
            } catch (\Throwable $inner) {
                if (!$tx_committed) {
                    $abort_pre_commit();
                }
                throw $inner;
            }

            self::$authorized_conversion_visit_id = $visit_id;
        } catch (\Throwable $e) {
            return self::conversion_block_verdict($ctx, 'AffiliateWP conversion signature verification failed closed.');
        }

        return null;
    }

    /**
     * Map single-use replay reservation/storage failure reasons to a consistent fail-closed verdict.
     */
    private static function conversion_claim_block_verdict(RequestContext $ctx, string $claim_reason): WafVerdict {
        $msg = match ($claim_reason) {
            'storage_unavailable' => 'Conversion replay lock storage unavailable (fail closed).',
            'capacity_exhausted'  => 'Conversion replay lock shard capacity exhausted (fail closed).',
            default               => 'Replayed conversion signature or previously converted visit rejected.',
        };
        return self::conversion_block_verdict($ctx, $msg);
    }

    /**
     * Build standard block verdict for unverified AffiliateWP conversion requests.
     */
    private static function conversion_block_verdict(RequestContext $ctx, string $reason): WafVerdict {
        return WafVerdict::block(
            'WAF-AFFILIATE-PAYOUT-ABUSE',
            sprintf(
                /* translators: 1: Client IP address, 2: Block reason */
                self::can_translate() ? __('Blocked unverified affiliate conversion submission from IP %1$s (%2$s).', 'webcare-pro-security') : 'Blocked unverified affiliate conversion submission from IP %1$s (%2$s).',
                $ctx->ip,
                $reason
            ),
            [
                'category'    => 'Affiliate Defense',
                'status_code' => 403,
                'rule'        => [
                    'name'        => 'Affiliate Conversion Authenticity Guard (Rule #43)',
                    'match_type'  => 'Unverified Conversion / Referral Forgery Block',
                    'match_value' => 'affwp_track_conversion',
                    'payload'     => "IP: {$ctx->ip} Reason: {$reason}",
                ],
            ]
        );
    }

    /**
     * Extract normalized unique referral identifier hashes across ALL aliases in a request.
     *
     * @param array<string, mixed> $found_params
     * @return array<int, string>
     */
    public static function extract_enumeration_hashes(array $found_params): array {
        $hashes = [];
        foreach ($found_params as $param_source => $raw_val) {
            if (!is_scalar($raw_val)) {
                continue;
            }
            $param_path = explode(':', (string) $param_source, 2)[1] ?? (string) $param_source;
            $last_dot   = strrpos($param_path, '.');
            $param_key  = strtolower($last_dot === false ? $param_path : substr($param_path, $last_dot + 1));

            if (in_array($param_key, self::NON_IDENTITY_REFERRAL_KEYS, true)) {
                continue;
            }

            $normalized = strtolower(trim((string) $raw_val));
            if ($normalized === '') {
                continue;
            }

            $hashes[] = substr(hash('sha256', $param_key . ':' . $normalized), 0, 12);
        }

        return array_values(array_unique($hashes));
    }

    /**
     * Atomically track ALL distinct referral identifier values probed by an IP within 60 seconds.
     *
     * @param string $client_ip
     * @param array<string, mixed> $found_params
     * @param int $max_distinct
     */
    public static function track_referral_enumeration_all(string $client_ip, array $found_params, int $max_distinct = 8): bool {
        if ($client_ip === '' || $client_ip === '127.0.0.1' || $client_ip === '::1' || ClientIpResolver::is_shared_proxy_peer($client_ip)) {
            return false;
        }

        $hashes = self::extract_enumeration_hashes($found_params);
        if (empty($hashes)) {
            return false;
        }

        $cap = $max_distinct + 5;
        if (class_exists('\\WebCareProScanner\\Firewall\\AdaptiveRateLimiter')) {
            $res = \WebCareProScanner\Firewall\AdaptiveRateLimiter::record_distinct_keys_atomic(
                \WebCareProScanner\Firewall\AdaptiveRateLimiter::BUCKET_AFFILIATE_ENUM,
                $client_ip,
                $hashes,
                60,
                $cap
            );
            if ($res === null) {
                // Storage contention: fail closed to challenge suspicious bursts cleanly rather than silently missing probes
                return true;
            }
            return (int) ($res['count'] ?? 0) >= $max_distinct;
        }

        return false;
    }

    /**
     * Track a single affiliate referral ID/slug probed by one IP within a 60s sliding window.
     */
    public static function track_referral_enumeration(string $client_ip, string $ref_value, int $max_distinct = 8): bool {
        return self::track_referral_enumeration_all($client_ip, ['GET:ref' => $ref_value], $max_distinct);
    }

    /**
     * Shared IP-scoped velocity helper backed by AdaptiveRateLimiter.
     * Sensitive buckets (affiliate_reg, affiliate_payout) fail closed on storage contention.
     */
    private static function track_scoped_velocity(
        string $transient_prefix,
        string $bucket,
        string $client_ip,
        int $limit,
        int $window_sec,
        bool $fail_closed = false
    ): bool {
        if ($client_ip === '' || $client_ip === '127.0.0.1' || $client_ip === '::1') {
            return false;
        }

        if (class_exists('\\WebCareProScanner\\Firewall\\AdaptiveRateLimiter')) {
            $res = \WebCareProScanner\Firewall\AdaptiveRateLimiter::check_bucket_velocity(
                $bucket,
                $client_ip,
                $limit,
                $window_sec
            );
            return empty($res['allowed']);
        }

        if ($fail_closed) {
            return true;
        }

        $transient_key = $transient_prefix . md5($client_ip);
        $current_hits  = (int) get_transient($transient_key);

        if ($current_hits >= $limit) {
            return true;
        }

        set_transient($transient_key, $current_hits + 1, $window_sec);
        return false;
    }

    /**
     * Track client IP referral clicks in a sliding 60-second window.
     *
     * @param string $client_ip
     * @param int $max_clicks
     * @return bool True if client exceeded velocity limit, false if allowed.
     */
    public static function track_referral_click_velocity(string $client_ip, int $max_clicks): bool {
        return self::track_scoped_velocity(self::TRANSIENT_CLICK_PREFIX, 'affiliate_click', $client_ip, $max_clicks, 60);
    }

    /**
     * Check if client User-Agent matches known headless browser or CLI HTTP client signatures.
     *
     * @param string $ua
     * @return bool
     */
    public static function is_headless_or_scraping_agent(string $ua): bool {
        if ($ua === '') {
            return true;
        }
        $ua_lower = strtolower($ua);
        $headless_signatures = [
            'curl/',
            'python-requests',
            'python-urllib',
            'headlesschrome',
            'go-http-client',
            'phantomjs',
            'postmanruntime',
            'wget/',
            'aiohttp',
            'httpx/',
            'node-fetch',
            'axios/',
            'scrapy',
            'libwww-perl',
            'httpclient',
            'zgrab',
            'sqlmap',
            'nikto',
            'nmap',
            'puppeteer',
            'playwright',
        ];

        foreach ($headless_signatures as $sig) {
            if (str_contains($ua_lower, $sig)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Shared runtime check for visit-tracking filters across AffiliateWP, SliceWP, Solid Affiliate, and YITH.
     */
    private static function should_suppress_visit_hook($visit_data = null): bool {
        if (self::is_visit_suppressed()) {
            return true;
        }

        $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
        if (self::is_headless_or_scraping_agent($ua)) {
            return true;
        }

        $settings = SettingsManager::get_settings();
        if (($settings['waf_affiliate_self_referral_guard'] ?? true) && is_array($visit_data) && function_exists('get_current_user_id')) {
            $uid = (int) get_current_user_id();
            $aff_ref = (string) ($visit_data['affiliate_id'] ?? $visit_data['affiliate'] ?? '');
            if ($uid > 0 && $aff_ref !== '' && self::user_matches_any_affiliate_ref($uid, [$aff_ref])) {
                return true;
            }
        }

        return false;
    }

    /**
     * Filter AffiliateWP visit logging (`affwp_tracking_is_valid_visit`).
     *
     * @param bool $is_valid
     * @param array|null $visit_data
     * @return bool
     */
    public static function filter_affwp_is_valid_visit($is_valid, $visit_data = null): bool {
        if (!$is_valid || self::should_suppress_visit_hook($visit_data)) {
            return false;
        }
        return true;
    }

    /**
     * Filter SliceWP visit logging (`slicewp_is_valid_visit`).
     *
     * @param bool $is_valid
     * @param mixed $data
     * @return bool
     */
    public static function filter_slicewp_is_valid_visit($is_valid, $data = null): bool {
        if (!$is_valid || self::should_suppress_visit_hook($data)) {
            return false;
        }
        return true;
    }

    /**
     * Generic visit validation filter for Solid Affiliate & YITH WooCommerce Affiliates.
     *
     * @param bool $is_valid
     * @param mixed $data
     * @return bool
     */
    public static function filter_generic_visit_suppression($is_valid, $data = null): bool {
        if (!$is_valid || self::should_suppress_visit_hook($data)) {
            return false;
        }
        return true;
    }

    /**
     * Validate AffiliateWP Direct Link Tracking referer integrity (heuristic layer).
     *
     * Heuristic defense-in-depth layered onto AffiliateWP's approved-domain check: drops
     * attribution on HEAD/prefetch probes, headless/scraper User-Agents, non-navigation
     * Fetch Metadata signals, or missing/self-loopback Referer headers, and verifies against
     * registered direct-link hosts when supplied in $args. Because Referer and User-Agent are
     * client-supplied headers, treat this as bot/header hygiene rather than cryptographic proof.
     *
     * @param bool $is_valid
     * @param array $args
     * @return bool
     */
    public static function filter_affwp_direct_link_visit($is_valid, $args = []): bool {
        if (!$is_valid) {
            return false;
        }

        $settings = SettingsManager::get_settings();
        if (empty($settings['waf_affiliate_direct_link_armor'])) {
            return (bool) $is_valid;
        }

        $method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper(sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD']))) : 'GET';
        $ua     = isset($_SERVER['HTTP_USER_AGENT']) ? trim(sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT']))) : '';

        if ($method === 'HEAD' || self::is_headless_or_scraping_agent($ua)) {
            self::log_affiliate_incident(
                'WAF-AFFILIATE-SPOOF',
                'Affiliate Direct Link Tracking Heuristic Armor (Rule #43)',
                sprintf(
                    /* translators: %1$s: Truncated User-Agent string */
                    self::can_translate() ? __('Dropped direct link attribution from automated or HEAD probe (%1$s).', 'webcare-pro-security') : 'Dropped direct link attribution from automated or HEAD probe (%1$s).',
                    $ua !== '' ? substr($ua, 0, 80) : 'empty-ua'
                ),
                'Direct Link Headless / Prefetch Heuristic',
                substr($ua !== '' ? $ua : 'empty-ua', 0, 60),
                "Method: {$method} UA: " . substr($ua, 0, 80),
                'throttled'
            );
            return false;
        }

        foreach (['HTTP_SEC_PURPOSE', 'HTTP_PURPOSE', 'HTTP_X_MOZ'] as $prefetch_srv) {
            $pval = isset($_SERVER[$prefetch_srv]) ? strtolower(sanitize_text_field(wp_unslash($_SERVER[$prefetch_srv]))) : '';
            if ($pval !== '' && (str_contains($pval, 'prefetch') || str_contains($pval, 'prerender'))) {
                self::log_affiliate_incident(
                    'WAF-AFFILIATE-SPOOF',
                    'Affiliate Direct Link Tracking Heuristic Armor (Rule #43)',
                    sprintf(
                        /* translators: %1$s: Prefetch header value */
                        self::can_translate() ? __('Dropped direct link attribution during speculative browser prefetch (%1$s).', 'webcare-pro-security') : 'Dropped direct link attribution during speculative browser prefetch (%1$s).',
                        $pval
                    ),
                    'Direct Link Speculative Prefetch',
                    $pval,
                    'Prefetch: ' . $pval,
                    'throttled'
                );
                return false;
            }
        }

        $sec_dest = isset($_SERVER['HTTP_SEC_FETCH_DEST']) ? strtolower(sanitize_text_field(wp_unslash($_SERVER['HTTP_SEC_FETCH_DEST']))) : '';
        $sec_site = isset($_SERVER['HTTP_SEC_FETCH_SITE']) ? strtolower(sanitize_text_field(wp_unslash($_SERVER['HTTP_SEC_FETCH_SITE']))) : '';
        if (($sec_dest !== '' && in_array($sec_dest, self::COOKIE_STUFFING_DESTS, true)) || $sec_site === 'same-origin') {
            self::log_affiliate_incident(
                'WAF-AFFILIATE-SPOOF',
                'Affiliate Direct Link Tracking Heuristic Armor (Rule #43)',
                sprintf(
                    /* translators: 1: Sec-Fetch-Dest header value, 2: Sec-Fetch-Site header value */
                    self::can_translate() ? __('Dropped direct link attribution due to Fetch Metadata mismatch (dest=%1$s, site=%2$s).', 'webcare-pro-security') : 'Dropped direct link attribution due to Fetch Metadata mismatch (dest=%1$s, site=%2$s).',
                    $sec_dest !== '' ? $sec_dest : 'unset',
                    $sec_site !== '' ? $sec_site : 'unset'
                ),
                'Direct Link Fetch Metadata Mismatch',
                $sec_dest !== '' ? $sec_dest : $sec_site,
                "Sec-Fetch-Dest: {$sec_dest} Sec-Fetch-Site: {$sec_site}",
                'throttled'
            );
            return false;
        }

        $referer      = isset($_SERVER['HTTP_REFERER']) ? trim(esc_url_raw(wp_unslash($_SERVER['HTTP_REFERER']))) : '';
        $referer_host = $referer !== '' ? strtolower((string) wp_parse_url($referer, PHP_URL_HOST)) : '';
        $home_host    = function_exists('home_url') ? strtolower((string) wp_parse_url(home_url(), PHP_URL_HOST)) : '';

        if ($referer_host === '' || ($home_host !== '' && $referer_host === $home_host)) {
            self::log_affiliate_incident(
                'WAF-AFFILIATE-SPOOF',
                'Affiliate Direct Link Tracking Heuristic Armor (Rule #43)',
                sprintf(
                    /* translators: %1$s: Referer host or missing */
                    self::can_translate() ? __('Dropped direct link attribution with missing or self-loopback Referer (%1$s).', 'webcare-pro-security') : 'Dropped direct link attribution with missing or self-loopback Referer (%1$s).',
                    $referer_host !== '' ? $referer_host : 'missing'
                ),
                'Direct Link Invalid Referer Domain',
                $referer_host !== '' ? $referer_host : 'missing',
                'Referer: ' . ($referer !== '' ? $referer : 'none'),
                'throttled'
            );
            return false;
        }

        // Cross-check against registered direct-link hosts when passed in hook $args
        $registered_domains = [];
        if (is_array($args)) {
            foreach (['domain', 'url', 'allowed_domains'] as $arg_key) {
                if (!empty($args[$arg_key])) {
                    $vals = is_array($args[$arg_key]) ? $args[$arg_key] : [$args[$arg_key]];
                    foreach ($vals as $candidate) {
                        $cand_str  = strtolower(trim((string) $candidate));
                        $cand_host = str_contains($cand_str, '://') ? strtolower((string) wp_parse_url($cand_str, PHP_URL_HOST)) : preg_replace('#[:/].*$#', '', $cand_str);
                        if (is_string($cand_host) && $cand_host !== '') {
                            $registered_domains[] = ltrim($cand_host, '.');
                        }
                    }
                }
            }
        }
        if (!empty($registered_domains)) {
            $domain_matched = false;
            foreach ($registered_domains as $allowed_host) {
                if ($referer_host === $allowed_host || str_ends_with($referer_host, '.' . $allowed_host)) {
                    $domain_matched = true;
                    break;
                }
            }
            if (!$domain_matched) {
                self::log_affiliate_incident(
                    'WAF-AFFILIATE-SPOOF',
                    'Affiliate Direct Link Tracking Heuristic Armor (Rule #43)',
                    sprintf(
                        /* translators: %1$s: Referer host */
                        self::can_translate() ? __('Dropped direct link attribution because Referer host (%1$s) did not match approved affiliate domain.', 'webcare-pro-security') : 'Dropped direct link attribution because Referer host (%1$s) did not match approved affiliate domain.',
                        $referer_host
                    ),
                    'Direct Link Unapproved Referer Domain',
                    $referer_host,
                    "Referer: {$referer_host}",
                    'throttled'
                );
                return false;
            }
        }

        return true;
    }

    /**
     * Validate an affiliate registration request across email, UA, and fail-closed IP velocity.
     *
     * @return string|null Error message when rejected, null if clean.
     */
    private static function inspect_affiliate_registration(string $email_field, string $explicit_email = ''): ?string {
        $settings = SettingsManager::get_settings();
        if (empty($settings['waf_affiliate_reg_spam_protection'])) {
            return null;
        }

        $client_ip = class_exists(FirewallEngine::class) && method_exists(FirewallEngine::class, 'get_client_ip')
            ? FirewallEngine::get_client_ip()
            : '127.0.0.1';
        $ua = isset($_SERVER['HTTP_USER_AGENT']) ? trim(sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT']))) : '';

        if (self::is_headless_or_scraping_agent($ua)) {
            self::log_affiliate_incident(
                'WAF-AFFILIATE-SPAM-REG',
                'Affiliate Registration Anti-Spam Gate (Rule #43)',
                sprintf(
                    /* translators: 1: Truncated User-Agent string, 2: Client IP address */
                    self::can_translate() ? __('Blocked automated affiliate signup from headless/CLI client (%1$s) on IP %2$s.', 'webcare-pro-security') : 'Blocked automated affiliate signup from headless/CLI client (%1$s) on IP %2$s.',
                    $ua !== '' ? substr($ua, 0, 60) : 'empty-ua',
                    $client_ip
                ),
                'Headless Bot Signup',
                substr($ua !== '' ? $ua : 'empty-ua', 0, 60),
                "IP: {$client_ip} UA: " . substr($ua, 0, 80),
                'blocked'
            );
            return self::can_translate() ? __('Automated affiliate registration attempts are not permitted.', 'webcare-pro-security') : 'Automated affiliate registration attempts are not permitted.';
        }

        if (self::track_scoped_velocity(self::TRANSIENT_REG_PREFIX, 'affiliate_reg', $client_ip, 3, 3600, true)) {
            self::log_affiliate_incident(
                'WAF-AFFILIATE-SPAM-REG',
                'Affiliate Registration Anti-Spam Gate (Rule #43)',
                sprintf(
                    /* translators: %1$s: Client IP address */
                    self::can_translate() ? __('Affiliate registration rate limit exceeded from IP %1$s (max 3/hour).', 'webcare-pro-security') : 'Affiliate registration rate limit exceeded from IP %1$s (max 3/hour).',
                    $client_ip
                ),
                'Affiliate Signup Velocity Limit',
                $client_ip,
                "IP: {$client_ip}",
                'blocked'
            );
            return self::can_translate() ? __('Too many affiliate registration attempts from your IP. Please try again later.', 'webcare-pro-security') : 'Too many affiliate registration attempts from your IP. Please try again later.';
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Registration firewall gate runs alongside plugin form validation.
        $email = $explicit_email !== '' ? sanitize_email($explicit_email) : (isset($_POST[$email_field]) && is_string($_POST[$email_field]) ? sanitize_email(wp_unslash($_POST[$email_field])) : '');
        if ($email !== '' && str_contains($email, '@')) {
            $domain = strtolower((string) substr((string) strrchr($email, '@'), 1));
            if (in_array($domain, FirewallEngine::DISPOSABLE_EMAIL_DOMAINS, true)) {
                self::log_affiliate_incident(
                    'WAF-AFFILIATE-SPAM-REG',
                    'Affiliate Registration Anti-Spam Gate (Rule #43)',
                    sprintf(
                        /* translators: 1: Disposable email domain, 2: Client IP address */
                        self::can_translate() ? __('Blocked affiliate registration using disposable email domain (%1$s) from IP %2$s.', 'webcare-pro-security') : 'Blocked affiliate registration using disposable email domain (%1$s) from IP %2$s.',
                        $domain,
                        $client_ip
                    ),
                    'Disposable Email Provider',
                    $domain,
                    "IP: {$client_ip} Domain: {$domain}",
                    'blocked'
                );
                return self::can_translate() ? __('Disposable or temporary email addresses are not permitted for affiliate registration.', 'webcare-pro-security') : 'Disposable or temporary email addresses are not permitted for affiliate registration.';
            }
        }

        return null;
    }

    /**
     * Anti-Spam Gate for AffiliateWP Registration (`affwp_process_register_form`).
     *
     * @param array $data
     * @return void
     */
    public static function validate_affwp_registration($data): void {
        $err_msg = self::inspect_affiliate_registration('affwp_user_email');
        if ($err_msg === null || !function_exists('affiliate_wp')) {
            return;
        }

        $affwp = affiliate_wp();
        if (isset($affwp->register->errors) && is_object($affwp->register->errors) && method_exists($affwp->register->errors, 'add')) {
            $affwp->register->errors->add('webcare_spam_reg', $err_msg);
        } elseif (isset($affwp->login->errors) && is_object($affwp->login->errors) && method_exists($affwp->login->errors, 'add')) {
            $affwp->login->errors->add('webcare_spam_reg', $err_msg);
        }
    }

    /**
     * Pre-Registration Anti-Spam Filter for SliceWP (`slicewp_allow_affiliate_registration`).
     * Runs BEFORE SliceWP inserts the affiliate account in the database.
     *
     * @param bool $allow_registration
     * @param array $request_data
     * @return bool
     */
    public static function filter_slicewp_allow_registration(bool $allow_registration, array $request_data = []): bool {
        if (!$allow_registration) {
            return false;
        }

        $candidate_email = '';
        foreach (['email', 'user_email'] as $key) {
            if (!empty($request_data[$key]) && is_string($request_data[$key])) {
                $candidate_email = $request_data[$key];
                break;
            }
        }

        $err_msg = self::inspect_affiliate_registration('user_email', $candidate_email);
        if ($err_msg === null) {
            return true;
        }

        if (function_exists('slicewp_user_errors')) {
            $errors = slicewp_user_errors();
            if (is_object($errors) && method_exists($errors, 'add')) {
                $errors->add('webcare_spam_reg', $err_msg);
            }
        }

        return false;
    }

    /**
     * Check if a given REST route and HTTP method is a documented legitimate affiliate route.
     *
     * @param string $route Normalized REST route path.
     * @param string $method HTTP method (defaults to POST).
     * @return bool
     */
    public static function is_public_affiliate_rest_route(string $route, string $method = 'POST'): bool {
        $clean = trim(strtolower(ltrim($route, '/')), '/');
        if (str_starts_with($clean, 'wp-json/')) {
            $clean = substr($clean, 8);
        }
        $clean_method = strtoupper(trim($method));
        if (!isset(self::PUBLIC_REST_ROUTES[$clean])) {
            return false;
        }
        return in_array($clean_method, self::PUBLIC_REST_ROUTES[$clean], true);
    }

    /**
     * Check whether a REST route and HTTP method are explicitly public for an affiliate integration.
     *
     * @param string $route Normalized REST route path.
     * @param string $method HTTP method.
     * @return bool
     */
    public static function is_public_affiliate_rest_request(string $route, string $method): bool {
        return self::is_public_affiliate_rest_route($route, $method);
    }

    /**
     * Check if a given AJAX action is a documented legitimate affiliate action.
     *
     * @param string $action
     * @return bool
     */
    public static function is_public_affiliate_ajax_action(string $action): bool {
        return in_array($action, self::PUBLIC_AJAX_ACTIONS, true);
    }
}
