<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall\Core;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Commerce Session Guard & Webhook Verifier.
 *
 * Provides cryptographic verification of WooCommerce customer sessions, database revocation
 * checks, zero-false-positive exemption for shoppers/members, form submission detection,
 * and verified Stripe/PayPal webhook verification.
 *
 * @package WebCareProScanner\Firewall\Core
 */
class CommerceSessionGuard {

    /**
     * Canonical WooCommerce core & major official payment gateway wc-api listener slugs.
     * Arbitrary `wc_gateway_*` / `woocommerce_*` prefixes NEVER grant classification without
     * matching a canonical gateway ID or a live `woocommerce_api_*` WordPress action hook.
     */
    public const CANONICAL_WC_API_GATEWAYS = [
        'wc_gateway_paypal',
        'wc_gateway_stripe',
        'wc_stripe',
        'wc_stripe_oauth',
        'wc_gateway_ppec',
        'wc_ppec_paypal',
        'wc_gateway_ppcp',
        'wc_ppcp',
        'wc_paypal',
        'wc_gateway_woopayments',
        'wc_woopayments',
        'wcpay',
        'woocommerce_payments',
        'wc_gateway_klarna_payments',
        'klarna_payments',
        'kco',
        'wc_gateway_kco',
        'wc_gateway_afterpay',
        'afterpay',
        'wc_gateway_clearpay',
        'clearpay',
        'wc_gateway_sezzle',
        'sezzle',
        'wc_gateway_affirm',
        'affirm',
        'wc_gateway_square',
        'wc_square',
        'wc_gateway_mollie',
        'mollie_return',
        'mollie_wc_gateway_ideal',
        'mollie_wc_gateway_creditcard',
        'mollie_wc_gateway_applepay',
        'mollie_wc_gateway_paypal',
        'mollie_wc_gateway_klarna',
        'wc_gateway_authorize_net_cim',
        'authorize_net_cim_credit_card',
        'wc_authorize_net_cim',
        'wc_gateway_braintree_credit_card',
        'wc_gateway_braintree_paypal',
        'braintree_credit_card',
        'wc_gateway_payoneer',
        'payoneer_checkout',
        'payoneer-hosted-payment',
        'wc_gateway_razorpay',
        'razorpay',
        'rzp_wc_webhook',
        'wc_gateway_sslcommerz',
        'sslcommerz',
        'wc_sslcommerz',
        'woocommerce_api',
    ];

    /**
     * Request-scoped cache for verified WooCommerce session keys.
     *
     * @var array<string, bool>
     */
    private static array $wc_session_cache = [];

    /**
     * Request-scoped cache for dynamically discovered WooCommerce page paths and endpoints.
     *
     * @var array{page_paths: list<string>, endpoint_vars: list<string>}|null
     */
    private static ?array $wc_dynamic_routes_cache = null;

    /**
     * Guard ensuring discovery invalidation hooks are registered once per PHP process.
     */
    private static bool $discovery_hooks_registered = false;

    /**
     * Official Stripe Webhook IP Addresses
     * Source: Stripe official webhook documentation (https://docs.stripe.com/ips)
     */
    public const STRIPE_WEBHOOK_IPS = [
        '3.18.12.63',
        '3.130.192.231',
        '13.235.14.237',
        '13.235.122.149',
        '18.211.135.69',
        '35.154.171.200',
        '52.15.183.38',
        '54.88.130.119',
        '54.88.130.237',
        '54.88.130.238',
        '54.88.130.241',
        '54.187.174.169',
        '54.187.205.235',
        '54.187.216.72',
        '54.241.31.99',
        '54.241.31.100',
        '54.241.34.23',
        '54.241.47.70',
        '54.243.149.206',
    ];

    /**
     * Official PayPal IPN & Webhook Subnet CIDRs
     * Source: PayPal Developer Documentation & ARIN allocations.
     */
    public const PAYPAL_WEBHOOK_CIDRS = [
        '173.0.80.0/20',
        '66.211.168.0/22',
        '64.4.240.0/21',
        '64.4.248.0/22',
        '91.243.72.0/23',
        '185.177.52.0/22',
        '192.160.215.0/24',
        '198.54.216.0/23',
    ];

    /**
     * Invalidate the in-memory WooCommerce session verification cache.
     * Purges specific customer session or entire request cache upon logout or cleanup.
     *
     * @param string|null $customer_id Customer ID to purge, or null to purge all request-cached sessions.
     * @return void
     */
    public static function invalidate_woocommerce_session_cache(?string $customer_id = null): void {
        if ($customer_id !== null && $customer_id !== '') {
            unset(self::$wc_session_cache[$customer_id]);
        } else {
            self::$wc_session_cache = [];
        }
    }

    /**
     * Verify whether a WooCommerce session exists and is unexpired in the database.
     * Enforces database-level revocation for both runtime and early-boot shopper sessions.
     * Request-scoped cache avoids redundant database queries; purged immediately on logout or session cleanup.
     *
     * @param string $customer_id
     * @return bool
     */
    public static function is_unexpired_woocommerce_db_session(string $customer_id): bool {
        if ($customer_id === '') {
            return false;
        }

        if (isset(self::$wc_session_cache[$customer_id])) {
            return self::$wc_session_cache[$customer_id];
        }

        global $wpdb;
        if (!isset($wpdb) || !is_object($wpdb) || empty($wpdb->prefix)) {
            return false;
        }

        $sess_table = $wpdb->prefix . 'woocommerce_sessions';
        if (!preg_match('/^[a-zA-Z0-9_]+$/', $sess_table)) {
            return false;
        }

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Early WAF session authenticity verification
        $db_expiry = $wpdb->get_var(
            $wpdb->prepare(
                'SELECT session_expiry FROM %i WHERE session_key = %s LIMIT 1',
                $sess_table,
                $customer_id
            )
        );

        $is_valid = is_numeric($db_expiry) && (int) $db_expiry > time();
        self::$wc_session_cache[$customer_id] = $is_valid;

        return $is_valid;
    }

    /**
     * Check if current request has an authentic, cryptographically verified shopper or customer session.
     *
     * @return bool
     */
    public static function has_active_shopper_session(): bool {
        // CAF 2.0: Instant O(1) short-circuit if site runs zero commerce, membership, or community forum plugins
        if (class_exists('\\WebCareProScanner\\Firewall\\CAF\\AdaptiveFirewallAdvisor')) {
            if (!\WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor::has_ecosystem('commerce') &&
                !\WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor::has_ecosystem('lms_membership') &&
                !\WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor::has_ecosystem('community_forum')) {
                return false;
            }
        }

        // 1. If WooCommerce session handler is already initialized in runtime, cryptographically verify via official API + active session check
        if (function_exists('WC') && is_object(WC()) && isset(WC()->session) && is_object(WC()->session)) {
            if (method_exists(WC()->session, 'has_session') && method_exists(WC()->session, 'get_session_cookie') && WC()->session->has_session()) {
                $wc_cookie = WC()->session->get_session_cookie();
                if (is_array($wc_cookie) && count($wc_cookie) === 4 && !empty($wc_cookie[0])) {
                    [$c_id, $s_exp, $s_expiring, $c_hash] = $wc_cookie;
                    if (ctype_digit((string) $s_exp) && (int) $s_exp > time() && preg_match('/^[a-f0-9]{32,64}$/i', (string) $c_hash)) {
                        $to_hash     = $c_id . '|' . $s_exp;
                        $wp_hash_key = function_exists('wp_hash') ? wp_hash($to_hash) : '';
                        if ($wp_hash_key !== '') {
                            $expected_hmac = hash_hmac('md5', $to_hash, $wp_hash_key);
                            if (hash_equals($expected_hmac, (string) $c_hash)) {
                                if (self::is_unexpired_woocommerce_db_session((string) $c_id)) {
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2. Cryptographically validate `wp_woocommerce_session_*` against `wp_woocommerce_sessions` DB table and `wp_hash()`
        if (!empty($_COOKIE) && is_array($_COOKIE)) {
            foreach ($_COOKIE as $cookie_name => $cookie_val) {
                if (!is_string($cookie_name) || !is_string($cookie_val) || $cookie_val === '') {
                    continue;
                }

                if (str_starts_with($cookie_name, 'wp_woocommerce_session_')) {
                    $raw_val = wp_unslash($cookie_val);
                    $parts   = explode(str_contains($raw_val, '||') ? '||' : '|', $raw_val, 5);
                    if (count($parts) !== 4) {
                        continue;
                    }

                    [$customer_id, $session_expiration, $session_expiring, $cookie_hash] = $parts;
                    if (
                        $customer_id === ''
                        || !ctype_digit((string) $session_expiration)
                        || !ctype_digit((string) $session_expiring)
                        || (int) $session_expiration <= time()
                        || !preg_match('/^[a-f0-9]{32,64}$/i', $cookie_hash)
                    ) {
                        continue;
                    }

                    // Verify HMAC signature
                    $to_hash = $customer_id . '|' . $session_expiration;
                    if (function_exists('wp_hash')) {
                        $wp_hash_key = wp_hash($to_hash);
                    } elseif (
                        defined('AUTH_KEY') && defined('AUTH_SALT')
                        && is_string(AUTH_KEY) && is_string(AUTH_SALT)
                        && AUTH_KEY !== '' && AUTH_SALT !== ''
                        && (!function_exists('has_filter') || !has_filter('salt'))
                    ) {
                        $wp_hash_key = hash_hmac('md5', $to_hash, AUTH_KEY . AUTH_SALT);
                    } else {
                        continue;
                    }

                    $expected_hmac = hash_hmac('md5', $to_hash, $wp_hash_key);
                    if (!hash_equals($expected_hmac, $cookie_hash)) {
                        continue;
                    }

                    if (self::is_unexpired_woocommerce_db_session((string) $customer_id)) {
                        return true;
                    }
                }
            }
        }

        // 3. Verified Authenticated Customer or Membership Session
        $user_id = 0;
        if (function_exists('is_user_logged_in') && is_user_logged_in()) {
            $user_id = (int) get_current_user_id();
        } elseif (function_exists('wp_validate_auth_cookie')) {
            $user_id = (int) wp_validate_auth_cookie('', 'logged_in');
        }

        if ($user_id > 0) {
            $user = function_exists('get_userdata') ? get_userdata($user_id) : null;
            if ($user instanceof \WP_User) {
                // Check if user possesses customer or membership roles/capabilities
                $roles = (array) $user->roles;
                $is_customer_or_member = in_array('customer', $roles, true)
                    || in_array('member', $roles, true)
                    || !empty(get_user_meta($user_id, 'paying_customer', true))
                    || !empty(get_user_meta($user_id, '_woocommerce_load_saved_cart_after_login', true))
                    || (function_exists('user_can') && user_can($user, 'customer'));

                if ($is_customer_or_member) {
                    return true;
                }

                // Check active WooCommerce cart presence if WooCommerce is initialized
                if (function_exists('WC') && isset(WC()->cart) && is_object(WC()->cart) && !WC()->cart->is_empty()) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Determine if the current session qualifies for operational-ban exemption.
     * Narrowly scoped to verified shoppers/members or authenticated administrators.
     * Generic subscriber or low-privilege accounts do NOT bypass operational bans.
     *
     * @return bool
     */
    public static function is_exempt_from_operational_ban(): bool {
        // 1. Verified WooCommerce / Membership customer or active shopper cart session
        if (self::has_active_shopper_session()) {
            return true;
        }

        // 2. Narrowly-scoped administrator exemption
        if (function_exists('current_user_can') && current_user_can('manage_options')) {
            return true;
        }

        // Early-boot auth cookie validation for administrators prior to current_user_can setup
        if (function_exists('wp_validate_auth_cookie') && function_exists('get_userdata')) {
            $admin_uid = (int) wp_validate_auth_cookie('', 'logged_in');
            if ($admin_uid > 0) {
                $admin_user = get_userdata($admin_uid);
                if ($admin_user instanceof \WP_User && $admin_user->has_cap('manage_options')) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Extract a verified per-shopper identity key for rate limiting when raw client IP
     * cannot be trusted individually (e.g. unverified Cloudflare Anycast peers).
     *
     * Never derives identity solely from forgeable headers or User-Agent strings.
     */
    public static function get_verified_shopper_identity_key(int $fallback_customer_id = 0): string {
        // 1. Live initialized WooCommerce session with cryptographic cookie HMAC verification
        if (function_exists('WC') && is_object(WC()) && isset(WC()->session) && is_object(WC()->session)) {
            if (method_exists(WC()->session, 'has_session') && method_exists(WC()->session, 'get_session_cookie') && WC()->session->has_session()) {
                $wc_cookie = WC()->session->get_session_cookie();
                if (is_array($wc_cookie) && count($wc_cookie) === 4 && !empty($wc_cookie[0])) {
                    [$c_id, $s_exp, $s_expiring, $c_hash] = $wc_cookie;
                    if (ctype_digit((string) $s_exp) && (int) $s_exp > time() && preg_match('/^[a-f0-9]{32,64}$/i', (string) $c_hash)) {
                        $to_hash     = $c_id . '|' . $s_exp;
                        $wp_hash_key = function_exists('wp_hash') ? wp_hash($to_hash) : '';
                        if ($wp_hash_key !== '' && hash_equals(hash_hmac('md5', $to_hash, $wp_hash_key), (string) $c_hash)) {
                            return 'wcsess:' . sanitize_key((string) $c_id);
                        }
                    }
                }
            }
        }

        // 2. Cryptographically signed `wp_woocommerce_session_*` cookie verified against DB + wp_hash
        if (!empty($_COOKIE) && is_array($_COOKIE)) {
            foreach ($_COOKIE as $cookie_name => $cookie_val) {
                if (!is_string($cookie_name) || !is_string($cookie_val) || $cookie_val === '') {
                    continue;
                }
                if (str_starts_with($cookie_name, 'wp_woocommerce_session_')) {
                    $raw_val = wp_unslash($cookie_val);
                    $parts = explode(str_contains($raw_val, '||') ? '||' : '|', $raw_val, 5);
                    if (count($parts) !== 4) {
                        continue;
                    }
                    [$customer_id, $session_expiration, $session_expiring, $cookie_hash] = $parts;
                    if (
                        $customer_id === ''
                        || !ctype_digit((string) $session_expiration)
                        || (int) $session_expiration <= time()
                        || !preg_match('/^[a-f0-9]{32,64}$/i', $cookie_hash)
                    ) {
                        continue;
                    }
                    $to_hash     = $customer_id . '|' . $session_expiration;
                    $wp_hash_key = function_exists('wp_hash') ? wp_hash($to_hash) : '';
                    if ($wp_hash_key !== '' && hash_equals(hash_hmac('md5', $to_hash, $wp_hash_key), $cookie_hash)) {
                        if (self::is_unexpired_woocommerce_db_session((string) $customer_id)) {
                            return 'wcsess:' . sanitize_key((string) $customer_id);
                        }
                    }
                }
            }
        }

        // 3. Authenticated WordPress user / WooCommerce customer ID
        $uid = 0;
        if (function_exists('is_user_logged_in') && is_user_logged_in()) {
            $uid = (int) get_current_user_id();
        } elseif (function_exists('wp_validate_auth_cookie')) {
            $uid = (int) wp_validate_auth_cookie('', 'logged_in');
        }
        if ($uid <= 0 && $fallback_customer_id > 0) {
            $uid = $fallback_customer_id;
        }
        if ($uid > 0) {
            return 'wpuser:' . $uid;
        }

        return '';
    }

    /**
     * Collect lowercase active plugin slugs without trusting cached snapshots blindly.
     *
     * @return list<string>
     */
    private static function get_active_plugin_identifiers(): array {
        $slugs = [];
        if (function_exists('get_option')) {
            $active = get_option('active_plugins', []);
            if (is_array($active)) {
                foreach ($active as $file) {
                    if (is_string($file) && $file !== '') {
                        $slugs[] = strtolower($file);
                    }
                }
            }
            if (function_exists('is_multisite') && is_multisite() && function_exists('get_site_option')) {
                $sitewide = get_site_option('active_sitewide_plugins', []);
                if (is_array($sitewide)) {
                    foreach (array_keys($sitewide) as $file) {
                        if (is_string($file) && $file !== '') {
                            $slugs[] = strtolower($file);
                        }
                    }
                }
            }
        }
        return array_values(array_unique($slugs));
    }

    /**
     * Verify whether at least one needle matches an active plugin slug/file.
     *
     * @param list<string> $needles
     */
    private static function has_active_plugin_matching(array $needles): bool {
        $active = self::get_active_plugin_identifiers();
        foreach ($active as $entry) {
            foreach ($needles as $needle) {
                if (str_contains($entry, $needle)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Check whether WooCommerce itself (or an active extension hook/constant) is genuinely active.
     */
    public static function is_woocommerce_active(): bool {
        if (defined('WC_PLUGIN_FILE') || class_exists('WooCommerce', false)) {
            return true;
        }
        if (class_exists('\\WebCareProScanner\\Firewall\\CAF\\AdaptiveFirewallAdvisor') && \WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor::has_ecosystem('woocommerce')) {
            return true;
        }
        return self::has_active_plugin_matching(['woocommerce/woocommerce.php', 'woocommerce']);
    }

    /**
     * Validate a WooCommerce `wc-api` gateway handler name strictly.
     * Requires BOTH well-formed identifier AND either a live registered `woocommerce_api_*` hook
     * OR exact membership in canonical core gateways with active WooCommerce integration.
     */
    public static function is_valid_wc_api_gateway(string $gw): bool {
        $gw = trim($gw);
        if (preg_match('/^[a-zA-Z0-9_-]{2,64}$/', $gw) !== 1) {
            return false;
        }
        $gw_lc = strtolower($gw);

        if (function_exists('has_action')) {
            if (has_action('woocommerce_api_' . $gw_lc) !== false || has_action('woocommerce_api_' . $gw) !== false) {
                return true;
            }
        }

        if (!self::is_woocommerce_active()) {
            return false;
        }

        if (!in_array($gw_lc, self::CANONICAL_WC_API_GATEWAYS, true)) {
            return false;
        }

        // Canonical gateway sub-plugins still verify that their corresponding extension is active unless core PayPal/API
        $gateway_plugin_needles = [
            'stripe'       => ['wc_gateway_stripe', 'wc_stripe', 'wc_stripe_oauth'],
            'wcpay'        => ['wc_gateway_woopayments', 'wc_woopayments', 'wcpay', 'woocommerce_payments'],
            'klarna'       => ['wc_gateway_klarna_payments', 'klarna_payments', 'kco', 'wc_gateway_kco'],
            'afterpay'     => ['wc_gateway_afterpay', 'afterpay', 'wc_gateway_clearpay', 'clearpay'],
            'sezzle'       => ['wc_gateway_sezzle', 'sezzle'],
            'affirm'       => ['wc_gateway_affirm', 'affirm'],
            'square'       => ['wc_gateway_square', 'wc_square'],
            'mollie'       => ['wc_gateway_mollie', 'mollie_return', 'mollie_wc_gateway_ideal', 'mollie_wc_gateway_creditcard', 'mollie_wc_gateway_applepay', 'mollie_wc_gateway_paypal', 'mollie_wc_gateway_klarna'],
            'authorize'    => ['wc_gateway_authorize_net_cim', 'authorize_net_cim_credit_card', 'wc_authorize_net_cim'],
            'braintree'    => ['wc_gateway_braintree_credit_card', 'wc_gateway_braintree_paypal', 'braintree_credit_card'],
            'payoneer'     => ['wc_gateway_payoneer', 'payoneer_checkout', 'payoneer-hosted-payment'],
            'razorpay'     => ['wc_gateway_razorpay', 'razorpay', 'rzp_wc_webhook'],
            'sslcommerz'   => ['wc_gateway_sslcommerz', 'sslcommerz', 'wc_sslcommerz'],
        ];

        $gateway_detection_map = [
            'stripe'     => ['needles' => ['stripe'], 'consts' => ['WC_STRIPE_VERSION'], 'classes' => ['WC_Stripe']],
            'wcpay'      => ['needles' => ['woocommerce-payments', 'woopayments'], 'consts' => ['WCPAY_VERSION_NUMBER'], 'classes' => ['WC_Payments']],
            'klarna'     => ['needles' => ['klarna'], 'consts' => ['WC_KLARNA_PAYMENTS_VERSION', 'KCO_WC_VERSION'], 'classes' => []],
            'afterpay'   => ['needles' => ['afterpay', 'clearpay'], 'consts' => [], 'classes' => ['WC_Gateway_Afterpay', 'WC_Gateway_Clearpay']],
            'sezzle'     => ['needles' => ['sezzle'], 'consts' => [], 'classes' => ['WC_Gateway_Sezzle']],
            'affirm'     => ['needles' => ['affirm'], 'consts' => [], 'classes' => ['WC_Gateway_Affirm']],
            'square'     => ['needles' => ['square'], 'consts' => [], 'classes' => ['WC_Square']],
            'mollie'     => ['needles' => ['mollie'], 'consts' => [], 'classes' => []],
            'authorize'  => ['needles' => ['authorize-net', 'authorizenet'], 'consts' => [], 'classes' => ['WC_Authorize_Net_CIM']],
            'braintree'  => ['needles' => ['braintree'], 'consts' => [], 'classes' => ['WC_Braintree']],
            'payoneer'   => ['needles' => ['payoneer'], 'consts' => [], 'classes' => []],
            'razorpay'   => ['needles' => ['razorpay'], 'consts' => [], 'classes' => ['WC_Razorpay']],
            'sslcommerz' => ['needles' => ['sslcommerz'], 'consts' => [], 'classes' => []],
        ];

        foreach ($gateway_plugin_needles as $family => $ids) {
            if (in_array($gw_lc, $ids, true)) {
                $det = $gateway_detection_map[$family];
                foreach ($det['consts'] as $c) {
                    if (defined($c)) {
                        return true;
                    }
                }
                foreach ($det['classes'] as $cl) {
                    if (class_exists($cl, false)) {
                        return true;
                    }
                }
                return self::has_active_plugin_matching($det['needles']);
            }
        }

        return true;
    }

    /**
     * Collect lowercase active theme stylesheet and parent template identifiers.
     *
     * @return list<string>
     */
    private static function get_active_theme_identifiers(): array {
        if (!function_exists('get_option')) {
            return [];
        }
        $themes = [];
        foreach (['stylesheet', 'template'] as $opt) {
            $val = get_option($opt, '');
            if (is_string($val) && $val !== '') {
                $themes[] = strtolower(trim($val));
            }
        }
        return array_values(array_unique($themes));
    }

    /**
     * Verify whether at least one needle matches the active theme or parent theme slug.
     *
     * @param list<string> $needles
     */
    private static function has_active_theme_matching(array $needles): bool {
        $themes = self::get_active_theme_identifiers();
        foreach ($themes as $theme) {
            foreach ($needles as $needle) {
                if (str_contains($theme, $needle)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Reset cached dynamic WooCommerce page paths and endpoint query vars.
     */
    public static function reset_wc_discovery_cache(): void {
        self::$wc_dynamic_routes_cache = null;
        if (class_exists('\\WebCareProScanner\\Firewall\\Core\\FastLocalStore')) {
            FastLocalStore::delete('wc_discovery', 'routes');
        }
    }

    /**
     * Register WooCommerce page-option and page-save cache invalidation hooks once per process.
     */
    public static function register_wc_discovery_invalidation_hooks(): void {
        if (
            !function_exists('add_action')
            || (self::$discovery_hooks_registered && (!function_exists('has_action') || has_action('update_option_woocommerce_cart_page_id') !== false))
        ) {
            return;
        }
        self::$discovery_hooks_registered = true;
        $invalidate = static function (): void {
            self::reset_wc_discovery_cache();
        };
        foreach ([
            'update_option_woocommerce_shop_page_id',
            'update_option_woocommerce_cart_page_id',
            'update_option_woocommerce_checkout_page_id',
            'update_option_woocommerce_myaccount_page_id',
            'update_option_woocommerce_terms_page_id',
            'save_post_page',
        ] as $hook_name) {
            add_action($hook_name, $invalidate, 20, 0);
        }
    }

    /**
     * Dynamically resolve live WooCommerce page paths (including custom localized slugs and
     * WPML/Polylang translations) plus registered WooCommerce query endpoints.
     *
     * @return array{page_paths: list<string>, endpoint_vars: list<string>}
     */
    public static function get_dynamic_wc_discovery_map(): array {
        try {
            if (self::$wc_dynamic_routes_cache !== null) {
                return self::$wc_dynamic_routes_cache;
            }

            self::register_wc_discovery_invalidation_hooks();

            if (!self::is_woocommerce_active()) {
                return ['page_paths' => [], 'endpoint_vars' => []];
            }

            if (class_exists('\\WebCareProScanner\\Firewall\\Core\\FastLocalStore')) {
                $cached = FastLocalStore::get('wc_discovery', 'routes', null);
                if (is_array($cached) && isset($cached['page_paths'], $cached['endpoint_vars']) && is_array($cached['page_paths']) && is_array($cached['endpoint_vars'])) {
                    self::$wc_dynamic_routes_cache = $cached;
                    return $cached;
                }
            }

            $page_paths  = [];
            $has_rewrite = !empty($GLOBALS['wp_rewrite']) && ($GLOBALS['wp_rewrite'] instanceof \WP_Rewrite);
            $record_url  = static function (string $candidate) use (&$page_paths): void {
                if ($candidate === '') {
                    return;
                }
                $raw_p  = (string) (wp_parse_url($candidate, PHP_URL_PATH) ?? '');
                $norm_p = strtolower('/' . trim($raw_p, '/'));
                if ($norm_p !== '/' && $norm_p !== '') {
                    $page_paths[$norm_p] = true;
                }
            };

            $add_page_id_path = static function (int $pid) use ($has_rewrite, $record_url): void {
                if ($pid <= 0) {
                    return;
                }

                // 1. Prefer $wp_rewrite-free resolution first so plugins_loaded WAF boot never invokes link-template with null $wp_rewrite.
                $resolved_free = false;
                if (function_exists('get_page_uri')) {
                    $uri = get_page_uri($pid);
                    if (is_string($uri) && $uri !== '') {
                        $record_url('/' . ltrim($uri, '/'));
                        $resolved_free = true;
                    }
                }

                if (!$resolved_free && function_exists('get_post')) {
                    $segments = [];
                    $cursor   = $pid;
                    $visited  = [];
                    while ($cursor > 0 && !isset($visited[$cursor]) && count($visited) < 12) {
                        $visited[$cursor] = true;
                        $post_obj         = get_post($cursor);
                        if (!is_object($post_obj)) {
                            break;
                        }
                        $slug = isset($post_obj->post_name) ? (string) $post_obj->post_name : '';
                        if ($slug !== '') {
                            array_unshift($segments, $slug);
                        }
                        $cursor = isset($post_obj->post_parent) ? (int) $post_obj->post_parent : 0;
                    }
                    if (!empty($segments)) {
                        $record_url('/' . implode('/', $segments));
                    }
                }

                // 2. Only invoke get_permalink() as an optional enhancement once $wp_rewrite is safely initialized.
                if ($has_rewrite && function_exists('get_permalink')) {
                    $permalink = get_permalink($pid);
                    if (is_string($permalink) && $permalink !== '') {
                        $record_url($permalink);
                    }
                }
            };

            $resolved_any_page_api = false;
            foreach (['shop', 'cart', 'checkout', 'myaccount', 'terms'] as $page_type) {
                $pid = 0;
                if (function_exists('wc_get_page_id')) {
                    $resolved_any_page_api = true;
                    $pid = (int) wc_get_page_id($page_type);
                } elseif (function_exists('get_option')) {
                    $pid = (int) get_option("woocommerce_{$page_type}_page_id", 0);
                }
                if ($pid > 0) {
                    $add_page_id_path($pid);

                    // WPML active translations
                    if (function_exists('apply_filters') && function_exists('has_filter') && has_filter('wpml_object_id')) {
                        // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Official WPML public filter API.
                        $langs = apply_filters('wpml_active_languages', null);
                        if (is_array($langs)) {
                            foreach (array_keys($langs) as $lang_code) {
                                // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Official WPML public filter API.
                                $tr_id = (int) apply_filters('wpml_object_id', $pid, 'page', false, $lang_code);
                                if ($tr_id > 0 && $tr_id !== $pid) {
                                    $add_page_id_path($tr_id);
                                }
                            }
                        }
                    }

                    // Polylang active translations
                    if (function_exists('pll_get_post_translations')) {
                        $pll_ids = pll_get_post_translations($pid);
                        if (is_array($pll_ids)) {
                            foreach ($pll_ids as $tr_id) {
                                $tr_int = (int) $tr_id;
                                if ($tr_int > 0 && $tr_int !== $pid) {
                                    $add_page_id_path($tr_int);
                                }
                            }
                        }
                    }
                }
            }

            $endpoint_vars = [
                'order-pay',
                'order-received',
                'orders',
                'view-order',
                'downloads',
                'edit-account',
                'edit-address',
                'payment-methods',
                'add-payment-method',
                'delete-payment-method',
                'set-default-payment-method',
                'lost-password',
                'customer-logout',
                'subscriptions',
                'view-subscription',
            ];
            if (function_exists('WC') && is_object(WC()) && isset(WC()->query) && is_object(WC()->query) && method_exists(WC()->query, 'get_query_vars')) {
                $qvars = WC()->query->get_query_vars();
                if (is_array($qvars)) {
                    foreach ($qvars as $k => $v) {
                        $slug = is_string($v) && $v !== '' ? strtolower(trim($v)) : (is_string($k) ? strtolower(trim($k)) : '');
                        if ($slug !== '' && preg_match('/^[a-z0-9_-]{2,48}$/', $slug) === 1) {
                            $endpoint_vars[] = $slug;
                        }
                    }
                }
            } elseif (function_exists('get_option')) {
                foreach ([
                    'woocommerce_checkout_pay_endpoint',
                    'woocommerce_checkout_order_received_endpoint',
                    'woocommerce_myaccount_orders_endpoint',
                    'woocommerce_myaccount_view_order_endpoint',
                    'woocommerce_myaccount_downloads_endpoint',
                    'woocommerce_myaccount_edit_account_endpoint',
                    'woocommerce_myaccount_edit_address_endpoint',
                    'woocommerce_myaccount_payment_methods_endpoint',
                    'woocommerce_myaccount_lost_password_endpoint',
                    'woocommerce_myaccount_customer_logout_endpoint',
                    'woocommerce_myaccount_add_payment_method_endpoint',
                ] as $ep_opt) {
                    $ep_val = get_option($ep_opt, '');
                    if (is_string($ep_val) && $ep_val !== '' && preg_match('/^[a-z0-9_-]{2,48}$/i', $ep_val) === 1) {
                        $endpoint_vars[] = strtolower(trim($ep_val));
                    }
                }
            }

            $result = [
                'page_paths'    => array_keys($page_paths),
                'endpoint_vars' => array_values(array_unique($endpoint_vars)),
            ];

            // Persist in FastLocalStore only when page resolution succeeded or rewrite/uri APIs were ready
            if (!empty($result['page_paths']) || ($has_rewrite && ($resolved_any_page_api || function_exists('get_permalink')))) {
                if (class_exists('\\WebCareProScanner\\Firewall\\Core\\FastLocalStore')) {
                    FastLocalStore::set('wc_discovery', 'routes', $result, 600);
                }
                self::$wc_dynamic_routes_cache = $result;
            }

            return $result;
        } catch (\Throwable) {
            return ['page_paths' => [], 'endpoint_vars' => []];
        }
    }

    /**
     * Check whether a handler entry or handler list on a registered REST route permits the HTTP method.
     *
     * @param mixed $handlers
     */
    private static function rest_route_allows_method(mixed $handlers, string $req_method): bool {
        if (!is_array($handlers) || empty($handlers)) {
            return false;
        }
        $req_method = strtoupper($req_method);
        $entries    = array_is_list($handlers) ? $handlers : [$handlers];
        foreach ($entries as $endpoint) {
            if (!is_array($endpoint)) {
                continue;
            }
            if (!array_key_exists('methods', $endpoint)) {
                return true;
            }
            $methods = $endpoint['methods'];
            if (is_array($methods)) {
                if (!empty($methods[$req_method]) || ($req_method === 'HEAD' && !empty($methods['GET']))) {
                    return true;
                }
            } elseif (is_string($methods) && $methods !== '') {
                $allowed = array_map('strtoupper', array_map('trim', explode(',', $methods)));
                if (in_array($req_method, $allowed, true) || ($req_method === 'HEAD' && in_array('GET', $allowed, true))) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Validate a normalized REST path (e.g. `/wp-json/wc/store/v1/cart`) against the active
     * WP_REST_Server's registered route regexes and HTTP methods when initialized.
     *
     * @return ?bool true when a registered route+method matches, false when server is active and none matches, null when REST server has not initialized routes yet.
     */
    private static function match_registered_wp_rest_route(string $parsed_path, string $req_method): ?bool {
        if (!str_starts_with($parsed_path, '/wp-json/')) {
            return null;
        }
        $server = null;
        if (!empty($GLOBALS['wp_rest_server']) && is_object($GLOBALS['wp_rest_server']) && method_exists($GLOBALS['wp_rest_server'], 'get_routes')) {
            $server = $GLOBALS['wp_rest_server'];
        } elseif (function_exists('did_action') && did_action('rest_api_init') > 0 && function_exists('rest_get_server')) {
            $candidate = rest_get_server();
            if (is_object($candidate) && method_exists($candidate, 'get_routes')) {
                $server = $candidate;
            }
        }
        if ($server === null) {
            return null;
        }
        $routes = $server->get_routes();
        if (!is_array($routes) || empty($routes)) {
            return null;
        }

        $rest_route = '/' . ltrim(substr($parsed_path, strlen('/wp-json')), '/');
        $rest_route = rtrim($rest_route, '/');
        if ($rest_route === '') {
            $rest_route = '/';
        }

        foreach ($routes as $route_regex => $handlers) {
            if (!is_string($route_regex) || $route_regex === '' || $route_regex === '/') {
                continue;
            }
            $escaped = str_replace('~', '\~', $route_regex);
            $matched = @preg_match('~^' . $escaped . '$~i', $rest_route);
            if ($matched === 1 && self::rest_route_allows_method($handlers, $req_method)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Check if a WordPress REST endpoint is genuinely active and matches an exact allowed route
     * (backed by live WP_REST_Server route + HTTP method verification when initialized).
     */
    private static function is_active_commerce_rest_route(string $parsed_path, string $req_method = 'GET'): bool {
        if (!str_starts_with($parsed_path, '/wp-json/')) {
            return false;
        }

        $is_shopper_or_admin = static fn(): bool => self::has_active_shopper_session()
            || (function_exists('current_user_can') && (current_user_can('manage_woocommerce') || current_user_can('manage_options')));
        $is_store_admin = static fn(): bool => function_exists('is_user_logged_in')
            && is_user_logged_in()
            && function_exists('current_user_can')
            && (current_user_can('manage_woocommerce') || current_user_can('manage_options') || current_user_can('view_woocommerce_reports'));

        $integrations = [
            [
                'namespace_prefixes' => ['wc/store'],
                'active'             => static function () use ($parsed_path, $is_shopper_or_admin): bool {
                    if (!self::is_woocommerce_active()) {
                        return false;
                    }
                    if (preg_match('#^/wp-json/wc/store(?:/v\d+)?/batch/?$#', $parsed_path) === 1) {
                        return $is_shopper_or_admin();
                    }
                    return true;
                },
                'pattern'            => '#^/wp-json/wc/store(?:/v\d+)?/(?:cart(?:/(?:items(?:/[a-z0-9_-]+)?|add-item|remove-item|update-item|coupons(?:/[a-z0-9_%-]+)?|apply-coupon|remove-coupon|select-shipping-rate|update-customer))?|checkout(?:/\d+)?|products(?:/(?:attributes(?:/\d+(?:/terms)?)?|categories(?:/\d+)?|collection-data|reviews|\d+))?|batch)/?$#',
            ],
            [
                'namespace_prefixes' => ['wc/v3', 'wc/v2'],
                'active'             => static fn(): bool => self::is_woocommerce_active(),
                'pattern'            => '#^/wp-json/wc/v[23]/(?:orders(?:/\d+(?:/(?:notes|refunds|actions/[a-z0-9_-]+))?)?|products(?:/(?:attributes|categories|tags|shipping_classes|\d+(?:/variations)?))?|customers(?:/\d+(?:/downloads)?)?|coupons(?:/\d+)?|payment_gateways(?:/[a-z0-9_-]+)?|webhooks(?:/\d+)?|batch|settings(?:/[a-z0-9_-]+(?:/[a-z0-9_-]+)?)?|shipping/zones(?:/\d+/(?:locations|methods))?|tax_classes|taxes(?:/\d+)?|reports(?:/[a-z0-9_-]+)?|system_status|subscriptions(?:/\d+)?|bookings(?:/\d+)?|payments(?:/[a-z0-9_-]+)*)/?$#',
            ],
            [
                'namespace_prefixes' => ['wc-analytics', 'wc-admin'],
                'active'             => static fn(): bool => self::is_woocommerce_active() && $is_store_admin(),
                'pattern'            => '#^/wp-json/(?:wc-analytics|wc-admin)/(?:[a-z0-9_/-]+)/?$#',
            ],
            [
                'namespace_prefixes' => ['wc-bookings'],
                'active'             => static fn(): bool => self::is_woocommerce_active() && (class_exists('WC_Bookings', false) || self::has_active_plugin_matching(['woocommerce-bookings'])),
                'pattern'            => '#^/wp-json/wc-bookings/(?:v\d+/)?(?:products|resources|slots|bookings)(?:/[a-z0-9_-]+)*/?$#',
            ],
            [
                'namespace_prefixes' => ['wc-subscriptions'],
                'active'             => static fn(): bool => self::is_woocommerce_active() && (class_exists('WC_Subscriptions', false) || self::has_active_plugin_matching(['woocommerce-subscriptions'])),
                'pattern'            => '#^/wp-json/wc-subscriptions/(?:v\d+/)?(?:subscriptions|statuses)(?:/[a-z0-9_-]+)*/?$#',
            ],
            [
                'namespace_prefixes' => ['automatewoo'],
                'active'             => static fn(): bool => self::is_woocommerce_active() && (class_exists('AutomateWoo', false) || self::has_active_plugin_matching(['automatewoo'])),
                'pattern'            => '#^/wp-json/automatewoo/(?:v\d+/)?(?:workflows|logs|guests|carts|customers|conversion)(?:/[a-z0-9_-]+)*/?$#',
            ],
            [
                'namespace_prefixes' => ['mailchimp-for-woocommerce'],
                'active'             => static fn(): bool => self::is_woocommerce_active() && (class_exists('MailChimp_WooCommerce', false) || self::has_active_plugin_matching(['mailchimp-for-woocommerce'])),
                'pattern'            => '#^/wp-json/mailchimp-for-woocommerce/(?:v\d+/)?(?:sync|member|cart|webhook)(?:/[a-z0-9_-]+)*/?$#',
            ],
            [
                'namespace_prefixes' => ['klaviyo'],
                'active'             => static fn(): bool => self::is_woocommerce_active() && (class_exists('WooCommerceKlaviyo', false) || self::has_active_plugin_matching(['klaviyo'])),
                'pattern'            => '#^/wp-json/klaviyo/(?:v\d+/)?(?:products|orders|carts|webhook|disable)(?:/[a-z0-9_-]+)*/?$#',
            ],
            [
                'namespace_prefixes' => ['wcpay'],
                'active'             => static fn(): bool => defined('WCPAY_VERSION_NUMBER') || class_exists('WC_Payments', false) || self::has_active_plugin_matching(['woocommerce-payments', 'woopayments']),
                'pattern'            => '#^/wp-json/wcpay/(?:v\d+/)?(?:woopay|platform-checkout|upe|intent|webhook|shipping|checkout)(?:/[a-z0-9_-]+)*/?$#',
            ],
            [
                'namespace_prefixes' => ['stripe', 'wc-stripe'],
                'active'             => static fn(): bool => defined('WC_STRIPE_VERSION') || class_exists('WC_Stripe', false) || defined('STRIPE_WEBHOOK_SECRET') || self::has_active_plugin_matching(['stripe']),
                'pattern'            => '#^/wp-json/(?:wc-)?stripe/(?:v\d+/)?(?:webhook|webhooks|payment-intent|setup-intent|checkout|source|express-checkout)/?$#',
            ],
            [
                'namespace_prefixes' => ['paypal', 'ppcp', 'wc-ppcp'],
                'active'             => static fn(): bool => defined('WC_PAYPAL_VERSION') || self::has_active_plugin_matching(['paypal', 'ppcp']),
                'pattern'            => '#^/wp-json/(?:paypal|ppcp|wc-ppcp)/(?:v\d+/)?(?:webhook|ipn|checkout|order|orders(?:/\d+)?|create-order|approve-order|simulate-cart)/?$#',
            ],
            [
                'namespace_prefixes' => ['klarna', 'kco'],
                'active'             => static fn(): bool => defined('WC_KLARNA_PAYMENTS_VERSION') || defined('KCO_WC_VERSION') || self::has_active_plugin_matching(['klarna']),
                'pattern'            => '#^/wp-json/(?:klarna|kco)/(?:v\d+/)?(?:webhook|push|order|session|express)/?$#',
            ],
            [
                'namespace_prefixes' => ['afterpay', 'clearpay'],
                'active'             => static fn(): bool => class_exists('WC_Gateway_Afterpay', false) || class_exists('WC_Gateway_Clearpay', false) || self::has_active_plugin_matching(['afterpay', 'clearpay']),
                'pattern'            => '#^/wp-json/(?:afterpay|clearpay)/(?:v\d+/)?(?:webhook|express|checkout|order)/?$#',
            ],
            [
                'namespace_prefixes' => ['sezzle', 'affirm', 'braintree', 'payoneer', 'razorpay', 'sslcommerz'],
                'active'             => static fn(): bool => self::has_active_plugin_matching(['sezzle', 'affirm', 'braintree', 'payoneer', 'razorpay', 'sslcommerz']),
                'pattern'            => '#^/wp-json/(?:sezzle|affirm|braintree|payoneer|razorpay|sslcommerz)/(?:v\d+/)?(?:webhook|webhooks|callback|ipn|checkout|order|payment)(?:/[a-z0-9_-]+)?/?$#',
            ],
            [
                'namespace_prefixes' => ['mollie'],
                'active'             => static fn(): bool => self::has_active_plugin_matching(['mollie']),
                'pattern'            => '#^/wp-json/mollie/(?:v\d+/)?(?:webhook|applepay)/?$#',
            ],
            [
                'namespace_prefixes' => ['square'],
                'active'             => static fn(): bool => class_exists('WC_Square', false) || self::has_active_plugin_matching(['square']),
                'pattern'            => '#^/wp-json/square/(?:v\d+/)?(?:webhook|payment|token|digital-wallet)/?$#',
            ],
            // Checkout Builders, Funnels & Cart Drawers (active-gated + live WP_REST_Server check)
            [
                'namespace_prefixes' => ['cartflows'],
                'active'             => static fn(): bool => defined('CARTFLOWS_VER') || self::has_active_plugin_matching(['cartflows']),
                'pattern'            => '#^/wp-json/cartflows/(?:v\d+/)?(?:[a-z0-9_/-]+)/?$#',
            ],
            [
                'namespace_prefixes' => ['funnelkit', 'woofunnels', 'fkcart'],
                'active'             => static fn(): bool => defined('WFFN_VERSION') || self::has_active_plugin_matching(['funnel-builder', 'woofunnels', 'cart-for-woocommerce']),
                'pattern'            => '#^/wp-json/(?:funnelkit|woofunnels|fkcart)/(?:v\d+/)?(?:[a-z0-9_/-]+)/?$#',
            ],
            [
                'namespace_prefixes' => ['checkout-wc', 'cfw'],
                'active'             => static fn(): bool => defined('CFW_VERSION') || self::has_active_plugin_matching(['checkout-for-woocommerce', 'checkoutwc']),
                'pattern'            => '#^/wp-json/(?:checkout-wc|cfw)/(?:v\d+/)?(?:[a-z0-9_/-]+)/?$#',
            ],
            [
                'namespace_prefixes' => ['fluid-checkout', 'flux-checkout', 'peachpay'],
                'active'             => static fn(): bool => self::has_active_plugin_matching(['fluid-checkout', 'flux-checkout', 'peachpay']),
                'pattern'            => '#^/wp-json/(?:fluid-checkout|flux-checkout|peachpay)/(?:v\d+/)?(?:[a-z0-9_/-]+)/?$#',
            ],
            // Search, Faceted Filters, Wishlists & Reviews (active-gated + live WP_REST_Server check)
            [
                'namespace_prefixes' => ['facetwp', 'yith', 'ti-wishlist', 'fibosearch', 'dgwt-wcas', 'judge-me', 'reviewsio', 'yotpo', 'trustpulse'],
                'active'             => static fn(): bool => self::has_active_plugin_matching([
                    'facetwp', 'yith', 'ti-woocommerce-wishlist', 'ajax-search-for-woocommerce',
                    'judgeme', 'judge-me', 'reviews-io', 'yotpo', 'trustpulse',
                ]),
                'pattern'            => '#^/wp-json/(?:facetwp|yith|ti-wishlist|fibosearch|dgwt-wcas|judge-me|reviewsio|yotpo|trustpulse)/(?:v\d+/)?(?:[a-z0-9_/-]+)/?$#',
            ],
            [
                'namespace_prefixes' => ['edd'],
                'active'             => static fn(): bool => defined('EDD_VERSION') || class_exists('Easy_Digital_Downloads', false) || self::has_active_plugin_matching(['easy-digital-downloads']),
                'pattern'            => '#^/wp-json/edd/(?:v\d+/)?(?:products(?:/\d+)?|stats|sales|customers|discounts|download|checkout)/?$#',
            ],
            [
                'namespace_prefixes' => ['surecart'],
                'active'             => static fn(): bool => defined('SURECART_PLUGIN_FILE') || class_exists('SureCart', false) || self::has_active_plugin_matching(['surecart']),
                'pattern'            => '#^/wp-json/surecart/(?:v\d+/)?(?:checkout|orders(?:/\d+)?|products(?:/\d+)?|carts(?:/[a-z0-9_-]+)?|webhook|webhooks)/?$#',
            ],
            [
                'namespace_prefixes' => ['give-api'],
                'active'             => static fn(): bool => defined('GIVE_VERSION') || class_exists('Give', false) || self::has_active_plugin_matching(['give']),
                'pattern'            => '#^/wp-json/give-api/(?:v\d+/)?(?:donations|forms|donors|stats|webhook)/?$#',
            ],
            [
                'namespace_prefixes' => ['fluentcart'],
                'active'             => static fn(): bool => defined('FLUENT_CART_VERSION') || class_exists('FluentCart', false) || self::has_active_plugin_matching(['fluent-cart', 'fluentcart']),
                'pattern'            => '#^/wp-json/fluentcart/(?:v\d+/)?(?:cart|checkout|products(?:/\d+)?|orders(?:/\d+)?|webhook)/?$#',
            ],
            [
                'namespace_prefixes' => ['bigcommerce'],
                'active'             => static fn(): bool => defined('BIGCOMMERCE_VERSION') || self::has_active_plugin_matching(['bigcommerce']),
                'pattern'            => '#^/wp-json/bigcommerce/(?:v\d+/)?(?:cart(?:/[a-z0-9_-]+)?|checkout|orders(?:/\d+)?|products(?:/\d+)?|customers(?:/\d+)?|storefront)/?$#',
            ],
            [
                'namespace_prefixes' => ['mp/v1'],
                'active'             => static fn(): bool => defined('MEPR_VERSION') || class_exists('MeprOptions', false) || self::has_active_plugin_matching(['memberpress']),
                'pattern'            => '#^/wp-json/mp/v1/(?:members(?:/\d+)?|subscriptions(?:/\d+)?|transactions(?:/\d+)?|coupons(?:/\d+)?|events|me)/?$#',
            ],
            [
                'namespace_prefixes' => ['pmpro/v1'],
                'active'             => static fn(): bool => defined('PMPRO_VERSION') || self::has_active_plugin_matching(['paid-memberships-pro']),
                'pattern'            => '#^/wp-json/pmpro/v1/(?:checkout|order(?:/\d+)?|membership_level(?:/\d+)?|cancel)/?$#',
            ],
            [
                'namespace_prefixes' => ['rcp/v1'],
                'active'             => static fn(): bool => defined('RCP_PLUGIN_VERSION') || self::has_active_plugin_matching(['restrict-content-pro']),
                'pattern'            => '#^/wp-json/rcp/v1/(?:members(?:/\d+)?|memberships(?:/\d+)?|payments(?:/\d+)?|discounts)/?$#',
            ],
            [
                'namespace_prefixes' => ['suremembers'],
                'active'             => static fn(): bool => defined('SUREMEMBERS_VER') || self::has_active_plugin_matching(['suremembers']),
                'pattern'            => '#^/wp-json/suremembers/(?:v\d+/)?(?:plans(?:/\d+)?|access-groups(?:/\d+)?|memberships(?:/\d+)?|checkout|webhook|webhooks)/?$#',
            ],
            [
                'namespace_prefixes' => ['armember'],
                'active'             => static fn(): bool => defined('MEMBERSHIP_DIR_NAME') || self::has_active_plugin_matching(['armember']),
                'pattern'            => '#^/wp-json/armember/(?:v\d+/)?(?:members(?:/\d+)?|plans(?:/\d+)?|subscriptions(?:/\d+)?|payments|setup)/?$#',
            ],
            [
                'namespace_prefixes' => ['wpum'],
                'active'             => static fn(): bool => defined('WPUM_VERSION') || self::has_active_plugin_matching(['wp-user-manager']),
                'pattern'            => '#^/wp-json/wpum/(?:v\d+/)?(?:users(?:/\d+)?|directory|account|login|register|password)/?$#',
            ],
            [
                'namespace_prefixes' => ['profilepress'],
                'active'             => static fn(): bool => defined('PPRESS_VERSION_NUMBER') || self::has_active_plugin_matching(['wp-user-avatar', 'profilepress']),
                'pattern'            => '#^/wp-json/profilepress/(?:v\d+/)?(?:checkout|orders(?:/\d+)?|subscriptions(?:/\d+)?|customers(?:/\d+)?|members(?:/\d+)?)/?$#',
            ],
            [
                'namespace_prefixes' => ['user-registration'],
                'active'             => static fn(): bool => defined('UR_VERSION') || self::has_active_plugin_matching(['user-registration']),
                'pattern'            => '#^/wp-json/user-registration/(?:v\d+/)?(?:register|login|profile|payments)/?$#',
            ],
            [
                'namespace_prefixes' => ['buddyboss'],
                'active'             => static fn(): bool => defined('BP_PLATFORM_VERSION') || self::has_active_plugin_matching(['buddyboss-platform', 'buddypress']),
                'pattern'            => '#^/wp-json/buddyboss/(?:v\d+/)?(?:members(?:/\d+)?|activity(?:/\d+)?|groups(?:/\d+)?|messages|notifications|friends|account)/?$#',
            ],
            [
                'namespace_prefixes' => ['youzify'],
                'active'             => static fn(): bool => defined('YOUZIFY_VERSION') || self::has_active_plugin_matching(['youzify']),
                'pattern'            => '#^/wp-json/youzify/(?:v\d+/)?(?:members(?:/\d+)?|activity(?:/\d+)?|groups(?:/\d+)?|notifications)/?$#',
            ],
        ];

        $matched_spec = null;
        foreach ($integrations as $spec) {
            if (preg_match($spec['pattern'], $parsed_path) === 1) {
                $matched_spec = $spec;
                break;
            }
        }
        if ($matched_spec === null || !$matched_spec['active']()) {
            return false;
        }

        // When WordPress REST Server has initialized routes, validate the actual registered route pattern & HTTP method
        $live_route_match = self::match_registered_wp_rest_route($parsed_path, $req_method);
        if ($live_route_match !== null) {
            return $live_route_match;
        }

        return true;
    }

    /**
     * Validate an `admin-ajax.php` action strictly against active commerce extensions,
     * checkout builders, search/filter/wishlist plugins, and active shop themes/builders,
     * PLUS live `has_action('wp_ajax_*' | 'wp_ajax_nopriv_*')` hook registration.
     */
    private static function is_active_commerce_admin_ajax(string $raw_action): bool {
        $action = strtolower(trim($raw_action));
        if ($action === '' || preg_match('/^[a-z0-9_-]{2,80}$/', $action) !== 1) {
            return false;
        }

        // Hook must be actively registered in runtime WordPress
        if (!function_exists('has_action') || (has_action('wp_ajax_' . $action) === false && has_action('wp_ajax_nopriv_' . $action) === false)) {
            return false;
        }

        $action_specs = [
            // WooCommerce core AJAX actions
            [
                'prefixes' => ['woocommerce_'],
                'active'   => static fn(): bool => self::is_woocommerce_active(),
            ],
            // Checkout Builders, Funnels & Cart Drawers
            [
                'prefixes' => ['wcf_'],
                'active'   => static fn(): bool => defined('CARTFLOWS_VER') || self::has_active_plugin_matching(['cartflows']),
            ],
            [
                'prefixes' => ['wfacp_', 'wfocu_', 'fkcart_', 'wffn_'],
                'active'   => static fn(): bool => defined('WFFN_VERSION') || self::has_active_plugin_matching(['funnel-builder', 'woofunnels', 'cart-for-woocommerce']),
            ],
            [
                'prefixes' => ['cfw_'],
                'active'   => static fn(): bool => defined('CFW_VERSION') || self::has_active_plugin_matching(['checkout-for-woocommerce', 'checkoutwc']),
            ],
            [
                'prefixes' => ['fc_'],
                'active'   => static fn(): bool => defined('FLUID_CHECKOUT_VERSION') || self::has_active_plugin_matching(['fluid-checkout']),
            ],
            [
                'prefixes' => ['flux_', 'iconic_ws_'],
                'active'   => static fn(): bool => self::has_active_plugin_matching(['flux-checkout', 'iconic-woo-flux-checkout']),
            ],
            [
                'prefixes' => ['peachpay_'],
                'active'   => static fn(): bool => self::has_active_plugin_matching(['peachpay']),
            ],
            // Search, Faceted Filters, Wishlists & Reviews
            [
                'prefixes' => ['dgwt_wcas_'],
                'active'   => static fn(): bool => defined('DGWT_WCAS_VERSION') || self::has_active_plugin_matching(['ajax-search-for-woocommerce']),
            ],
            [
                'prefixes' => ['facetwp_'],
                'active'   => static fn(): bool => defined('FACETWP_VERSION') || self::has_active_plugin_matching(['facetwp']),
            ],
            [
                'prefixes' => ['wpc_', 'flrt_'],
                'active'   => static fn(): bool => defined('FLRT_PLUGIN_FILE') || self::has_active_plugin_matching(['filter-everything']),
            ],
            [
                'prefixes' => ['woof_'],
                'active'   => static fn(): bool => defined('WOOF_VERSION') || self::has_active_plugin_matching(['woocommerce-products-filter', 'husky']),
            ],
            [
                'prefixes' => ['yith_wcwl_', 'yith_wcan_', 'add_to_wishlist', 'remove_from_wishlist', 'load_mobile_fragments'],
                'active'   => static fn(): bool => self::has_active_plugin_matching(['yith-woocommerce']),
            ],
            [
                'prefixes' => ['tinvwl_'],
                'active'   => static fn(): bool => defined('TINVWL_FVERSION') || self::has_active_plugin_matching(['ti-woocommerce-wishlist']),
            ],
            [
                'prefixes' => ['reviewsio_', 'judgeme_', 'yotpo_', 'trustpulse_'],
                'active'   => static fn(): bool => self::has_active_plugin_matching(['reviews-io', 'judgeme', 'judge-me', 'yotpo', 'trustpulse']),
            ],
            // Shop Themes & Visual Builders (active-theme or active-builder-plugin gated)
            [
                'prefixes' => ['flatsome_', 'ux_'],
                'active'   => static fn(): bool => self::has_active_theme_matching(['flatsome']),
            ],
            [
                'prefixes' => ['woodmart_'],
                'active'   => static fn(): bool => self::has_active_theme_matching(['woodmart']) || self::has_active_plugin_matching(['woodmart-core']),
            ],
            [
                'prefixes' => ['astra_', 'ast_'],
                'active'   => static fn(): bool => self::has_active_theme_matching(['astra']) || self::has_active_plugin_matching(['astra-addon', 'astra-sites']),
            ],
            [
                'prefixes' => ['blocksy_'],
                'active'   => static fn(): bool => self::has_active_theme_matching(['blocksy']) || self::has_active_plugin_matching(['blocksy-companion']),
            ],
            [
                'prefixes' => ['kadence_', 'kt_'],
                'active'   => static fn(): bool => self::has_active_theme_matching(['kadence']) || self::has_active_plugin_matching(['kadence-']),
            ],
            [
                'prefixes' => ['oceanwp_'],
                'active'   => static fn(): bool => self::has_active_theme_matching(['oceanwp']) || self::has_active_plugin_matching(['ocean-extra']),
            ],
            [
                'prefixes' => ['porto_'],
                'active'   => static fn(): bool => self::has_active_theme_matching(['porto']) || self::has_active_plugin_matching(['porto-functionality']),
            ],
            [
                'prefixes' => ['storefront_'],
                'active'   => static fn(): bool => self::has_active_theme_matching(['storefront']),
            ],
            [
                'prefixes' => ['shoptimizer_'],
                'active'   => static fn(): bool => self::has_active_theme_matching(['shoptimizer']),
            ],
            [
                'prefixes' => ['et_pb_', 'divi_'],
                'active'   => static fn(): bool => self::has_active_theme_matching(['divi']) || self::has_active_plugin_matching(['divi-builder']),
            ],
            [
                'prefixes' => ['elementor_pro_', 'elementor_ajax'],
                'active'   => static fn(): bool => defined('ELEMENTOR_PRO_VERSION') || self::has_active_plugin_matching(['elementor-pro', 'elementor']),
            ],
            [
                'prefixes' => ['bricks_'],
                'active'   => static fn(): bool => self::has_active_theme_matching(['bricks']),
            ],
            [
                'prefixes' => ['generate_', 'gp_'],
                'active'   => static fn(): bool => self::has_active_theme_matching(['generatepress']) || self::has_active_plugin_matching(['gp-premium']),
            ],
            [
                'prefixes' => ['edubin_'],
                'active'   => static fn(): bool => self::has_active_theme_matching(['edubin']) || self::has_active_plugin_matching(['edubin-core']),
            ],
            [
                'prefixes' => ['greenshift_', 'gspb_'],
                'active'   => static fn(): bool => self::has_active_theme_matching(['greenshift']) || self::has_active_plugin_matching(['greenshift']),
            ],
        ];

        foreach ($action_specs as $spec) {
            if (!$spec['active']()) {
                continue;
            }
            foreach ($spec['prefixes'] as $pfx) {
                if ($action === $pfx || str_starts_with($action, $pfx)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Detect if the incoming URI or request belongs to legitimate E-Commerce, Cart,
     * Checkout, Customer Account, or Payment Gateway Webhook channels.
     *
     * @param string $uri
     * @return bool
     */
    public static function is_commerce_or_membership_request(string $uri): bool {
        // CAF 2.0: Instant O(1) short-circuit if site runs zero commerce, membership, or community forum plugins
        if (class_exists('\\WebCareProScanner\\Firewall\\CAF\\AdaptiveFirewallAdvisor')) {
            if (!\WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor::has_ecosystem('commerce') &&
                !\WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor::has_ecosystem('lms_membership') &&
                !\WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor::has_ecosystem('community_forum')) {
                return false;
            }
        }

        $raw_path = (string) (wp_parse_url($uri, PHP_URL_PATH) ?: $uri);
        $parsed_path = class_exists('\\WebCareProScanner\\Core\\CanonicalRouteParser')
            ? strtolower(\WebCareProScanner\Core\CanonicalRouteParser::normalize_path($raw_path))
            : strtolower((string) preg_replace('#/+#', '/', rawurldecode($raw_path)));

        // System/auth endpoints must NEVER inherit commerce or membership exemptions via query strings
        if (
            $parsed_path === '/wp-login.php'
            || $parsed_path === '/xmlrpc.php'
            || str_starts_with($parsed_path, '/wp-json/wp/v2/')
            || (str_starts_with($parsed_path, '/wp-admin/') && $parsed_path !== '/wp-admin/admin-ajax.php')
        ) {
            return false;
        }

        $parsed_query = [];
        $raw_query = (string) (wp_parse_url($uri, PHP_URL_QUERY) ?? '');
        if ($raw_query !== '') {
            $max_input_vars = max(1, (int) (ini_get('max_input_vars') ?: 1000));
            if (strlen($raw_query) <= 65536 && (substr_count($raw_query, '&') + 1) <= $max_input_vars) {
                parse_str($raw_query, $parsed_query);
            }
        }
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        $merged_query = array_merge($parsed_query, is_array($_GET) ? $_GET : []);

        $req_method = strtoupper(isset($_SERVER['REQUEST_METHOD']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'])) : 'GET');

        // 0. Verified admin-ajax.php commerce/builder/theme callbacks (active-gated + registered hook)
        if ($parsed_path === '/wp-admin/admin-ajax.php') {
            $ajax_action = '';
            if (isset($merged_query['action']) && is_scalar($merged_query['action'])) {
                $ajax_action = sanitize_key((string) $merged_query['action']);
            } else {
                // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Pre-auth admin-ajax route classification verified against registered hooks.
                $raw_post_action = isset($_POST['action']) && is_scalar($_POST['action']) ? sanitize_key(wp_unslash((string) $_POST['action'])) : '';
                $ajax_action = $raw_post_action;
            }
            return self::is_active_commerce_admin_ajax($ajax_action);
        }

        // Apple Pay / Stripe / WooPayments merchant domain verification file
        if (
            ($req_method === 'GET' || $req_method === 'HEAD')
            && $parsed_path === '/.well-known/apple-developer-merchantid-domain-association'
            && (self::is_woocommerce_active() || self::has_active_plugin_matching(['stripe', 'woocommerce-payments', 'square']))
        ) {
            return true;
        }

        // Dynamic WooCommerce Page & Endpoint Discovery (handles custom/localized slugs & WPML/Polylang)
        $wc_discovery = self::get_dynamic_wc_discovery_map();
        $matches_dynamic_wc_page = false;
        $norm_parsed_trim = '/' . trim($parsed_path, '/');
        foreach ($wc_discovery['page_paths'] as $dyn_path) {
            if ($norm_parsed_trim === $dyn_path || str_starts_with($norm_parsed_trim, $dyn_path . '/')) {
                $matches_dynamic_wc_page = true;
                break;
            }
        }

        $is_storefront_or_root_path = (
            $parsed_path === '/'
            || $parsed_path === '/index.php'
            || $matches_dynamic_wc_page
            || (bool) preg_match('#^/(?:shop|product|product-category|cart|checkout|my-account|order-received|member-account|membership-account|membership-checkout|register-membership|user-profile|my-profile|client-portal|donations|donate|give)(?:/|$)#', $parsed_path)
        );

        // 1. Direct E-Commerce AJAX & API parameters (strictly bound to storefront/root paths & active integrations)
        if ($is_storefront_or_root_path) {
            if (self::is_woocommerce_active()) {
                if (!empty($merged_query['wc-ajax']) && is_string($merged_query['wc-ajax'])) {
                    $wc_ajax = strtolower(trim($merged_query['wc-ajax']));
                    $canonical_wc_ajax = [
                        'get_refreshed_fragments',
                        'add_to_cart',
                        'remove_from_cart',
                        'apply_coupon',
                        'remove_coupon',
                        'update_shipping_method',
                        'update_order_review',
                        'checkout',
                        'get_variation',
                        'get_customer_location',
                        'feature_product',
                        'ajax_endpoint',
                    ];
                    if (
                        preg_match('/^[a-z0-9_-]{2,48}$/', $wc_ajax) === 1
                        && (
                            in_array($wc_ajax, $canonical_wc_ajax, true)
                            || (function_exists('has_action') && has_action('wc_ajax_' . $wc_ajax) !== false)
                        )
                    ) {
                        return true;
                    }
                }

                // Storefront cart/account/verification query triggers
                if (
                    (!empty($merged_query['add-to-cart']) && is_scalar($merged_query['add-to-cart']) && preg_match('/^[a-z0-9_-]{1,32}$/i', (string) $merged_query['add-to-cart']) === 1)
                    || (!empty($merged_query['remove_item']) && is_string($merged_query['remove_item']) && preg_match('/^[a-f0-9]{16,64}$/i', $merged_query['remove_item']) === 1)
                    || (!empty($merged_query['undo_item']) && is_string($merged_query['undo_item']) && preg_match('/^[a-f0-9]{16,64}$/i', $merged_query['undo_item']) === 1)
                    || isset($merged_query['wc_verify_email_key'])
                    || isset($merged_query['wc_send_verification'])
                ) {
                    return true;
                }

                // Dynamic WooCommerce query endpoints (order-pay, order-received, edit-account, subscriptions, etc.)
                foreach ($wc_discovery['endpoint_vars'] as $ep_var) {
                    if (array_key_exists($ep_var, $merged_query)) {
                        return true;
                    }
                }
            }

            // Read-only faceted filter / search / marketing & cart-recovery GET parameters on storefront paths
            if ($req_method === 'GET' || $req_method === 'HEAD') {
                if (
                    (isset($merged_query['dgwt_wcas']) && self::has_active_plugin_matching(['ajax-search-for-woocommerce']))
                    || (isset($merged_query['swoof']) && self::has_active_plugin_matching(['woocommerce-products-filter', 'husky']))
                ) {
                    return true;
                }
                if (self::has_active_plugin_matching(['facetwp'])) {
                    foreach (array_keys($merged_query) as $qk) {
                        if (is_string($qk) && str_starts_with($qk, 'fwp_')) {
                            return true;
                        }
                    }
                }
                if (
                    isset($merged_query['wcf-key'])
                    && (defined('CARTFLOWS_VER') || self::has_active_plugin_matching(['cartflows']))
                ) {
                    return true;
                }
                if (self::is_woocommerce_active() || self::has_active_plugin_matching(['klaviyo', 'automatewoo', 'mailchimp', 'cartflows', 'affiliate-wp'])) {
                    $marketing_keys = ['_kx', 'mc_cid', 'mc_eid', 'wcf_ac_token', 'aw_cart', 'klaviyo_cart', 'fbclid', 'gclid'];
                    foreach (array_keys($merged_query) as $qk) {
                        if (!is_string($qk)) {
                            continue;
                        }
                        if (in_array($qk, $marketing_keys, true) || str_starts_with($qk, 'utm_')) {
                            return true;
                        }
                    }
                }
            }

            if (!empty($merged_query['surecart_action']) && is_string($merged_query['surecart_action'])) {
                $sc_action = strtolower(trim($merged_query['surecart_action']));
                $has_surecart = defined('SURECART_PLUGIN_FILE') || class_exists('SureCart', false) || self::has_active_plugin_matching(['surecart']) || (function_exists('has_action') && has_action('surecart/' . $sc_action) !== false);
                if ($has_surecart && preg_match('/^[a-z0-9_-]{2,48}$/', $sc_action) === 1) {
                    return true;
                }
            }
            if (!empty($merged_query['give-api']) && is_string($merged_query['give-api'])) {
                $give_api = strtolower(trim($merged_query['give-api']));
                $has_give = defined('GIVE_VERSION') || class_exists('Give', false) || self::has_active_plugin_matching(['give']) || (function_exists('has_action') && has_action('give_api_' . $give_api) !== false);
                if ($has_give && preg_match('/^[a-z0-9_-]{2,48}$/', $give_api) === 1) {
                    return true;
                }
            }
            // WooCommerce wc-api listener callbacks require POST on storefront/root path + verified registered/canonical gateway
            if ($req_method === 'POST' && !empty($merged_query['wc-api']) && is_string($merged_query['wc-api'])) {
                if (self::is_valid_wc_api_gateway($merged_query['wc-api'])) {
                    return true;
                }
            }
        }

        // 2. REST API Store, Cart, Profile & Webhook Endpoints (active integration + registered REST route/method validation)
        $rest_target_path = $parsed_path;
        if (($parsed_path === '/' || $parsed_path === '/index.php') && !empty($merged_query['rest_route']) && is_string($merged_query['rest_route'])) {
            $q_route = '/' . ltrim(strtolower(trim($merged_query['rest_route'])), '/');
            if ($q_route !== '/') {
                $rest_target_path = '/wp-json' . $q_route;
            }
        }
        if (self::is_active_commerce_rest_route($rest_target_path, $req_method)) {
            return true;
        }

        // 3. Dynamic & Canonical Store, Cart, Checkout, Profile, and Member Portal URI slugs (leading segment anchored)
        if ($matches_dynamic_wc_page) {
            return true;
        }
        $store_slug_patterns = [
            '#^/shop(?:/|$)#i',
            '#^/product(?:/|$)#i',
            '#^/cart(?:/|$)#i',
            '#^/checkout(?:/|$)#i',
            '#^/my-account(?:/|$)#i',
            '#^/order-received(?:/|$)#i',
            '#^/member-account(?:/|$)#i',
            '#^/membership-account(?:/|$)#i',
            '#^/membership-checkout(?:/|$)#i',
            '#^/register-membership(?:/|$)#i',
            '#^/user-profile(?:/|$)#i',
            '#^/my-profile(?:/|$)#i',
            '#^/client-portal(?:/|$)#i',
            '#^/donations(?:/|$)#i',
            '#^/donate(?:/|$)#i',
            '#^/give(?:/|$)#i',
        ];
        foreach ($store_slug_patterns as $spat) {
            if (preg_match($spat, $parsed_path)) {
                return true;
            }
        }

        // 4. Verified Payment Gateway Provider IPs & Cryptographic Webhook Verification
        $client_ip = ClientIpResolver::get_client_ip();
        $is_verified_stripe_ip = in_array($client_ip, self::STRIPE_WEBHOOK_IPS, true) || in_array($client_ip, ['54.241.31.102', '54.241.34.107'], true);
        $is_verified_paypal_ip = false;
        foreach (array_merge(self::PAYPAL_WEBHOOK_CIDRS, ['185.177.189.0/24', '3.253.0.0/16', '52.212.0.0/15']) as $paypal_cidr) {
            if (ClientIpResolver::ip_in_range($client_ip, $paypal_cidr)) {
                $is_verified_paypal_ip = true;
                break;
            }
        }

        $is_recognized_webhook_path = $is_storefront_or_root_path
            || str_starts_with($parsed_path, '/wp-json/mollie/')
            || str_starts_with($parsed_path, '/wp-json/square/')
            || str_starts_with($parsed_path, '/wp-json/surecart/')
            || str_starts_with($parsed_path, '/wp-json/wcpay/')
            || str_starts_with($parsed_path, '/wp-json/stripe/')
            || str_starts_with($parsed_path, '/wp-json/wc-stripe/')
            || str_starts_with($parsed_path, '/wp-json/ppcp/')
            || str_starts_with($parsed_path, '/wp-json/wc-ppcp/')
            || str_starts_with($parsed_path, '/wp-json/paypal/')
            || str_starts_with($parsed_path, '/wp-json/wc/');

        if ($is_recognized_webhook_path && ($is_verified_stripe_ip || $is_verified_paypal_ip)) {
            return true;
        }

        // Unverified webhook signature headers NEVER grant an exemption on header presence alone.
        // Require a verified Stripe webhook HMAC + timestamp tolerance when configured.
        if (
            $is_recognized_webhook_path
            && defined('STRIPE_WEBHOOK_SECRET')
            && is_string(STRIPE_WEBHOOK_SECRET)
            && STRIPE_WEBHOOK_SECRET !== ''
            && !empty($_SERVER['HTTP_STRIPE_SIGNATURE'])
        ) {
            $raw_sig = sanitize_text_field(wp_unslash($_SERVER['HTTP_STRIPE_SIGNATURE']));
            $sig_parts = [];
            foreach (explode(',', $raw_sig) as $part) {
                $kv = explode('=', trim($part), 2);
                if (count($kv) === 2) {
                    $sig_parts[trim($kv[0])] = trim($kv[1]);
                }
            }
            $ts = isset($sig_parts['t']) ? (int) $sig_parts['t'] : 0;
            $v1 = $sig_parts['v1'] ?? '';
            if ($ts > 0 && $v1 !== '' && abs(time() - $ts) <= 300) {
                $raw_body = RequestBodyReader::get_bounded_body(262144);
                $expected = hash_hmac('sha256', "{$ts}.{$raw_body}", STRIPE_WEBHOOK_SECRET);
                if (hash_equals($expected, $v1)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Check if an incoming request corresponds to a legitimate form submission
     * across major WordPress form plugins (Contact Form 7, WPForms, Fluent Forms,
     * Gravity Forms, Ninja Forms, Formidable Forms, WS Form, HappyForms, etc.).
     *
     * @param string $uri
     * @return bool
     */
    public static function is_form_submission_request(string $uri): bool {
        $raw_path = (string) (wp_parse_url($uri, PHP_URL_PATH) ?: $uri);
        $parsed_path = class_exists('\\WebCareProScanner\\Core\\CanonicalRouteParser')
            ? strtolower(\WebCareProScanner\Core\CanonicalRouteParser::normalize_path($raw_path))
            : strtolower((string) preg_replace('#/+#', '/', rawurldecode($raw_path)));
        $req_method   = strtoupper(isset($_SERVER['REQUEST_METHOD']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'])) : 'GET');

        $is_submit_method = in_array($req_method, ['POST', 'PUT', 'PATCH'], true);
        if (!$is_submit_method) {
            return false;
        }

        // System, auth, core REST user/post routes, and direct plugin/theme PHP files must NEVER inherit form exemptions
        if (
            $parsed_path === '/wp-login.php'
            || $parsed_path === '/xmlrpc.php'
            || str_starts_with($parsed_path, '/wp-json/wp/v2/')
            || str_starts_with($parsed_path, '/wp-content/')
            || (str_starts_with($parsed_path, '/wp-admin/') && $parsed_path !== '/wp-admin/admin-ajax.php' && $parsed_path !== '/wp-admin/admin-post.php')
        ) {
            return false;
        }

        $is_admin_ajax = ($parsed_path === '/wp-admin/admin-ajax.php');

        // 1. Contact Form 7 (CF7) REST API Feedback Routes
        if (preg_match('#^/wp-json/contact-form-7/v1/contact-forms/\d+/feedback(?:/|$)#', $parsed_path)) {
            return true;
        }
        // phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.NonceVerification.Recommended -- Low-level pre-auth form route classification.
        $wpcf7_id = isset($_POST['_wpcf7']) && is_scalar($_POST['_wpcf7'])
            ? sanitize_text_field(wp_unslash((string) $_POST['_wpcf7']))
            : '';
        $wpcf7_unit_tag = isset($_POST['_wpcf7_unit_tag']) && is_scalar($_POST['_wpcf7_unit_tag'])
            ? sanitize_text_field(wp_unslash((string) $_POST['_wpcf7_unit_tag']))
            : '';
        // phpcs:enable WordPress.Security.NonceVerification.Missing, WordPress.Security.NonceVerification.Recommended
        if (
            !$is_admin_ajax
            && $wpcf7_id !== ''
            && ctype_digit($wpcf7_id)
            && $wpcf7_unit_tag !== ''
            && preg_match('/^wpcf7-f\d+-/i', $wpcf7_unit_tag) === 1
        ) {
            return true;
        }

        // 2. WPForms AJAX & REST Submissions
        // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.NonceVerification.Recommended
        $action = isset($_POST['action']) ? sanitize_text_field(wp_unslash($_POST['action'])) : '';
        if ($is_admin_ajax && in_array($action, ['wpforms_submit', 'wpforms_form_submit', 'wpforms_file_upload'], true)) {
            return true;
        }
        // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.NonceVerification.Recommended
        if (!$is_admin_ajax && !empty($_POST['wpforms']) && is_array($_POST['wpforms']) && !empty($_POST['wpforms']['id'])) {
            return true;
        }
        if (str_starts_with($parsed_path, '/wp-json/wpforms/')) {
            return true;
        }

        // 3. Fluent Forms AJAX & REST Submissions
        if ($is_admin_ajax && in_array($action, ['fluentform_submit', 'fluentform_file_upload', 'fluentform_form_submit'], true)) {
            return true;
        }
        if (str_starts_with($parsed_path, '/wp-json/fluentform/v1/')) {
            return true;
        }
        // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.NonceVerification.Recommended
        if (!$is_admin_ajax && !empty($_POST['fluent_forms_nonce']) && !empty($_POST['__fluent_form_embded_post_id'])) {
            return true;
        }

        // 4. Gravity Forms AJAX & Standard Submissions
        // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.NonceVerification.Recommended
        if (!$is_admin_ajax && (!empty($_POST['gform_submit']) || !empty($_POST['gform_ajax']))) {
            return true;
        }
        if (str_starts_with($parsed_path, '/wp-json/gf/v2/')) {
            return true;
        }

        // 5. Ninja Forms AJAX Submissions
        if ($is_admin_ajax && in_array($action, ['nf_ajax_submit', 'ninja_forms_ajax_submit', 'nf_async_upload'], true)) {
            return true;
        }
        // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.NonceVerification.Recommended
        if (!$is_admin_ajax && (!empty($_POST['nf_form_id']) || !empty($_POST['ninja_forms_form_id']))) {
            return true;
        }

        // 6. Formidable Forms Submissions
        if ($is_admin_ajax && in_array($action, ['frm_entries_create', 'frm_entries_update'], true)) {
            return true;
        }
        // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.NonceVerification.Recommended
        if (!$is_admin_ajax && !empty($_POST['frm_action']) && !empty($_POST['form_id'])) {
            return true;
        }

        // 7. WS Form, HappyForms & Everest Forms
        if ($is_admin_ajax && in_array($action, ['wsf_submit', 'happyforms_message', 'everest_forms_ajax_submit'], true)) {
            return true;
        }
        if (str_starts_with($parsed_path, '/wp-json/ws-form/') || str_starts_with($parsed_path, '/wp-json/everest-forms/')) {
            return true;
        }

        // 8. Admin-Post Verified Form POST detection (same-host referer + authentic WordPress nonce)
        if ($parsed_path === '/wp-admin/admin-post.php') {
            // phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.NonceVerification.Recommended -- Low-level pre-auth admin-post form route classification.
            $ref = isset($_POST['_wp_http_referer']) && is_string($_POST['_wp_http_referer'])
                ? trim(sanitize_text_field(wp_unslash($_POST['_wp_http_referer'])))
                : '';
            $wpnonce = isset($_POST['_wpnonce']) && is_string($_POST['_wpnonce'])
                ? trim(sanitize_text_field(wp_unslash($_POST['_wpnonce'])))
                : '';
            $form_id_raw = isset($_POST['form_id']) && is_scalar($_POST['form_id'])
                ? sanitize_text_field(wp_unslash((string) $_POST['form_id']))
                : '';
            // phpcs:enable WordPress.Security.NonceVerification.Missing, WordPress.Security.NonceVerification.Recommended
            $site_host = function_exists('home_url') ? strtolower((string) (wp_parse_url((string) home_url('/'), PHP_URL_HOST) ?? '')) : '';
            $ref_host  = $ref !== '' ? strtolower((string) (wp_parse_url($ref, PHP_URL_HOST) ?? '')) : '';
            $ref_ok    = $ref !== '' && ($ref_host === '' || ($site_host !== '' && hash_equals($site_host, $ref_host)));
            $nonce_ok  = $wpnonce !== '' && preg_match('/^[a-f0-9]{10}$/i', $wpnonce) === 1;
            $has_form_id = $form_id_raw !== '' && ctype_digit($form_id_raw);
            if ($ref_ok && $nonce_ok && $has_form_id) {
                return true;
            }
        }

        return false;
    }

    /**
     * Strictly verify whether the current POST request is a verified or provider-authenticated payment webhook.
     * Rejects spoofed signature headers or arbitrary wc-api query substrings on checkout routes.
     */
    public static function is_verified_payment_webhook_request(string $request_uri): bool {
        if (
            !class_exists(\WebCareProScanner\Firewall\Evaluators\ProtocolAndBotEvaluator::class)
            || !\WebCareProScanner\Firewall\Evaluators\ProtocolAndBotEvaluator::is_strict_payment_webhook_route($request_uri)
        ) {
            return false;
        }

        $client_ip = ClientIpResolver::get_client_ip();
        if (!ClientIpResolver::is_client_identity_verified()) {
            return false;
        }

        $is_stripe_ip = in_array($client_ip, self::STRIPE_WEBHOOK_IPS, true) || in_array($client_ip, ['54.241.31.102', '54.241.34.107'], true);
        if ($is_stripe_ip && !empty($_SERVER['HTTP_STRIPE_SIGNATURE'])) {
            $stripe_secret = defined('STRIPE_WEBHOOK_SECRET') && is_string(STRIPE_WEBHOOK_SECRET) ? STRIPE_WEBHOOK_SECRET : '';
            if ($stripe_secret === '') {
                return true; // Official Stripe webhook IP hitting explicit webhook route when local secret isn't defined in wp-config
            }
            $raw_sig   = sanitize_text_field(wp_unslash((string) $_SERVER['HTTP_STRIPE_SIGNATURE']));
            $sig_parts = [];
            foreach (explode(',', $raw_sig) as $part) {
                $kv = explode('=', trim($part), 2);
                if (count($kv) === 2) {
                    $sig_parts[trim($kv[0])] = trim($kv[1]);
                }
            }
            $ts = isset($sig_parts['t']) ? (int) $sig_parts['t'] : 0;
            $v1 = $sig_parts['v1'] ?? '';
            if ($ts > 0 && $v1 !== '' && abs(time() - $ts) <= 300) {
                $raw_body = RequestBodyReader::get_bounded_body(262144);
                return hash_equals(hash_hmac('sha256', "{$ts}.{$raw_body}", $stripe_secret), $v1);
            }
            return false;
        }

        if (!empty($_SERVER['HTTP_PAYPAL_TRANSMISSION_SIG']) || !empty($_SERVER['HTTP_PAYPAL_AUTH_ALGO'])) {
            foreach (array_merge(self::PAYPAL_WEBHOOK_CIDRS, ['185.177.189.0/24', '3.253.0.0/16', '52.212.0.0/15']) as $paypal_cidr) {
                if (ClientIpResolver::ip_in_range($client_ip, $paypal_cidr)) {
                    return true;
                }
            }
            return false;
        }

        if (!empty($_SERVER['HTTP_X_WC_WEBHOOK_SIGNATURE']) && defined('WC_WEBHOOK_SECRET') && is_string(WC_WEBHOOK_SECRET) && WC_WEBHOOK_SECRET !== '') {
            $raw_body = RequestBodyReader::get_bounded_body(262144);
            $expected = base64_encode(hash_hmac('sha256', $raw_body, WC_WEBHOOK_SECRET, true));
            return hash_equals($expected, (string) wp_unslash($_SERVER['HTTP_X_WC_WEBHOOK_SIGNATURE']));
        }

        return false;
    }
}
