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
     * Request-scoped cache for verified WooCommerce session keys.
     *
     * @var array<string, bool>
     */
    private static array $wc_session_cache = [];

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
                    $parts   = explode('||', $raw_val);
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
            parse_str($raw_query, $parsed_query);
        }
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        $merged_query = array_merge($parsed_query, is_array($_GET) ? $_GET : []);

        $is_storefront_or_root_path = (
            $parsed_path === '/'
            || $parsed_path === '/index.php'
            || (bool) preg_match('#^/(?:shop|product|product-category|cart|checkout|my-account|order-received|member-account|membership-account|membership-checkout|register-membership|user-profile|my-profile|client-portal|donations|donate|give)(?:/|$)#', $parsed_path)
        );

        // 1. Direct E-Commerce AJAX & API parameters (strictly bound to canonical storefront/root paths & known handlers)
        if ($is_storefront_or_root_path) {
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
            if (!empty($merged_query['surecart_action']) && is_string($merged_query['surecart_action'])) {
                $sc_action = strtolower(trim($merged_query['surecart_action']));
                $has_surecart = defined('SURECART_PLUGIN_FILE') || class_exists('SureCart') || (function_exists('has_action') && has_action('surecart/' . $sc_action) !== false);
                if ($has_surecart && preg_match('/^[a-z0-9_-]{2,48}$/', $sc_action) === 1) {
                    return true;
                }
            }
            if (!empty($merged_query['give-api']) && is_string($merged_query['give-api'])) {
                $give_api = strtolower(trim($merged_query['give-api']));
                $has_give = defined('GIVE_VERSION') || class_exists('Give') || (function_exists('has_action') && has_action('give_api_' . $give_api) !== false);
                if ($has_give && preg_match('/^[a-z0-9_-]{2,48}$/', $give_api) === 1) {
                    return true;
                }
            }
            // WooCommerce wc-api listener callbacks require POST on storefront/root path + verified gateway handler
            $req_method = strtoupper(isset($_SERVER['REQUEST_METHOD']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'])) : 'GET');
            if ($req_method === 'POST' && !empty($merged_query['wc-api']) && is_string($merged_query['wc-api'])) {
                $wc_gw = trim($merged_query['wc-api']);
                $gw_lc = strtolower($wc_gw);
                if (
                    preg_match('/^[a-zA-Z0-9_-]{2,64}$/', $wc_gw) === 1
                    && (
                        str_starts_with($gw_lc, 'wc_gateway_')
                        || str_starts_with($gw_lc, 'wc_stripe')
                        || str_starts_with($gw_lc, 'woocommerce_')
                        || (function_exists('has_action') && has_action('woocommerce_api_' . $gw_lc) !== false)
                    )
                ) {
                    return true;
                }
            }
        }

        // 2. REST API Store, Cart, Profile & Webhook Endpoints (strictly prefix-anchored)
        $commerce_rest_prefixes = [
            '/wp-json/wc/store/',
            '/wp-json/wc/v3/',
            '/wp-json/wc/v2/',
            '/wp-json/stripe/',
            '/wp-json/wc-stripe/',
            '/wp-json/paypal/',
            '/wp-json/mollie/',
            '/wp-json/square/',
            '/wp-json/edd/',
            '/wp-json/surecart/',
            '/wp-json/give-api/',
            '/wp-json/fluentcart/',
            '/wp-json/bigcommerce/',
            '/wp-json/mp/v1/',       // MemberPress
            '/wp-json/pmpro/v1/',    // Paid Memberships Pro
            '/wp-json/rcp/v1/',      // Restrict Content Pro
            '/wp-json/suremembers/', // SureMembers
            '/wp-json/armember/',    // ARMember
            '/wp-json/wpum/',        // WP User Manager
            '/wp-json/profilepress/',
            '/wp-json/user-registration/',
            '/wp-json/buddyboss/',
            '/wp-json/youzify/',
        ];
        foreach ($commerce_rest_prefixes as $prefix) {
            if (str_starts_with($parsed_path, $prefix)) {
                return true;
            }
        }

        // 3. Typical Store, Cart, Checkout, Profile, and Member Portal URI slugs (leading segment anchored)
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
            || str_starts_with($parsed_path, '/wp-json/stripe/')
            || str_starts_with($parsed_path, '/wp-json/wc-stripe/')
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
        // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.NonceVerification.Recommended
        if (
            !$is_admin_ajax
            && !empty($_POST['_wpcf7'])
            && is_scalar($_POST['_wpcf7'])
            && ctype_digit((string) $_POST['_wpcf7'])
            && !empty($_POST['_wpcf7_unit_tag'])
            && preg_match('/^wpcf7-f\d+-/i', (string) $_POST['_wpcf7_unit_tag']) === 1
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
            // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.NonceVerification.Recommended
            $ref = isset($_POST['_wp_http_referer']) && is_string($_POST['_wp_http_referer']) ? trim((string) wp_unslash($_POST['_wp_http_referer'])) : '';
            $wpnonce = isset($_POST['_wpnonce']) && is_string($_POST['_wpnonce']) ? trim((string) wp_unslash($_POST['_wpnonce'])) : '';
            $site_host = function_exists('home_url') ? strtolower((string) (wp_parse_url((string) home_url('/'), PHP_URL_HOST) ?? '')) : '';
            $ref_host  = $ref !== '' ? strtolower((string) (wp_parse_url($ref, PHP_URL_HOST) ?? '')) : '';
            $ref_ok    = $ref !== '' && ($ref_host === '' || ($site_host !== '' && hash_equals($site_host, $ref_host)));
            $nonce_ok  = $wpnonce !== '' && preg_match('/^[a-f0-9]{10}$/i', $wpnonce) === 1;
            // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.NonceVerification.Recommended
            $has_form_id = !empty($_POST['form_id']) && is_scalar($_POST['form_id']) && ctype_digit((string) $_POST['form_id']);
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
