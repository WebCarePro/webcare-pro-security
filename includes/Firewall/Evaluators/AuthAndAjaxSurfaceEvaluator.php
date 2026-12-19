<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall\Evaluators;

use WebCareProScanner\Contracts\EvaluatorFailurePolicy;
use WebCareProScanner\Contracts\RequestContext;
use WebCareProScanner\Contracts\RouteClass;
use WebCareProScanner\Contracts\WafAction;
use WebCareProScanner\Contracts\WafEvaluatorInterface;
use WebCareProScanner\Contracts\WafVerdict;
use WebCareProScanner\Firewall\CAF\CloudflareIpListSynchronizer;
use WebCareProScanner\Firewall\Core\CommerceSessionGuard;
use WebCareProScanner\Firewall\Core\TransientRateLimiter;
use WebCareProScanner\Firewall\FirewallEngine;
use WebCareProScanner\Scan\ScanBackgroundWorker;
use WebCareProScanner\System\SettingsManager;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * AuthAndAjaxSurfaceEvaluator
 *
 * Route-scoped evaluator for WordPress authentication endpoints, XML-RPC,
 * admin-ajax.php burst traffic, guest action policies, and database/file-manager plugin guards.
 *
 * Scoped strictly to:
 * - RouteClass::AuthLogin
 * - RouteClass::AdminAjax
 * - RouteClass::AdminUi
 * (Must NOT run on RouteClass::PublicGet or RouteClass::PublicMutation frontend traffic).
 *
 * Author: Mir Alamin (WebCare Pro)
 * Senior Linux SysAdmin & WordPress Security Engineer
 */
final readonly class AuthAndAjaxSurfaceEvaluator implements WafEvaluatorInterface {

    public function get_module_id(): string {
        return 'auth-and-ajax-surface-evaluator';
    }

    public function is_required(): bool {
        return false;
    }

    /**
     * @return array<RouteClass>
     */
    public function get_route_classes(): array {
        return [
            RouteClass::AuthLogin,
            RouteClass::AdminAjax,
            RouteClass::AdminUi,
        ];
    }

    /**
     * @return array<string>
     */
    public function get_required_capabilities(): array {
        return [];
    }

    public function get_failure_policy(): EvaluatorFailurePolicy {
        return EvaluatorFailurePolicy::DegradedLog;
    }

    public function compile_preload_ast(): array {
        return [
            'id'        => 'WAF-AUTH-AND-AJAX-SURFACE',
            'category'  => 'Authentication & AJAX Surface Defense',
            'evaluator' => self::class,
        ];
    }

    /**
     * Resolve whether WordPress translation APIs are initialized for literal gettext helpers.
     */
    private static function can_translate(): bool {
        return function_exists('did_action') && did_action('init') && function_exists('__');
    }

    /**
     * Evaluate incoming request at plugins_loaded runtime.
     *
     * @param RequestContext $ctx
     * @return WafVerdict|null
     */
    public function evaluate_runtime_request(RequestContext $ctx): ?WafVerdict {
        $settings = SettingsManager::get_settings();
        if (empty($settings['waf_enabled']) || ($settings['waf_mode'] ?? 'enabled') === 'disabled') {
            return null;
        }

        $client_ip = $ctx->ip;
        $request_uri = $ctx->uri;
        $clean_path = strtolower($ctx->cleanUri !== '' ? $ctx->cleanUri : (wp_parse_url($request_uri, PHP_URL_PATH) ?: $request_uri));

        // Skip operational heuristics for authenticated administrators and builders
        $is_admin = (function_exists('current_user_can') && current_user_can('manage_options'))
            || FirewallEngine::is_authenticated_administrator();
        $is_builder = FirewallEngine::is_authenticated_editor_or_builder();

        // 1. admin-ajax.php Unauthenticated Burst Rate-Limiter & Guest Action Matrix
        $verdict_ajax = self::evaluate_admin_ajax($ctx, $settings, $clean_path, $is_admin, $is_builder);
        if ($verdict_ajax !== null) {
            return $verdict_ajax;
        }

        // 2. XML-RPC Disabled Guard
        $verdict_xmlrpc = self::evaluate_xmlrpc($ctx, $settings, $clean_path);
        if ($verdict_xmlrpc !== null) {
            return $verdict_xmlrpc;
        }

        // 3. Authentication & Password-Reset Array Type-Confusion Trap (Smart Rule #49)
        if (!$is_admin && !$is_builder) {
            $verdict_confusion = self::evaluate_auth_type_confusion($ctx, $request_uri);
            if ($verdict_confusion !== null) {
                return $verdict_confusion;
            }
        }

        // 4. phpMyAdmin & File Manager Plugin Installation Guards
        $verdict_plugins = self::evaluate_prohibited_plugins($ctx, $settings, $request_uri);
        if ($verdict_plugins !== null) {
            return $verdict_plugins;
        }

        return null;
    }

    /**
     * Block 1: admin-ajax.php Burst Rate-Limiter & Guest Action Policy.
     */
    private static function evaluate_admin_ajax(
        RequestContext $ctx,
        array $settings,
        string $clean_path,
        bool $is_admin,
        bool $is_builder
    ): ?WafVerdict {
        if ($is_admin || $is_builder) {
            return null;
        }

        $is_ajax = str_contains($clean_path, 'admin-ajax.php');
        $is_post = str_contains($clean_path, 'admin-post.php');

        if (!$is_ajax && !$is_post) {
            return null;
        }

        $client_ip = $ctx->ip;
        $request_uri = $ctx->uri;
        $is_logged_in = (function_exists('is_user_logged_in') && is_user_logged_in());
        $current_uid = ($is_logged_in && function_exists('get_current_user_id')) ? (int) get_current_user_id() : 0;
        $can_manage_wc = ($is_logged_in && function_exists('current_user_can') && current_user_can('manage_woocommerce'));

        // Inspect query vs form `action` independently (config-independent smuggling rejection regardless of PHP request_order)
        $has_get_action  = array_key_exists('action', $ctx->queryParams);
        $has_post_action = array_key_exists('action', $ctx->formParams);

        $get_action  = null;
        $post_action = null;

        if ($has_get_action) {
            $raw_get = $ctx->queryParams['action'];
            if (!is_scalar($raw_get)) {
                return self::build_ajax_action_smuggling_verdict($ctx, $clean_path, '[non-scalar]', is_scalar($ctx->formParams['action'] ?? '') ? (string) ($ctx->formParams['action'] ?? '') : '[non-scalar]');
            }
            $get_action = sanitize_text_field(wp_unslash((string) $raw_get));
        }
        if ($has_post_action) {
            $raw_post = $ctx->formParams['action'];
            if (!is_scalar($raw_post)) {
                return self::build_ajax_action_smuggling_verdict($ctx, $clean_path, $get_action ?? '', '[non-scalar]');
            }
            $post_action = sanitize_text_field(wp_unslash((string) $raw_post));
        }

        if ($get_action !== null && $post_action !== null && trim($get_action) !== trim($post_action)) {
            return self::build_ajax_action_smuggling_verdict($ctx, $clean_path, $get_action, $post_action);
        }

        if ($post_action !== null) {
            $ajax_action = $post_action;
        } elseif ($get_action !== null) {
            $ajax_action = $get_action;
        } elseif (isset($ctx->params['action']) && is_scalar($ctx->params['action'])) {
            $ajax_action = sanitize_text_field(wp_unslash((string) $ctx->params['action']));
        } else {
            $ajax_action = '';
        }

        // Verify server origin loopback or cryptographically authenticated background scan loopback tick (without consuming nonce yet)
        $is_server_or_scan_loopback = self::is_verified_scan_loopback_request($ctx, $ajax_action, $is_ajax);

        // Burst rate limiter for guests and low-privilege logged-in accounts (customers/subscribers get 2x headroom, never unlimited immunity)
        if ($is_ajax && !$can_manage_wc && !$is_server_or_scan_loopback && !empty($settings['waf_limit_admin_ajax'])) {
            $is_woo_public = !empty($settings['waf_ecommerce_safe_mode']) && in_array($ajax_action, [
                'woocommerce_get_refreshed_fragments',
                'woocommerce_apply_coupon',
                'woocommerce_remove_coupon',
                'woocommerce_update_shipping_method',
                'woocommerce_update_order_review',
                'woocommerce_checkout',
                'woocommerce_add_to_cart',
            ], true);

            $is_submit_method = in_array(strtoupper($ctx->method), ['POST', 'PUT', 'PATCH'], true);
            $is_form_submission = $is_submit_method && !empty($settings['waf_forms_safe_mode']) && (
                CommerceSessionGuard::is_form_submission_request($request_uri) ||
                in_array($ajax_action, [
                    'wpforms_submit',
                    'wpforms_form_submit',
                    'wpforms_file_upload',
                    'fluentform_submit',
                    'fluentform_file_upload',
                    'fluentform_form_submit',
                    'nf_ajax_submit',
                    'ninja_forms_ajax_submit',
                    'frm_entries_create',
                    'frm_entries_update',
                    'wsf_submit',
                    'happyforms_message',
                    'everest_forms_ajax_submit',
                ], true)
            );

            if (!$is_woo_public && !$is_form_submission) {
                $limit_per_min = max(1, (int) ($settings['waf_admin_ajax_limit_per_min'] ?? 60));
                $is_unverified_cf = class_exists('\\WebCareProScanner\\Firewall\\Core\\ClientIpResolver')
                    && \WebCareProScanner\Firewall\Core\ClientIpResolver::is_unverified_cloudflare_peer($client_ip);

                if ($is_logged_in && $current_uid > 0) {
                    $effective_limit = $limit_per_min * 2;
                    $rate_check = TransientRateLimiter::check_rate_limit('ajax_u:' . $current_uid, $effective_limit, 60);
                    if ($rate_check['allowed'] && !$is_unverified_cf) {
                        $rate_check = TransientRateLimiter::check_rate_limit('ajax:' . md5($client_ip), $limit_per_min * 4, 60);
                    }
                } else {
                    $effective_limit = $limit_per_min;
                    $rate_check = $is_unverified_cf
                        ? ['allowed' => true, 'retry_after' => 0]
                        : TransientRateLimiter::check_rate_limit('ajax:' . md5($client_ip), $effective_limit, 60);
                }

                if (!$rate_check['allowed']) {
                    return new WafVerdict(
                        WafAction::RateLimit,
                        'WAF-ADMIN-AJAX-BURST',
                        sprintf(
                            /* translators: %1$d: Maximum requests per minute on admin-ajax.php */
                            self::can_translate() ? __('Client exceeded rate threshold (%1$d requests/min) on admin-ajax.php.', 'webcare-pro-security') : 'Client exceeded rate threshold (%1$d requests/min) on admin-ajax.php.',
                            $effective_limit
                        ),
                        [
                            'category'    => 'DoS & Resource Shield',
                            'status_code' => 429,
                            'match_type'  => 'AJAX Rate Limiting',
                            'match_value' => $ajax_action ?: 'unknown',
                            'payload'     => "Action: {$ajax_action} IP: {$client_ip}",
                            'retry_after' => (int) ($rate_check['retry_after'] ?? 60),
                        ]
                    );
                }
            }
        }

        // Guest admin-ajax.php & admin-post.php Action Matrix Guard
        if (!$is_logged_in && !$is_server_or_scan_loopback) {
            $policy = $settings['waf_guest_ajax_policy'] ?? 'monitor';
            if ($policy !== 'off') {
                $matrix_verdict = self::evaluate_guest_action_matrix($ctx, $settings, $ajax_action, $is_ajax, $policy);
                if ($matrix_verdict !== null) {
                    return $matrix_verdict;
                }
            }
        }

        return null;
    }

    /**
     * Check whether an incoming AJAX/admin-post request originates from the server/loopback
     * or carries a cryptographically verified, unconsumed internal loopback token.
     */
    private static function is_verified_scan_loopback_request(RequestContext $ctx, string $ajax_action, bool $is_ajax): bool {
        if (FirewallEngine::is_server_origin_or_loopback($ctx->ip)) {
            return true;
        }
        if (!$is_ajax) {
            return false;
        }
        $raw_token = $ctx->formParams['token'] ?? null;
        if (!is_string($raw_token) || $raw_token === '') {
            return false;
        }
        $clean_token = sanitize_text_field(wp_unslash($raw_token));
        if ($ajax_action === ScanBackgroundWorker::AJAX_ACTION && class_exists(ScanBackgroundWorker::class)) {
            return !is_wp_error(ScanBackgroundWorker::verify_loopback_token($clean_token, false));
        }
        if ($ajax_action === 'webcare_flush_cf_ban_queue' && class_exists(CloudflareIpListSynchronizer::class)) {
            return !is_wp_error(CloudflareIpListSynchronizer::verify_loopback_token($clean_token, false));
        }
        return false;
    }

    /**
     * Evaluate guest action matrix rules (Rule #36).
     */
    private static function evaluate_guest_action_matrix(
        RequestContext $ctx,
        array $settings,
        string $action,
        bool $is_ajax,
        string $policy
    ): ?WafVerdict {
        $endpoint_name = $is_ajax ? 'admin-ajax.php' : 'admin-post.php';
        $client_ip = $ctx->ip;

        if (self::is_verified_scan_loopback_request($ctx, $action, $is_ajax)) {
            return null;
        }

        // 1. Missing or Empty Action Handling
        if ($action === '') {
            $rule = [
                'id'          => 'WAF-GUEST-AJAX-EMPTY',
                'name'        => 'Guest Endpoint Missing Action Probe (Rule #36)',
                'category'    => 'Protocol Defense',
                'description' => sprintf(
                    /* translators: %1$s: WordPress endpoint name */
                    self::can_translate() ? __('Unauthenticated hit to %1$s without an action parameter.', 'webcare-pro-security') : 'Unauthenticated hit to %1$s without an action parameter.',
                    $endpoint_name
                ),
                'match_type'  => 'Missing Action Probe',
                'match_value' => $endpoint_name,
                'payload'     => "Endpoint: {$endpoint_name} IP: {$client_ip}",
            ];

            if ($policy === 'block') {
                return new WafVerdict(
                    WafAction::Block,
                    'WAF-GUEST-AJAX-EMPTY',
                    $rule['description'],
                    [
                        'category'    => 'Protocol Defense',
                        'status_code' => 400,
                        'rule'        => $rule,
                    ]
                );
            }

            // Suppress isolated single-hit mobile tab resume / browser beacon noise in monitor mode;
            // only log monitored incidents when the client is a raw scripted bot or repeats >= 3 hits in 60s.
            $ua_str = trim($ctx->userAgent);
            $is_scripted_ua = ($ua_str === '')
                || (bool) preg_match('/^(?:Go-http-client|python-requests|python-urllib|python-httpx|curl|libwww-perl|Wget|aiohttp|httpx|Java\/|okhttp|fasthttp|zgrab|Nuclei)(?:\/|\s|$)/i', $ua_str);
            if ($is_scripted_ua || self::should_log_repeated_empty_ajax_probe($client_ip)) {
                FirewallEngine::log_incident($rule, 'monitored');
            }
            return null;
        }

        // 2. Tier 1 Built-in Allowed Actions Hash Map (O(1) lookup)
        static $tier1_actions = null;
        if ($tier1_actions === null) {
            $tier1_actions = array_fill_keys([
                'heartbeat',
                'rest-nonce',
                'webcare_ast_bg_tick',
                'webcare_form_token',
                'woocommerce_get_refreshed_fragments',
                'woocommerce_add_to_cart',
                'woocommerce_apply_coupon',
                'woocommerce_remove_coupon',
                'woocommerce_update_shipping_method',
                'woocommerce_update_order_review',
                'woocommerce_checkout',
                'woocommerce_get_customer_location',
                'wpforms_submit',
                'wpforms_form_submit',
                'wpforms_file_upload',
                'fluentform_submit',
                'fluentform_file_upload',
                'fluentform_form_submit',
                'ninja_forms_ajax_submit',
                'nf_ajax_submit',
                'frm_entries_create',
                'frm_entries_update',
                'gform_submit',
                'gform_ajax',
                'wsf_submit',
                'happyforms_message',
                'everest_forms_ajax_submit',
                'load_more_posts',
                'infinite_scroll',
                'search_autocomplete',
                'ajax_search',
                'wp_ajax_nopriv_search',
                'eascompliance_status_ajax',
                'eas_compliance_ajax',
                'eas_tax_calculation',
                'woocommerce_calc_line_taxes',
                'wordfence_doScan',
                'wordfence_testAjax',
                'wp_gf_personal_data',
                'gf_ajax_upload',
                'nf_fu_get_new_nonce',
                'ppc-sdk-v6-client-token',
                'ppc_create_order',
                'ppc_approve_order',
                'wc_stripe_create_order',
                'wc_stripe_get_cart_details',
            ], true);
        }

        // Action Scheduler async queue runner loopback (used by WooCommerce, MailerPress, Mailpuff, WPForms, etc.).
        // On NAT/cloud hosts behind Cloudflare the server's public egress IP may not match eth0; require a non-empty nonce
        // parameter because WP_Async_Request::maybe_handle() enforces check_ajax_referer($this->identifier, 'nonce').
        if ($is_ajax && $action === 'as_async_request_queue_runner') {
            $post_nonce = isset($ctx->formParams['nonce']) && is_string($ctx->formParams['nonce']) ? trim($ctx->formParams['nonce']) : '';
            $get_nonce  = isset($ctx->queryParams['nonce']) && is_string($ctx->queryParams['nonce']) ? trim($ctx->queryParams['nonce']) : '';
            $as_nonce   = $post_nonce !== '' ? $post_nonce : $get_nonce;
            if (strlen($as_nonce) >= 8) {
                return null;
            }
        }

        if (isset($tier1_actions[$action])) {
            return null;
        }

        // Affiliate Ecosystem Public Guest AJAX Handlers (Only loaded when affiliate ecosystem is active in manifest)
        $ajax_manifest = class_exists('\\WebCareProScanner\\Core\\CompiledStackManifest')
            ? \WebCareProScanner\Core\CompiledStackManifest::load()
            : [];
        $has_affiliate_ajax = !empty($ajax_manifest)
            ? !empty($ajax_manifest['ecosystems']['affiliate'])
            : (class_exists('\\WebCareProScanner\\Firewall\\CAF\\AdaptiveFirewallAdvisor') && \WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor::has_ecosystem('affiliate'));
        if ($has_affiliate_ajax
            && class_exists('\\WebCareProScanner\\Firewall\\Core\\AffiliateSecurityEngine')
            && !empty(\WebCareProScanner\Firewall\Core\AffiliateSecurityEngine::get_detected_ecosystem()['is_active'])
            && \WebCareProScanner\Firewall\Core\AffiliateSecurityEngine::is_public_affiliate_ajax_action($action)
        ) {
            return null;
        }

        // Verified E-Commerce & Checkout Context Exemption (never trust spoofable Referer or raw _wpnonce presence)
        $action_lower = strtolower($action);
        if (str_starts_with($action_lower, 'eascompliance_') || str_starts_with($action_lower, 'eas_')) {
            $eas_hook_ok = !function_exists('has_action')
                || !function_exists('did_action')
                || did_action('init') === 0
                || (bool) has_action('wp_ajax_nopriv_' . $action);
            if ($eas_hook_ok) {
                return null;
            }
        }

        if (CommerceSessionGuard::has_active_shopper_session()) {
            $is_commerce_prefix = str_starts_with($action_lower, 'wc_')
                || str_starts_with($action_lower, 'woocommerce_')
                || str_contains($action_lower, 'tax')
                || str_contains($action_lower, 'vat')
                || str_contains($action_lower, 'shipping');

            if ($is_commerce_prefix) {
                $hook_registered = !function_exists('has_action')
                    || !function_exists('did_action')
                    || did_action('init') === 0
                    || (bool) has_action('wp_ajax_nopriv_' . $action);
                if ($hook_registered) {
                    return null;
                }
            }
        }

        // Custom Administrator Allowlist Lookup (Case-Insensitive)
        $custom_allowlist_raw = $settings['waf_guest_ajax_custom_allowlist'] ?? '';
        if (!empty($custom_allowlist_raw)) {
            $custom_actions = array_map('strtolower', array_filter(array_map('trim', explode("\n", (string) $custom_allowlist_raw))));
            if (in_array(strtolower($action), $custom_actions, true)) {
                return null;
            }
        }

        // Unknown Guest Action
        $rule_triggered = [
            'id'          => 'WAF-GUEST-AJAX-PROBE',
            'name'        => 'Unregistered Guest Action Probe (Rule #36)',
            'category'    => 'Behavioral Defense',
            'description' => sprintf(
                /* translators: 1: AJAX action name, 2: WordPress endpoint name */
                self::can_translate() ? __('Unregistered action "%1$s" invoked by guest on %2$s.', 'webcare-pro-security') : 'Unregistered action "%1$s" invoked by guest on %2$s.',
                esc_html($action),
                $endpoint_name
            ),
            'match_type'  => 'Guest Action Policy',
            'match_value' => $action,
            'payload'     => "Action: {$action} Endpoint: {$endpoint_name} IP: {$client_ip}",
        ];

        if ($policy === 'block') {
            return new WafVerdict(
                WafAction::Block,
                'WAF-GUEST-AJAX-PROBE',
                $rule_triggered['description'],
                [
                    'category'    => 'Behavioral Defense',
                    'status_code' => 403,
                    'rule'        => $rule_triggered,
                ]
            );
        }

        FirewallEngine::log_incident($rule_triggered, 'monitored');
        return null;
    }

    /**
     * Block 2: XML-RPC Disabled Guard.
     */
    private static function evaluate_xmlrpc(RequestContext $ctx, array $settings, string $clean_path): ?WafVerdict {
        if (empty($settings['waf_disable_xmlrpc'])) {
            return null;
        }

        $script_name = (string) ($ctx->server['SCRIPT_NAME'] ?? '');
        $uri_path = (string) (wp_parse_url($ctx->uri, PHP_URL_PATH) ?? '');
        $is_xmlrpc = (bool) preg_match('#(?:^|/)xmlrpc\.php(?:/|$)#i', $clean_path)
            || (bool) preg_match('#(?:^|/)xmlrpc\.php(?:/|$)#i', $uri_path)
            || (bool) preg_match('#(?:^|/)xmlrpc\.php(?:/|$)#i', $script_name);

        if (!$is_xmlrpc) {
            return null;
        }

        // Smart Pass: Exclude cryptographically verified Automattic Jetpack requests to xmlrpc.php
        if (FirewallEngine::is_verified_jetpack_request($ctx->ip, $ctx->uri, $settings, $ctx)) {
            return null;
        }

        $rule = [
            'id'          => 'WAF-XMLRPC-DISABLED',
            'name'        => 'XML-RPC Access Prohibited',
            'category'    => 'XML-RPC Disabled',
            'description' => self::can_translate() ? __('XML-RPC request blocked by administrator security policy.', 'webcare-pro-security') : 'XML-RPC request blocked by administrator security policy.',
            'match_type'  => 'Endpoint Block',
            'match_value' => 'xmlrpc.php',
            'payload'     => 'xmlrpc.php invocation',
        ];

        $mode = $settings['waf_mode'] ?? 'enabled';
        if ($mode === 'learning') {
            FirewallEngine::log_incident($rule, 'detected');
            return null;
        }

        return new WafVerdict(
            WafAction::Block,
            'WAF-XMLRPC-DISABLED',
            self::can_translate() ? __('XML-RPC services are disabled on this WordPress installation by WebCare Pro Security.', 'webcare-pro-security') : 'XML-RPC services are disabled on this WordPress installation by WebCare Pro Security.',
            [
                'category'    => 'XML-RPC Disabled',
                'status_code' => 403,
                'rule'        => $rule,
            ]
        );
    }

    /**
     * Build a deterministic 403 block verdict for GET vs POST AJAX action parameter smuggling.
     */
    private static function build_ajax_action_smuggling_verdict(
        RequestContext $ctx,
        string $clean_path,
        string $get_action,
        string $post_action
    ): WafVerdict {
        $endpoint_name = str_contains($clean_path, 'admin-post.php') ? 'admin-post.php' : 'admin-ajax.php';
        $desc = self::can_translate() ? __('Conflicting GET and POST `action` parameters detected (request_order smuggling attempt).', 'webcare-pro-security') : 'Conflicting GET and POST `action` parameters detected (request_order smuggling attempt).';
        $rule = [
            'id'          => 'WAF-AJAX-ACTION-SMUGGLING',
            'name'        => 'AJAX Action Parameter Smuggling Defense',
            'category'    => 'Protocol Defense',
            'detector'    => 'AuthAndAjaxSurfaceEvaluator',
            'match_type'  => 'Parameter Smuggling',
            'match_value' => $endpoint_name,
            'payload'     => sprintf('GET action=%s | POST action=%s | IP=%s', substr($get_action, 0, 80), substr($post_action, 0, 80), $ctx->ip),
        ];

        return new WafVerdict(
            WafAction::Block,
            'WAF-AJAX-ACTION-SMUGGLING',
            $desc,
            [
                'category'    => 'Protocol Defense',
                'status_code' => 403,
                'rule'        => $rule,
            ]
        );
    }

    /**
     * Block 3: Authentication & Password-Reset Array Type-Confusion Trap (Rule #49).
     */
    public static function evaluate_auth_type_confusion(RequestContext $ctx, string $request_uri): ?WafVerdict {
        $uri_lc = strtolower($request_uri);
        $path_lc = strtolower((string) (wp_parse_url($uri_lc, PHP_URL_PATH) ?? $uri_lc));
        $path_trailing = rtrim($path_lc, '/') . '/';
        $query_lc = strtolower((string) (wp_parse_url($uri_lc, PHP_URL_QUERY) ?? ''));

        $is_auth_endpoint = (
            str_contains($path_lc, 'wp-login.php')
            || preg_match('#/(?:my-account|lost-password)(?:/|$)#', $path_trailing) === 1
            || str_contains($query_lc, 'wc-ajax')
            || str_contains($uri_lc, 'wc-ajax')
            || str_contains($uri_lc, 'lost-password')
            || str_contains($query_lc, 'action=rp')
            || str_contains($query_lc, 'action=resetpass')
        );

        $sensitive_auth_keys = $is_auth_endpoint
            ? ['log', 'pwd', 'user_login', 'user_email', 'rp_key', 'key', 'pass1', 'pass2', 'username', 'password']
            : ['log', 'pwd', 'user_login', 'rp_key', 'pass1', 'pass2'];

        $has_auth_type_confusion = false;
        $confusion_key = '';

        foreach ($sensitive_auth_keys as $s_key) {
            // phpcs:disable WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing
            if ((isset($ctx->queryParams[$s_key]) && is_array($ctx->queryParams[$s_key]))
                || (isset($ctx->formParams[$s_key]) && is_array($ctx->formParams[$s_key]))
                || (isset($_GET[$s_key]) && is_array($_GET[$s_key]))
                || (isset($_POST[$s_key]) && is_array($_POST[$s_key]))
            ) {
                $has_auth_type_confusion = true;
                $confusion_key = $s_key;
                break;
            }
            // phpcs:enable
        }

        if ($has_auth_type_confusion) {
            /* translators: %1$s: Authentication credential field name */
            $desc_fmt = self::can_translate() ? __('Non-scalar array submitted for authentication credential (%1$s) to induce type-confusion or error state.', 'webcare-pro-security') : 'Non-scalar array submitted for authentication credential (%1$s) to induce type-confusion or error state.';
            $rule = [
                'id'          => 'WAF-AUTH-TYPE-CONFUSION',
                'name'        => 'Authentication Array Type-Confusion Trap (Rule #49)',
                'category'    => 'Brute Force & Auth Armor',
                'detector'    => 'AuthAndAjaxSurfaceEvaluator',
                'sig_id'      => 'sig:proto:auth_header_type_confusion',
                'description' => sprintf($desc_fmt, esc_html($confusion_key)),
                'match_type'  => 'Type Confusion Exploit',
                'match_value' => $confusion_key . '[]',
                'payload'     => "Parameter: {$confusion_key}[] URI: {$request_uri} IP: {$ctx->ip}",
            ];

            return new WafVerdict(
                WafAction::Block,
                'WAF-AUTH-TYPE-CONFUSION',
                $rule['description'],
                [
                    'category'    => 'Brute Force & Auth Armor',
                    'status_code' => 403,
                    'rule'        => $rule,
                ]
            );
        }

        return null;
    }

    /**
     * Block 4: phpMyAdmin & File Manager Plugin Installation Guards.
     */
    private static function evaluate_prohibited_plugins(RequestContext $ctx, array $settings, string $request_uri): ?WafVerdict {
        $pma_active = !empty($settings['waf_disallow_phpmyadmin_plugins']);
        $fm_active  = !empty($settings['waf_disallow_filemanager_plugins']);

        if (!$pma_active && !$fm_active) {
            return null;
        }

        // Extract slug candidate strictly
        $slug_val = $ctx->formParams['slug'] ?? ($ctx->queryParams['slug'] ?? ($ctx->formParams['plugin'] ?? ($ctx->queryParams['plugin'] ?? '')));
        if (!is_string($slug_val) || $slug_val === '') {
            $post_data = $ctx->formParams['data'] ?? null;
            if (is_array($post_data) && !empty($post_data['slug']) && is_string($post_data['slug'])) {
                $slug_val = $post_data['slug'];
            }
        }
        if ((!is_string($slug_val) || $slug_val === '') && preg_match('/(?:[?&]|%26)(?:slug|plugin)=([a-z0-9_-]+)/i', $request_uri, $sm)) {
            $slug_val = $sm[1];
        }

        $req_slug = is_string($slug_val) ? strtolower(sanitize_text_field(wp_unslash($slug_val))) : '';
        if ($req_slug === '') {
            return null;
        }

        // phpMyAdmin check
        if ($pma_active) {
            static $pma_signatures = [
                'phpmyadmin', 'database-browser', 'sql-buddy', 'sqlbuddy', 'adminer',
                'wp-phpmyadmin', 'wp-database-manager', 'database-management',
                'dbmanager', 'db-manager', 'database-manager', 'mysql-manager',
                'ari-adminer', 'portable-phpmyadmin',
            ];
            foreach ($pma_signatures as $sig) {
                if (str_contains($req_slug, $sig)) {
                    $rule = [
                        'id'          => 'WAF-DISALLOW-PHPMYADMIN-PLUGIN',
                        'name'        => 'Prohibited Database Manager Plugin Installation',
                        'category'    => 'Security Policy Enforcement',
                        'description' => sprintf(
                            /* translators: %1$s: Plugin slug */
                            self::can_translate() ? __('Attempted installation of database manager / phpMyAdmin plugin ("%1$s") was blocked.', 'webcare-pro-security') : 'Attempted installation of database manager / phpMyAdmin plugin ("%1$s") was blocked.',
                            esc_html($req_slug)
                        ),
                        'match_type'  => 'Plugin Installation Policy',
                        'match_value' => $req_slug,
                        'payload'     => "Slug: {$req_slug} IP: {$ctx->ip}",
                    ];

                    $mode = $settings['waf_mode'] ?? 'enabled';
                    if ($mode === 'learning') {
                        FirewallEngine::log_incident($rule, 'detected');
                        return null;
                    }

                    return new WafVerdict(
                        WafAction::Block,
                        'WAF-DISALLOW-PHPMYADMIN-PLUGIN',
                        $rule['description'],
                        [
                            'category'    => 'Security Policy Enforcement',
                            'status_code' => 403,
                            'rule'        => $rule,
                        ]
                    );
                }
            }
        }

        // File Manager check
        if ($fm_active) {
            static $fm_signatures = [
                'file-manager', 'filemanager', 'fileorganizer', 'filester',
                'advanced-file-manager', 'elfinder', 'tinyfilemanager', 'wp-file-manager',
                'wp-filemanager', 'file-explorer', 'file-commander', 'file-browser',
            ];
            foreach ($fm_signatures as $sig) {
                if (str_contains($req_slug, $sig)) {
                    $rule = [
                        'id'          => 'WAF-DISALLOW-FILEMANAGER-PLUGIN',
                        'name'        => 'Prohibited File Manager Plugin Installation',
                        'category'    => 'Security Policy Enforcement',
                        'description' => sprintf(
                            /* translators: %1$s: Plugin slug */
                            self::can_translate() ? __('Attempted installation of file manager plugin ("%1$s") was blocked.', 'webcare-pro-security') : 'Attempted installation of file manager plugin ("%1$s") was blocked.',
                            esc_html($req_slug)
                        ),
                        'match_type'  => 'Plugin Installation Policy',
                        'match_value' => $req_slug,
                        'payload'     => "Slug: {$req_slug} IP: {$ctx->ip}",
                    ];

                    $mode = $settings['waf_mode'] ?? 'enabled';
                    if ($mode === 'learning') {
                        FirewallEngine::log_incident($rule, 'detected');
                        return null;
                    }

                    return new WafVerdict(
                        WafAction::Block,
                        'WAF-DISALLOW-FILEMANAGER-PLUGIN',
                        $rule['description'],
                        [
                            'category'    => 'Security Policy Enforcement',
                            'status_code' => 403,
                            'rule'        => $rule,
                        ]
                    );
                }
            }
        }

        return null;
    }

    /**
     * Track missing-action admin-ajax/admin-post hits per IP in APCu / vault filesystem (zero SQL)
     * so single-hit mobile tab-resume glitches do not clutter WAF logs in monitor mode.
     */
    private static function should_log_repeated_empty_ajax_probe(string $ip): bool {
        if ($ip === '') {
            return false;
        }
        $now = time();
        $key = 'webcareproscan_empty_ajax_' . md5($ip);

        if (function_exists('apcu_fetch') && function_exists('apcu_store') && filter_var(ini_get('apc.enabled'), FILTER_VALIDATE_BOOL)) {
            $ok   = false;
            $data = apcu_fetch($key, $ok);
            if (!$ok || !is_array($data) || ($now - (int) ($data['start'] ?? 0)) > 60) {
                $data = ['start' => $now, 'count' => 1];
            } else {
                $data['count'] = ((int) ($data['count'] ?? 0)) + 1;
            }
            apcu_store($key, $data, 65);
            return $data['count'] >= 3;
        }

        if (!class_exists('\\WebCareProScanner\\Firewall\\WafFileLogger')) {
            return false;
        }
        $dir = \WebCareProScanner\Firewall\WafFileLogger::get_storage_dir();
        if (!is_dir($dir)) {
            \WebCareProScanner\Firewall\WafFileLogger::ensure_directory_secured();
        }
        $file = $dir . '/empty-ajax-window.json';
        $map  = [];
        if (is_file($file) && is_readable($file)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
            $raw = @file_get_contents($file);
            if (is_string($raw) && $raw !== '' && json_validate($raw)) {
                $decoded = json_decode($raw, true);
                if (is_array($decoded)) {
                    $map = $decoded;
                }
            }
        }
        foreach ($map as $k => $entry) {
            if (!is_array($entry) || ($now - (int) ($entry['start'] ?? 0)) > 60) {
                unset($map[$k]);
            }
        }
        if (!isset($map[$key])) {
            $map[$key] = ['start' => $now, 'count' => 1];
        } else {
            $map[$key]['count'] = ((int) ($map[$key]['count'] ?? 0)) + 1;
        }
        if (count($map) > 200) {
            $map = array_slice($map, -150, null, true);
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
        @file_put_contents($file, wp_json_encode($map), LOCK_EX);
        return ((int) $map[$key]['count']) >= 3;
    }
}
