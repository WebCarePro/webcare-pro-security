<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall\Evaluators;

use WebCareProScanner\Contracts\EvaluatorFailurePolicy;
use WebCareProScanner\Contracts\RequestContext;
use WebCareProScanner\Contracts\RouteClass;
use WebCareProScanner\Contracts\WafEvaluatorInterface;
use WebCareProScanner\Contracts\WafVerdict;
use WebCareProScanner\Firewall\AdaptiveRateLimiter;
use WebCareProScanner\Firewall\BotReconDefense;
use WebCareProScanner\Firewall\CAF\ThreatScoreTracker;
use WebCareProScanner\Firewall\Core\AllowlistManager;
use WebCareProScanner\Firewall\Core\ClientIpResolver;
use WebCareProScanner\Firewall\Core\CommerceSessionGuard;
use WebCareProScanner\Firewall\FirewallEngine;
use WebCareProScanner\Firewall\OfficialCrawlerRegistry;
use WebCareProScanner\System\SettingsManager;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * ProtocolAndBotEvaluator
 *
 * Operational heuristic & protocol anomaly evaluator.
 * Evaluates behavioral threat scores, adaptive token-bucket rate limits, WebCrypto PoW
 * enforced suspicious IP sentinel, HTTP/2 & HTTP/3 pseudo-header and client-hint anomalies,
 * CAF dormant attack surface lockdown, blank User-Agent / Referer POST guards, and
 * Bot Recon Defense / AI scraper shielding.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final readonly class ProtocolAndBotEvaluator implements WafEvaluatorInterface {

    public function get_module_id(): string {
        return 'protocol-and-bot-evaluator';
    }

    public function is_required(): bool {
        return false;
    }

    public function get_route_classes(): array {
        return RouteClass::cases();
    }

    public function get_required_capabilities(): array {
        return [];
    }

    public function get_failure_policy(): EvaluatorFailurePolicy {
        return EvaluatorFailurePolicy::DegradedLog;
    }

    public function compile_preload_ast(): array {
        return [
            'id'        => 'WAF-PROTOCOL-AND-BOT-EVALUATOR',
            'category'  => 'Protocol & Bot Heuristic Defense',
            'evaluator' => self::class,
        ];
    }

    /**
     * Safely resolve translatable string respecting early-boot conditions.
     */
    private static function translatable_string(string $string): string {
        if (function_exists('did_action') && did_action('init')) {
            // phpcs:ignore WordPress.WP.I18n.NonSingularStringLiteralText
            return __($string, 'webcare-pro-security');
        }
        return $string;
    }

    public function evaluate_runtime_request(RequestContext $ctx): ?WafVerdict {
        $settings = SettingsManager::get_settings();
        if (empty($settings['waf_enabled']) || ($settings['waf_mode'] ?? 'enabled') === 'disabled') {
            return null;
        }

        $client_ip = $ctx->ip;
        $request_uri = $ctx->uri;
        $method = $ctx->method;

        // 0. Operational heuristic exemption checks
        // Authenticated administrators and builders bypass operational heuristics
        $is_admin = (function_exists('current_user_can') && current_user_can('manage_options'))
            || FirewallEngine::is_authenticated_administrator();
        $is_builder = FirewallEngine::is_authenticated_editor_or_builder();

        if ($is_admin || $is_builder) {
            return null;
        }

        // Auth array type-confusion coverage for Commerce (?wc-ajax=...) and Membership (/my-account/) login routes
        // where AuthAndAjaxSurfaceEvaluator is not scheduled directly
        // phpcs:disable WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing -- Pre-auth WAF array type-confusion defense
        if (class_exists(AuthAndAjaxSurfaceEvaluator::class)
            && (!empty($ctx->queryParams) || !empty($ctx->formParams) || !empty($_GET) || !empty($_POST))
        ) {
        // phpcs:enable WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing
            $route_class = \WebCareProScanner\Core\RouteClassifier::classify(
                !empty($ctx->server) ? $ctx->server : ['REQUEST_METHOD' => $method, 'REQUEST_URI' => $request_uri]
            );
            if (!in_array($route_class, [RouteClass::AuthLogin, RouteClass::AdminAjax, RouteClass::AdminUi], true)) {
                $verdict_auth_confusion = AuthAndAjaxSurfaceEvaluator::evaluate_auth_type_confusion($ctx, $request_uri);
                if ($verdict_auth_confusion !== null) {
                    return $verdict_auth_confusion;
                }
            }
        }

        // IP allowlist check
        $whitelist_ctx = AllowlistManager::check_ip_whitelist_context($client_ip, $settings);
        if ($whitelist_ctx['is_whitelisted']) {
            return null;
        }

        // URL allowlist checks
        if (!empty($settings['waf_whitelisted_urls']) && AllowlistManager::is_url_whitelisted($request_uri, (string) $settings['waf_whitelisted_urls'])) {
            return null;
        }

        if (!empty($settings['waf_contact_support_url']) && AllowlistManager::is_configured_support_path($request_uri, (string) $settings['waf_contact_support_url'])) {
            return null;
        }

        // Narrowly scoped strictly to cryptographically verified Jetpack requests targeting exact /xmlrpc.php:
        // does NOT skip ThreatScore high-threshold behavioral throttling or global rate limiting;
        // switches rate bucket away from strict 5/300s auth brute-force lockout and skips only browser-oriented HTML PoW/client-hint checks.
        $is_verified_jetpack = FirewallEngine::is_verified_jetpack_request($client_ip, $request_uri, $settings, $ctx);

        // 1. Differential Threat Score & Behavioral Pre-Flight (CAF Phase 3)
        if (!empty($settings['caf_threat_score_enabled']) && class_exists(ThreatScoreTracker::class)) {
            $threat_verdict = ThreatScoreTracker::evaluate_client_verdict($ctx, $settings, [
                'skip_pow_challenge' => $is_verified_jetpack,
            ]);
            if ($threat_verdict instanceof WafVerdict) {
                return $threat_verdict;
            }
        }

        // 2. Adaptive Rate Limiter & Token-Bucket Throttling
        if (class_exists(AdaptiveRateLimiter::class) && !in_array($client_ip, ['127.0.0.1', '::1'], true)) {
            $rl_settings = AdaptiveRateLimiter::get_settings();
            if (!empty($rl_settings['enabled'])) {
                // Determine rate limiting bucket
                $bucket = AdaptiveRateLimiter::BUCKET_GLOBAL;
                $limit = (int) ($rl_settings['limit_global'] ?? AdaptiveRateLimiter::LIMIT_GLOBAL);
                $window = (int) ($rl_settings['window_global'] ?? AdaptiveRateLimiter::WINDOW_GLOBAL);

                $decoded_uri = AdaptiveRateLimiter::normalize_rate_limit_uri($request_uri);
                $is_passive_wp_login_status = str_contains($decoded_uri, 'wp-login.php')
                    && self::is_passive_wp_login_status_get($ctx, $method);
                $is_unauth_account_post = ($method === 'POST')
                    && !self::is_authenticated_visitor($ctx)
                    && self::is_account_portal_request($ctx, $decoded_uri);
                if (
                    !$is_verified_jetpack && !$is_passive_wp_login_status && (
                        str_contains($decoded_uri, 'wp-login.php') ||
                        str_contains($decoded_uri, 'xmlrpc.php') ||
                        str_contains($decoded_uri, '/wp-json/jwt-auth/') ||
                        str_contains($decoded_uri, 'wc-ajax=login') ||
                        $is_unauth_account_post
                    )
                ) {
                    $bucket = AdaptiveRateLimiter::BUCKET_AUTH;
                    $limit = (int) ($rl_settings['limit_auth'] ?? AdaptiveRateLimiter::LIMIT_AUTH);
                    $window = (int) ($rl_settings['window_auth'] ?? AdaptiveRateLimiter::WINDOW_AUTH);
                } elseif (
                    str_contains($decoded_uri, 'wc-ajax=checkout') ||
                    str_contains($decoded_uri, '/wp-json/wc/store/v1/checkout') ||
                    str_contains($decoded_uri, '/wp-json/wc/v3/orders')
                ) {
                    $bucket = AdaptiveRateLimiter::BUCKET_CHECKOUT;
                    $limit = (int) ($rl_settings['limit_checkout'] ?? AdaptiveRateLimiter::LIMIT_CHECKOUT);
                    $window = (int) ($rl_settings['window_checkout'] ?? AdaptiveRateLimiter::WINDOW_CHECKOUT);
                } elseif (
                    str_contains($decoded_uri, 'wc-ajax=') ||
                    str_contains($decoded_uri, 'add_to_cart') ||
                    str_contains($decoded_uri, 'update_order_review') ||
                    str_contains($decoded_uri, 'get_refreshed_fragments')
                ) {
                    $bucket = AdaptiveRateLimiter::BUCKET_CART_AJAX;
                    $limit = (int) ($rl_settings['limit_cart_ajax'] ?? AdaptiveRateLimiter::LIMIT_CART_AJAX);
                    $window = (int) ($rl_settings['window_cart_ajax'] ?? AdaptiveRateLimiter::WINDOW_CART_AJAX);
                } elseif (
                    str_contains($decoded_uri, '/wp-json/') &&
                    in_array($method, ['POST', 'PUT', 'PATCH', 'DELETE'], true)
                ) {
                    $bucket = AdaptiveRateLimiter::BUCKET_REST_WRITE;
                    $limit = (int) ($rl_settings['limit_rest_write'] ?? AdaptiveRateLimiter::LIMIT_REST_WRITE);
                    $window = (int) ($rl_settings['window_rest_write'] ?? AdaptiveRateLimiter::WINDOW_REST_WRITE);
                } elseif (!empty($ctx->queryParams['s']) || str_contains($decoded_uri, '/wp-json/wp/v2/search')) {
                    $bucket = AdaptiveRateLimiter::BUCKET_SEARCH_PROBE;
                    $limit = (int) ($rl_settings['limit_search_probe'] ?? AdaptiveRateLimiter::LIMIT_SEARCH_PROBE);
                    $window = (int) ($rl_settings['window_search_probe'] ?? AdaptiveRateLimiter::WINDOW_SEARCH_PROBE);
                }

                // Multi-dimensional NAT identity key calculation (CGNAT / Office NAT Safety)
                $identity_key = '';
                if ($bucket === AdaptiveRateLimiter::BUCKET_AUTH) {
                    $raw_log = $ctx->formParams['log'] ?? ($ctx->formParams['username'] ?? '');
                    $submitted_user = is_string($raw_log) ? $raw_log : (is_scalar($raw_log) ? (string) $raw_log : '');
                    if ($submitted_user !== '') {
                        $identity_key = 'u:' . strtolower(trim($submitted_user));
                    }
                } elseif ($bucket === AdaptiveRateLimiter::BUCKET_CHECKOUT || $bucket === AdaptiveRateLimiter::BUCKET_CART_AJAX) {
                    $wc_cookie_val = '';
                    if (!empty($_COOKIE) && is_array($_COOKIE)) {
                        foreach ($_COOKIE as $c_name => $c_val) {
                            if (is_string($c_name) && is_string($c_val) && str_starts_with($c_name, 'wp_woocommerce_session_')) {
                                $wc_cookie_val = $c_val;
                                break;
                            }
                        }
                    }
                    if ($wc_cookie_val !== '') {
                        $identity_key = 'wc:' . $wc_cookie_val;
                    }
                } elseif ($bucket === AdaptiveRateLimiter::BUCKET_SEARCH_PROBE) {
                    $phpsessid = isset($_COOKIE['PHPSESSID']) ? sanitize_text_field(wp_unslash((string) $_COOKIE['PHPSESSID'])) : '';
                    $wc_cart   = isset($_COOKIE['woocommerce_cart_hash']) ? sanitize_text_field(wp_unslash((string) $_COOKIE['woocommerce_cart_hash'])) : '';
                    $sess_token = $phpsessid !== '' ? $phpsessid : ($wc_cart !== '' ? $wc_cart : $ctx->userAgent);
                    if ($sess_token !== '') {
                        $identity_key = 's:' . substr((string) $sess_token, 0, 64);
                    }
                } elseif ($bucket === AdaptiveRateLimiter::BUCKET_REST_WRITE) {
                    $user_id = function_exists('get_current_user_id') ? (int) get_current_user_id() : 0;
                    $route_path = explode('?', $decoded_uri)[0];
                    $identity_key = 'rest:' . $user_id . ':' . substr($route_path, 0, 48);
                }

                // Dual-Layer Rate Limiting: Check individual identity budget AND aggregate per-IP ceiling
                $rate_result = AdaptiveRateLimiter::check_bucket_velocity($bucket, $client_ip, $limit, $window, $identity_key);
                if (!empty($rate_result['allowed']) && $identity_key !== '') {
                    $ip_multiplier = ($bucket === AdaptiveRateLimiter::BUCKET_AUTH) ? 4 : 5;
                    $ip_ceiling = $limit * $ip_multiplier;
                    $ip_result = AdaptiveRateLimiter::check_bucket_velocity($bucket, $client_ip, $ip_ceiling, $window, '');
                    if (empty($ip_result['allowed'])) {
                        $rate_result = $ip_result;
                        $limit = $ip_ceiling;
                    }
                }
                if (empty($rate_result['allowed'])) {
                    $throttle_meta = [];
                    if (
                        $bucket === AdaptiveRateLimiter::BUCKET_AUTH
                        && $client_ip !== ''
                        && !CommerceSessionGuard::has_active_shopper_session()
                        && class_exists('\\WebCareProScanner\\Firewall\\Core\\BehavioralCampaignEngine')
                    ) {
                        // Escalate persistent login/XML-RPC brute-force floods (>= 5 throttled bursts) to 24h local + CF Edge ban
                        $camp_res = \WebCareProScanner\Firewall\Core\BehavioralCampaignEngine::record_probe(
                            $client_ip,
                            'auth_bruteforce_throttle',
                            rtrim($decoded_uri, '/') . '/burst-' . (int) (microtime(true) * 1000) . '-' . wp_rand(100, 999)
                        );
                        if (!empty($camp_res['escalate_ban'])) {
                            $throttle_meta['cf_sync_state']   = $camp_res['cf_sync_state'] ?? null;
                            $throttle_meta['cf_operation_id'] = $camp_res['cf_operation_id'] ?? null;
                        }
                    }
                    return WafVerdict::rate_limit(
                        'WAF-RATE-LIMIT-THROTTLED',
                        self::translatable_string(sprintf('Too many %s requests. Velocity threshold reached.', esc_html($bucket))),
                        array_merge([
                            'category'    => 'Velocity Defense',
                            'status_code' => 429,
                            'bucket'      => $bucket,
                            'retry_after' => $rate_result['retry_after'] ?? 30,
                            'limit'       => $limit,
                        ], $throttle_meta)
                    );
                }
            }
        }

        // 3. WebCrypto PoW Enforced Suspicious IP Sentinel
        $pow_ips = !$is_verified_jetpack ? get_option('webcare_pow_enforced_ips', []) : [];
        if (is_array($pow_ips) && isset($pow_ips[$client_ip])) {
            $pow_exp = (int) ($pow_ips[$client_ip]['expires_at'] ?? 0);
            if ($pow_exp > 0 && time() > $pow_exp) {
                unset($pow_ips[$client_ip]);
                \WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::update_internal_option('webcare_pow_enforced_ips', $pow_ips, false);
            } elseif (class_exists(BotReconDefense::class)) {
                $has_clearance = BotReconDefense::has_valid_clearance_cookie($client_ip, $ctx->userAgent)
                    || BotReconDefense::verify_and_clear_pow_header($client_ip, $ctx->userAgent);
                if (!$has_clearance) {
                    $is_json = wp_is_json_request()
                        || (defined('REST_REQUEST') && REST_REQUEST)
                        || (function_exists('wp_doing_ajax') && wp_doing_ajax())
                        || str_contains($request_uri, '/wp-json/')
                        || str_contains($request_uri, 'rest_route=')
                        || str_contains($request_uri, 'wc-ajax=');

                    if ($is_json) {
                        return WafVerdict::rate_limit(
                            'WAF-SUSPICIOUS-IP-RATELIMIT',
                            self::translatable_string('Suspicious IP address. WebCrypto PoW clearance required.'),
                            [
                                'category'    => 'Bot Defense',
                                'status_code' => 429,
                            ]
                        );
                    }

                    return WafVerdict::challenge(
                        'WAF-SUSPICIOUS-IP-POW-CHALLENGE',
                        self::translatable_string('Suspicious IP address. WebCrypto Proof-of-Work challenge required.'),
                        [
                            'category' => 'Bot Defense',
                        ]
                    );
                }
            }
        }

        // 4. HTTP/2 & HTTP/3 Pseudo-Header and Client-Hint Anomaly Sentinel (CAF Phase 3)
        $h2_anomaly = !$is_verified_jetpack ? self::check_http2_pseudo_header_anomaly_from_ctx($ctx) : null;
        if ($h2_anomaly !== null) {
            if (class_exists(ThreatScoreTracker::class)) {
                $score_delta = (($h2_anomaly['severity'] ?? 'medium') === 'low') ? 5.0 : 15.0;
                ThreatScoreTracker::record_event($client_ip, 'header_anomaly', $score_delta);
            }

            // Only hard-block malformed uppercase HTTP/2 pseudo-headers (or when strict HTTP/2 blocking is explicitly enabled on non-low anomalies)
            if (($h2_anomaly['anomaly'] ?? '') === 'uppercase_pseudo_header' || (!empty($settings['waf_block_http2_anomalies']) && ($h2_anomaly['severity'] ?? '') !== 'low')) {
                return new WafVerdict(
                    'block',
                    'BOT-H2-HEADER-ANOMALY',
                    $h2_anomaly['description'] ?? 'HTTP/2 Header / Client-Hint Anomaly',
                    [
                        'category'    => 'Protocol Anomaly Defense',
                        'status_code' => 403,
                        'anomaly'     => $h2_anomaly['anomaly'] ?? '',
                    ]
                );
            }
        }

        // 5. Context-Adaptive Firewall (CAF): Dormant Attack Surface Lockdown
        $lock_dormant = (bool) get_option('webcareproscan_caf_lock_dormant_surface', get_option('webcare_caf_lock_dormant_surface', true));
        if ($lock_dormant) {
            $raw_dormant_path = (string) (wp_parse_url($request_uri, PHP_URL_PATH) ?: $request_uri);
            $decoded_check_uri = class_exists('\\WebCareProScanner\\Core\\CanonicalRouteParser')
                ? \WebCareProScanner\Core\CanonicalRouteParser::normalize_path($raw_dormant_path)
                : (string) preg_replace('#/+#', '/', rawurldecode(rawurldecode(str_replace('\\', '/', $raw_dormant_path))));

            if (preg_match('#/wp-content/plugins/([a-zA-Z0-9_.-]+)/#i', $decoded_check_uri, $plugin_matches)) {
                $target_slug = strtolower($plugin_matches[1]);
                $cached_snapshot = get_option('webcareproscan_caf_stack_snapshot', []);
                $inactive_plugins = is_array($cached_snapshot) && !empty($cached_snapshot['inactive_plugins']) ? array_keys($cached_snapshot['inactive_plugins']) : [];

                if (in_array($target_slug, $inactive_plugins, true)) {
                    $desc = self::translatable_string(
                        sprintf('Request targets deactivated plugin "%s". Direct requests to inactive components are strictly blocked.', esc_html($target_slug))
                    );
                    return new WafVerdict(
                        'block',
                        'WAF-CAF-DORMANT-SURFACE',
                        $desc,
                        [
                            'category'    => 'Dormant Surface Shield',
                            'status_code' => 403,
                            'target_slug' => $target_slug,
                        ]
                    );
                }
            } elseif (preg_match('#/wp-content/themes/([a-zA-Z0-9_.-]+)/#i', $decoded_check_uri, $theme_matches)) {
                $target_theme = strtolower($theme_matches[1]);
                $cached_snapshot = get_option('webcareproscan_caf_stack_snapshot', []);
                $inactive_themes = is_array($cached_snapshot) && !empty($cached_snapshot['inactive_themes']) ? array_keys($cached_snapshot['inactive_themes']) : [];

                if (in_array($target_theme, $inactive_themes, true)) {
                    $desc = self::translatable_string(
                        sprintf('Request targets inactive theme "%s". Direct requests to inactive themes are strictly blocked.', esc_html($target_theme))
                    );
                    return new WafVerdict(
                        'block',
                        'WAF-CAF-DORMANT-THEME',
                        $desc,
                        [
                            'category'    => 'Dormant Surface Shield',
                            'status_code' => 403,
                            'target_theme'=> $target_theme,
                        ]
                    );
                }
            }
        }

        // 6. Blank User-Agent / Referer POST Guard & Missing UA Shield
        $is_post = ($method === 'POST');
        $is_options = ($method === 'OPTIONS');

        // Check for payment gateway webhooks (Stripe / PayPal / Mollie / Square)
        // Hardening (v3.25.2 / ChatGpt Review):
        // Explicitly distinguish 'verified' (valid cryptographic HMAC) from 'provider_candidate' (known CIDR, no secret)
        $webhook_status = self::verify_payment_gateway_webhook_from_ctx($ctx);
        $is_verified_webhook = ($webhook_status === 'verified');
        $is_webhook_candidate = ($webhook_status === 'provider_candidate');

        // Missing UA / Referer exemption:
        // Fully verified webhooks (valid HMAC signature against configured secret) are granted exemption.
        // Candidates from verified payment provider IPs (e.g. Stripe/PayPal) are exempted ONLY if addressing a strictly recognized webhook/IPN endpoint.
        // General commerce and membership checkout/cart routes must NEVER inherit candidate exemption.
        $is_strict_webhook_route = self::is_strict_payment_webhook_route($request_uri);

        $is_mcp_oauth_surface = !empty($settings['mcp_enabled'])
            && class_exists(\WebCareProScanner\Api\McpOAuthServer::class)
            && \WebCareProScanner\Api\McpOAuthServer::is_mcp_or_oauth_request_path($request_uri);

        $is_webhook_exempt = $is_verified_webhook || ($is_webhook_candidate && $is_strict_webhook_route);

        if (!empty($settings['waf_block_empty_post_ua_referer']) && $is_post && !$is_options && !$is_webhook_exempt && !$is_mcp_oauth_surface) {
            $is_commerce_safe = self::is_commerce_empty_ua_exempt($ctx, $settings, $request_uri);
            $is_form_safe = !empty($settings['waf_forms_safe_mode']) && CommerceSessionGuard::is_form_submission_request($request_uri);

            if (!$is_commerce_safe && !$is_form_safe) {
                $has_ua = trim($ctx->userAgent) !== '';
                $has_ref = trim($ctx->referer) !== '';

                if (!$has_ua && !$has_ref) {
                    $desc = self::translatable_string('Automated POST payload rejected: Both User-Agent and Referer headers were missing or empty.');
                    return new WafVerdict(
                        'block',
                        'WAF-EMPTY-POST-UA-REFERER',
                        $desc,
                        [
                            'category'    => 'Bot Defense',
                            'status_code' => 403,
                        ]
                    );
                }
            }
        }

        // Rule: Blank or Missing User-Agent Shield
        if (!empty($settings['waf_block_empty_user_agent'])) {
            $raw_ua = trim($ctx->userAgent);
            if ($raw_ua === '') {
                // Never break CORS preflight OPTIONS requests
                if (!$is_options && !$is_webhook_exempt && !$is_mcp_oauth_surface) {
                    $is_loopback = in_array($client_ip, ['127.0.0.1', '::1'], true)
                        || ($client_ip === ($ctx->server['SERVER_ADDR'] ?? ''))
                        || FirewallEngine::is_server_origin_or_loopback($client_ip);
                    $is_cli_or_cron = ((php_sapi_name() === 'cli' && !\WebCareProScanner\Firewall\DeclarativePatchVerifier::is_test_context())
                        || (defined('DOING_CRON') && DOING_CRON && $is_loopback));
                    $is_commerce_safe = self::is_commerce_empty_ua_exempt($ctx, $settings, $request_uri);
                    $is_form_safe = !empty($settings['waf_forms_safe_mode']) && CommerceSessionGuard::is_form_submission_request($request_uri);

                    $empty_ua_path = strtolower((string) (wp_parse_url($request_uri, PHP_URL_PATH) ?: $request_uri));
                    $is_robots_txt = in_array($method, ['GET', 'HEAD'], true)
                        && empty($ctx->queryParams)
                        && in_array($empty_ua_path, ['/robots.txt', '/.well-known/security.txt'], true);

                    if (!$is_loopback && !$is_cli_or_cron && !$is_commerce_safe && !$is_form_safe && !$is_robots_txt) {
                        $is_sensitive_empty_ua_probe = str_starts_with($empty_ua_path, '/wp-admin/')
                            || $empty_ua_path === '/wp-admin'
                            || str_starts_with($empty_ua_path, '/wp-includes/')
                            || str_starts_with($empty_ua_path, '/wp-content/mu-plugins')
                            || str_contains($empty_ua_path, '/alfa_data')
                            || (str_ends_with($empty_ua_path, '.php') && !in_array($empty_ua_path, ['/index.php', '/wp-login.php'], true));

                        if ($is_sensitive_empty_ua_probe) {
                            $camp_meta = [];
                            if (class_exists('\\WebCareProScanner\\Firewall\\Core\\BehavioralCampaignEngine')) {
                                $camp_res = \WebCareProScanner\Firewall\Core\BehavioralCampaignEngine::record_probe($client_ip, 'webshell_probe', $empty_ua_path);
                                if (!empty($camp_res['escalate_ban'])) {
                                    $camp_meta['cf_sync_state']   = $camp_res['cf_sync_state'] ?? null;
                                    $camp_meta['cf_operation_id'] = $camp_res['cf_operation_id'] ?? null;
                                }
                            }
                            return new WafVerdict(
                                'block',
                                'WAF-EMPTY-USER-AGENT',
                                self::translatable_string('Automated blank User-Agent reconnaissance against restricted WordPress subsystem blocked.'),
                                array_merge([
                                    'category'      => 'Bot Defense',
                                    'status_code'   => 403,
                                    'is_hard_block' => true,
                                ], $camp_meta)
                            );
                        }

                        $has_pow_submission = isset($ctx->formParams['webcare_pow_challenge'], $ctx->formParams['webcare_pow_nonce']);
                        $has_clearance = class_exists(BotReconDefense::class)
                            && (BotReconDefense::has_valid_clearance_cookie($client_ip, '') || BotReconDefense::verify_and_clear_pow_header($client_ip, ''));

                        $empty_ua_action = FirewallEngine::get_empty_user_agent_action($method, $has_clearance, $has_pow_submission);

                        if ($empty_ua_action === 'allow') {
                            // Clearance or valid flow permits the request
                        } elseif ($empty_ua_action === 'head_block') {
                            return new WafVerdict(
                                'block',
                                'WAF-EMPTY-USER-AGENT',
                                self::translatable_string('Automated HEAD request rejected: User-Agent header was missing or empty.'),
                                [
                                    'category'    => 'Bot Defense',
                                    'status_code' => 403,
                                ]
                            );
                        } elseif ($empty_ua_action === 'challenge') {
                            $is_json = (function_exists('wp_is_json_request') && wp_is_json_request())
                                || (defined('REST_REQUEST') && REST_REQUEST)
                                || (function_exists('wp_doing_ajax') && wp_doing_ajax())
                                || str_contains($request_uri, '/wp-json/')
                                || str_contains($request_uri, 'rest_route=')
                                || str_contains($request_uri, 'wc-ajax=');

                            if ($is_json) {
                                return WafVerdict::rate_limit(
                                    'WAF-EMPTY-UA-JSON-RATELIMIT',
                                    self::translatable_string('Blank User-Agent rejected on API surface. Please retry with standard client headers.'),
                                    [
                                        'category'    => 'Bot Defense',
                                        'status_code' => 429,
                                    ]
                                );
                            }

                            return WafVerdict::challenge(
                                'WAF-EMPTY-USER-AGENT',
                                self::translatable_string('Automated request without User-Agent header requires verification.'),
                                [
                                    'category'    => 'Bot Defense',
                                    'status_code' => 429,
                                ]
                            );
                        } else {
                            $desc = self::translatable_string('Automated request rejected: The HTTP User-Agent header was missing or blank.');
                            return new WafVerdict(
                                'block',
                                'WAF-EMPTY-USER-AGENT',
                                $desc,
                                [
                                    'category'    => 'Bot Defense',
                                    'status_code' => 403,
                                ]
                            );
                        }
                    }
                }
            }
        }

        // 7. Check Bot Recon Defense & AI Scraper Shield
        $is_legit_search = false;
        if (class_exists(BotReconDefense::class) && trim($ctx->userAgent) !== '') {
            $ua = $ctx->userAgent;
            $is_legit_search = BotReconDefense::is_genuine_search_engine($client_ip, $ua, $request_uri, $method);
            if (!$is_legit_search) {
                $bot_rule = BotReconDefense::inspect_bot($client_ip, $ua, $settings, $request_uri, $method);
                if ($bot_rule !== null && is_array($bot_rule)) {
                    $rule_id = (string) ($bot_rule['id'] ?? 'WAF-BOT-DEFENSE');
                    $rule_desc = (string) ($bot_rule['description'] ?? $bot_rule['name'] ?? 'Malicious scraper or unverified bot rejected.');
                    $status_code = (int) ($bot_rule['status_code'] ?? 403);
                    if ($status_code === 429) {
                        return WafVerdict::rate_limit(
                            $rule_id,
                            $rule_desc,
                            [
                                'category'    => $bot_rule['category'] ?? 'Bot Defense',
                                'status_code' => 429,
                                'retry_after' => (int) ($bot_rule['retry_after'] ?? 120),
                                'bot_rule'    => $bot_rule,
                            ]
                        );
                    }
                    return new WafVerdict(
                        'block',
                        $rule_id,
                        $rule_desc,
                        [
                            'category'    => $bot_rule['category'] ?? 'Bot Defense',
                            'status_code' => $status_code,
                            'bot_rule'    => $bot_rule,
                        ]
                    );
                }
            }
        }

        // 8. Sec-Fetch-* Fetch Metadata & Cross-Site POST Consistency (Release Group 4)
        $sec_fetch_enabled = !isset($settings['waf_sec_fetch_consistency_enabled']) || !empty($settings['waf_sec_fetch_consistency_enabled']);
        if ($sec_fetch_enabled && !$is_legit_search && !$is_verified_jetpack && !$is_webhook_exempt) {
            $sec_verdict = self::evaluate_sec_fetch_consistency($ctx, $settings, $client_ip, $request_uri);
            if ($sec_verdict instanceof WafVerdict) {
                return $sec_verdict;
            }
        }

        return null;
    }

    /**
     * Inspect HTTP/2 & HTTP/3 pseudo-header and client-hint anomalies from RequestContext.
     */
    private static function check_http2_pseudo_header_anomaly_from_ctx(RequestContext $ctx): ?array {
        $protocol = (string) ($ctx->server['SERVER_PROTOCOL'] ?? '');
        $is_h2 = (str_contains($protocol, 'HTTP/2') || str_contains($protocol, 'HTTP/3') || (!empty($ctx->server['HTTP2']) && $ctx->server['HTTP2'] === 'on'));

        if (!$is_h2) {
            return null;
        }

        // 1. Check for uppercase pseudo-headers (e.g. :Method, :Path, :Authority, :Scheme)
        // Inspect headers directly from RequestContext and raw server headers
        foreach ($ctx->headers as $header_name => $header_val) {
            if (is_string($header_name) && str_starts_with($header_name, ':')) {
                if ($header_name !== strtolower($header_name)) {
                    return [
                        'anomaly'     => 'uppercase_pseudo_header',
                        'description' => sprintf('Invalid uppercase HTTP/2 pseudo-header detected: %s', esc_html($header_name)),
                        'severity'    => 'high',
                    ];
                }
            }
        }

        // Check if raw headers can be inspected
        if (function_exists('getallheaders')) {
            $raw_headers = getallheaders();
            if (!empty($raw_headers) && is_array($raw_headers)) {
                foreach (array_keys($raw_headers) as $h_name) {
                    if (is_string($h_name) && str_starts_with($h_name, ':') && $h_name !== strtolower($h_name)) {
                        return [
                            'anomaly'     => 'uppercase_pseudo_header',
                            'description' => sprintf('Invalid uppercase HTTP/2 pseudo-header detected: %s', esc_html($h_name)),
                            'severity'    => 'high',
                        ];
                    }
                }
            }
        }

        return null;
    }

    /**
     * Cryptographically verify payment gateway webhooks or return candidate status.
     *
     * Returns:
     * - 'verified'           : Valid cryptographic signature confirmed against secret
     * - 'provider_candidate' : Verified provider IP CIDR and protocol headers, but no local secret configured
     * - 'unverified'         : Invalid signature, spoofed IP, or unrecognized request
     *
     * @param RequestContext $ctx
     * @return string 'verified'|'provider_candidate'|'unverified'
     */
    private static function verify_payment_gateway_webhook_from_ctx(RequestContext $ctx): string {
        $client_ip = $ctx->ip;

        // Verify Stripe IP
        $is_stripe_ip = in_array($client_ip, CommerceSessionGuard::STRIPE_WEBHOOK_IPS, true)
            || in_array($client_ip, ['54.241.31.102', '54.241.34.107'], true);

        // Verify PayPal IP
        $is_paypal_ip = false;
        if (!$is_stripe_ip) {
            foreach (array_merge(CommerceSessionGuard::PAYPAL_WEBHOOK_CIDRS, ['185.177.189.0/24', '3.253.0.0/16', '52.212.0.0/15']) as $paypal_cidr) {
                if (\WebCareProScanner\Firewall\Core\ClientIpResolver::ip_in_range($client_ip, $paypal_cidr)) {
                    $is_paypal_ip = true;
                    break;
                }
            }
        }

        // 1. Stripe Webhooks: must come from Stripe IP AND have Stripe-Signature
        if ($is_stripe_ip) {
            $raw_stripe_sig = !empty($ctx->headers['stripe-signature'])
                ? (string) $ctx->headers['stripe-signature']
                : (!empty($ctx->server['HTTP_STRIPE_SIGNATURE']) ? (string) $ctx->server['HTTP_STRIPE_SIGNATURE'] : '');

            if ($raw_stripe_sig !== '') {
                $stripe_secret = '';
                if (defined('STRIPE_WEBHOOK_SECRET') && is_string(STRIPE_WEBHOOK_SECRET) && STRIPE_WEBHOOK_SECRET !== '') {
                    $stripe_secret = STRIPE_WEBHOOK_SECRET;
                } elseif (function_exists('get_option')) {
                    $wc_stripe_settings = get_option('woocommerce_stripe_settings', []);
                    if (is_array($wc_stripe_settings)) {
                        $stripe_secret = (string) ($wc_stripe_settings['webhook_secret'] ?? '');
                    }
                }

                if ($stripe_secret !== '') {
                    // Cryptographic HMAC verification with 300s timestamp tolerance
                    $sig_parts = [];
                    foreach (explode(',', $raw_stripe_sig) as $part) {
                        $kv = explode('=', trim($part), 2);
                        if (count($kv) === 2) {
                            $sig_parts[trim($kv[0])] = trim($kv[1]);
                        }
                    }

                    $ts = isset($sig_parts['t']) ? (int) $sig_parts['t'] : 0;
                    $v1 = isset($sig_parts['v1']) ? $sig_parts['v1'] : '';

                    if ($ts > 0 && $v1 !== '' && abs(time() - $ts) <= 300) {
                        $raw_body = \WebCareProScanner\Firewall\Core\RequestBodyReader::get_bounded_body(262144);
                        $expected = hash_hmac('sha256', "{$ts}.{$raw_body}", $stripe_secret);
                        if (hash_equals($expected, $v1)) {
                            return 'verified';
                        }
                    }
                    // Secret configured but signature check failed -> reject
                    return 'unverified';
                }

                // If no secret configured, label as known payment provider IP candidate
                return 'provider_candidate';
            }
        }

        // 2. PayPal Webhooks: must come from PayPal IP AND supply PayPal auth/signature headers
        if ($is_paypal_ip) {
            $has_paypal_sig = !empty($ctx->headers['paypal-auth-algo'])
                || !empty($ctx->server['HTTP_PAYPAL_AUTH_ALGO'])
                || !empty($ctx->headers['paypal-transmission-sig'])
                || !empty($ctx->server['HTTP_PAYPAL_TRANSMISSION_SIG']);
            if ($has_paypal_sig) {
                return 'provider_candidate';
            }
        }

        // 3. WooCommerce / Shopify webhooks: Cryptographic verification if secrets configured
        $wc_sig = !empty($ctx->headers['x-wc-webhook-signature'])
            ? (string) $ctx->headers['x-wc-webhook-signature']
            : (!empty($ctx->server['HTTP_X_WC_WEBHOOK_SIGNATURE']) ? (string) $ctx->server['HTTP_X_WC_WEBHOOK_SIGNATURE'] : '');
        $wc_secret = defined('WC_WEBHOOK_SECRET') && is_string(WC_WEBHOOK_SECRET) ? WC_WEBHOOK_SECRET : '';
        if ($wc_sig !== '' && $wc_secret !== '') {
            $raw_body = \WebCareProScanner\Firewall\Core\RequestBodyReader::get_bounded_body(262144);
            $expected = base64_encode(hash_hmac('sha256', $raw_body, $wc_secret, true));
            if (hash_equals($expected, $wc_sig)) {
                return 'verified';
            }
            return 'unverified';
        }

        $shopify_sig = !empty($ctx->headers['x-shopify-hmac-sha256'])
            ? (string) $ctx->headers['x-shopify-hmac-sha256']
            : (!empty($ctx->server['HTTP_X_SHOPIFY_HMAC_SHA256']) ? (string) $ctx->server['HTTP_X_SHOPIFY_HMAC_SHA256'] : '');
        $shopify_secret = defined('SHOPIFY_WEBHOOK_SECRET') && is_string(SHOPIFY_WEBHOOK_SECRET) ? SHOPIFY_WEBHOOK_SECRET : '';
        if ($shopify_sig !== '' && $shopify_secret !== '') {
            $raw_body = \WebCareProScanner\Firewall\Core\RequestBodyReader::get_bounded_body(262144);
            $expected = base64_encode(hash_hmac('sha256', $raw_body, $shopify_secret, true));
            if (hash_equals($expected, $shopify_sig)) {
                return 'verified';
            }
            return 'unverified';
        }

        return 'unverified';
    }

    /**
     * Strictly verify whether a request URI targets an explicit recognized payment webhook/IPN endpoint.
     * Parses and normalizes the request path separately from the query string to prevent arbitrary substring injection
     * or arbitrary path prefixes before REST routes.
     *
     * @param string $request_uri
     * @return bool
     */
    public static function is_strict_payment_webhook_route(string $request_uri): bool {
        $raw_path = (string) (wp_parse_url($request_uri, PHP_URL_PATH) ?? '');
        $path = class_exists(\WebCareProScanner\Core\CanonicalRouteParser::class)
            ? strtolower(rtrim(\WebCareProScanner\Core\CanonicalRouteParser::normalize_path($raw_path), '/'))
            : strtolower(rtrim((string) preg_replace('#/+#', '/', rawurldecode($raw_path)), '/'));
        $query = (string) (wp_parse_url($request_uri, PHP_URL_QUERY) ?? '');

        $wp_base = '';
        if (function_exists('home_url')) {
            $home_path = trim((string) (wp_parse_url((string) home_url('/'), PHP_URL_PATH) ?? ''), '/');
            if ($home_path !== '') {
                $wp_base = '/' . strtolower($home_path);
            }
        }
        $relative_path = $path;
        if ($wp_base !== '' && ($path === $wp_base || str_starts_with($path, $wp_base . '/'))) {
            $relative_path = substr($path, strlen($wp_base));
            if ($relative_path === '') {
                $relative_path = '/';
            }
        }

        // 1. Explicit REST webhook paths (exact path or WP installation base-prefixed path ONLY)
        $explicit_paths = [
            '/wp-json/stripe/webhook',
            '/wp-json/stripe/v1/webhook',
            '/wp-json/wc/v3/webhooks',
            '/wp-json/wc/v2/webhooks',
            '/wp-json/wc-stripe/v1/webhook',
            '/wp-json/paypal/webhook',
            '/wp-json/paypal/ipn',
            '/wp-json/mollie/webhook',
            '/wp-json/square/webhook',
        ];

        foreach ($explicit_paths as $ep) {
            if ($path === $ep || $relative_path === $ep) {
                return true;
            }
        }

        // 2. Strict segment-bounded regex for gateway webhook endpoints on canonical /wc-api/{gateway} route
        if (preg_match('#^/(?:index\.php/)?wc-api/([a-zA-Z0-9_-]{2,64})$#i', $relative_path, $m)) {
            if (class_exists(CommerceSessionGuard::class) && CommerceSessionGuard::is_valid_wc_api_gateway($m[1])) {
                return true;
            }
        }

        if ($query !== '') {
            parse_str($query, $query_params);
            if (isset($query_params['wc-api']) && is_string($query_params['wc-api']) && ($relative_path === '' || $relative_path === '/' || $relative_path === '/index.php')) {
                $gw = trim($query_params['wc-api']);
                $req_method = strtoupper(isset($_SERVER['REQUEST_METHOD']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'])) : 'GET');
                if (
                    $req_method === 'POST'
                    && class_exists(CommerceSessionGuard::class)
                    && CommerceSessionGuard::is_valid_wc_api_gateway($gw)
                ) {
                    return true;
                }
            }
            if (isset($query_params['rest_route']) && ($relative_path === '' || $relative_path === '/' || $relative_path === '/index.php')) {
                $rest_route = strtolower(rtrim((string) $query_params['rest_route'], '/'));
                foreach ($explicit_paths as $ep) {
                    $ep_trimmed = str_starts_with($ep, '/wp-json') ? substr($ep, 8) : $ep;
                    if ($rest_route === $ep || ($ep_trimmed !== '' && $rest_route === $ep_trimmed)) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * Explicit fallback candidate labeling when provider secrets are not configured.
     * Requires strictly verified provider IP (Stripe or PayPal).
     *
     * @param bool $is_stripe_ip
     * @param bool $is_paypal_ip
     * @return bool
     */
    private static function is_known_payment_provider_ip_webhook_candidate(bool $is_stripe_ip, bool $is_paypal_ip): bool {
        return ($is_stripe_ip || $is_paypal_ip);
    }

    /**
     * Determine whether waf_ecommerce_safe_mode may exempt an empty User-Agent request.
     * Unauthenticated interactive account portals (e.g. WooCommerce /my-account/) must never inherit
     * empty-UA exemptions because headless credential-stuffing bots target them directly.
     */
    private static function is_commerce_empty_ua_exempt(RequestContext $ctx, array $settings, string $request_uri): bool {
        if (empty($settings['waf_ecommerce_safe_mode'])) {
            return false;
        }
        if (!CommerceSessionGuard::is_commerce_or_membership_request($request_uri)) {
            return false;
        }
        if (!self::is_authenticated_visitor($ctx) && self::is_account_portal_request($ctx, AdaptiveRateLimiter::normalize_rate_limit_uri($request_uri))) {
            return false;
        }
        return true;
    }

    /**
     * Check whether the incoming request belongs to an authenticated WordPress user,
     * safe during early plugins_loaded execution before core initializes the current user.
     */
    private static function is_authenticated_visitor(RequestContext $ctx): bool {
        if (function_exists('is_user_logged_in') && is_user_logged_in()) {
            return true;
        }
        if (function_exists('wp_validate_auth_cookie')) {
            foreach ($ctx->cookies as $cookie_name => $cookie_val) {
                if (is_string($cookie_name) && is_string($cookie_val) && str_starts_with($cookie_name, 'wordpress_logged_in_') && $cookie_val !== '') {
                    if ((int) wp_validate_auth_cookie($cookie_val, 'logged_in') > 0) {
                        return true;
                    }
                }
            }
            if (!empty($_COOKIE) && (int) wp_validate_auth_cookie('', 'logged_in') > 0) {
                return true;
            }
        }
        return false;
    }

    /**
     * Match interactive customer login, registration, and password-recovery endpoints.
     */
    private static function is_account_portal_request(RequestContext $ctx, string $decoded_uri): bool {
        $action = sanitize_text_field((string) ($ctx->queryParams['action'] ?? ($ctx->formParams['action'] ?? '')));
        return AdaptiveRateLimiter::is_account_portal_path($decoded_uri, $action);
    }

    /**
     * Identify the passive post-redirect WordPress password-reset confirmation screen (`GET /wp-login.php?checkemail=confirm`)
     * so legitimate users redirected after submitting lost-password do not consume brute-force velocity tokens
     * while global rate limiting remains active.
     */
    private static function is_passive_wp_login_status_get(RequestContext $ctx, string $method): bool {
        if ($method !== 'GET' || !empty($ctx->formParams)) {
            return false;
        }

        $q = $ctx->queryParams;
        if (empty($q)) {
            $raw_query = (string) (wp_parse_url($ctx->uri, PHP_URL_QUERY) ?? '');
            if ($raw_query !== '') {
                parse_str($raw_query, $q);
            }
        }
        if (empty($q) || !is_array($q)) {
            return false;
        }

        // Reject if any active authentication or token-bearing parameter is present
        foreach (['action', 'key', 'rp_key', 'login', 'log', 'pwd'] as $active_key) {
            if (isset($q[$active_key]) && $q[$active_key] !== '') {
                return false;
            }
        }

        $checkemail = isset($q['checkemail']) && is_string($q['checkemail']) ? strtolower(trim($q['checkemail'])) : '';
        return $checkemail === 'confirm';
    }

    /**
     * Evaluate modern Fetch Metadata (`Sec-Fetch-*`) integrity and cross-site POST consistency.
     *
     * - Authenticated `POST` requests carrying `Sec-Fetch-Site: cross-site` to sensitive admin/API
     *   endpoints without a matching/allowed Origin or WordPress nonce are blocked as CSRF/cross-site anomalies.
     * - Unauthenticated HTTPS requests claiming modern desktop/mobile browsers without `Sec-Fetch-*`
     *   receive soft risk scoring (+8) and only challenge via WebCrypto PoW when corroborated.
     */
    private static function evaluate_sec_fetch_consistency(RequestContext $ctx, array $settings, string $client_ip, string $request_uri): ?WafVerdict {
        $norm_uri = class_exists(AdaptiveRateLimiter::class)
            ? AdaptiveRateLimiter::normalize_rate_limit_uri($request_uri)
            : $request_uri;
        $lower_uri = strtolower((string) (wp_parse_url($norm_uri, PHP_URL_PATH) ?: $norm_uri));
        if (function_exists('apply_filters') && (bool) apply_filters('webcareproscan_sec_fetch_exempt_request', false, $ctx, $lower_uri)) {
            return null;
        }
        $method    = strtoupper($ctx->method);

        $sec_site = strtolower(trim(self::get_ctx_header($ctx, 'Sec-Fetch-Site')));
        $sec_mode = strtolower(trim(self::get_ctx_header($ctx, 'Sec-Fetch-Mode')));
        $sec_dest = strtolower(trim(self::get_ctx_header($ctx, 'Sec-Fetch-Dest')));
        $is_auth  = self::is_authenticated_visitor($ctx);

        // A. Cross-Site Authenticated Sensitive POST Guard (CSRF & Origin Consistency)
        if ($is_auth && $method === 'POST' && $sec_site === 'cross-site') {
            $is_sensitive_post = str_contains($lower_uri, '/wp-admin/')
                || str_contains($lower_uri, '/wp-json/wp/v2/')
                || str_contains($lower_uri, '/wp-json/webcare-pro-security/')
                || str_contains($lower_uri, '/wp-json/wc/v3/');

            $is_excluded_callback = str_contains($lower_uri, 'wp-login.php')
                || str_contains($lower_uri, '/wc-api/')
                || self::is_strict_payment_webhook_route($norm_uri)
                || CommerceSessionGuard::is_commerce_or_membership_request($norm_uri)
                || CommerceSessionGuard::is_form_submission_request($norm_uri);

            if ($is_sensitive_post && !$is_excluded_callback) {
                $header_nonce = trim(self::get_ctx_header($ctx, 'X-WP-Nonce'));
                $param_nonce  = trim((string) (
                    $ctx->formParams['_wpnonce']
                    ?? $ctx->queryParams['_wpnonce']
                    ?? $ctx->jsonParams['_wpnonce']
                    ?? $ctx->formParams['_ajax_nonce']
                    ?? $ctx->queryParams['_ajax_nonce']
                    ?? ''
                ));
                $candidate_nonce = $header_nonce !== '' ? $header_nonce : $param_nonce;

                $is_rest_target = str_contains($lower_uri, '/wp-json/')
                    || str_contains($lower_uri, 'rest_route=')
                    || (function_exists('wp_is_json_request') && wp_is_json_request());

                $has_valid_wp_nonce = false;
                if ($candidate_nonce !== '' && function_exists('wp_verify_nonce')) {
                    if ($is_rest_target) {
                        $has_valid_wp_nonce = (wp_verify_nonce($candidate_nonce, 'wp_rest') !== false);
                    } else {
                        $verified_rest = ($header_nonce !== '' && wp_verify_nonce($header_nonce, 'wp_rest') !== false);
                        $has_valid_wp_nonce = $verified_rest
                            || (function_exists('apply_filters') && (bool) apply_filters('webcareproscan_sec_fetch_verify_admin_nonce', false, $ctx, $candidate_nonce, $lower_uri));
                    }
                }

                $has_trusted_origin = self::is_same_or_allowed_origin($ctx);

                if (!$has_valid_wp_nonce && !$has_trusted_origin) {
                    return new WafVerdict(
                        'block',
                        'WAF-CROSS-SITE-POST-ANOMALY',
                        self::translatable_string('Cross-site POST request lacking a verified WordPress nonce or trusted Origin was rejected.'),
                        [
                            'category'       => 'Protocol Anomaly Defense',
                            'status_code'    => 403,
                            'sec_fetch_site' => $sec_site,
                            'sec_fetch_mode' => $sec_mode,
                        ]
                    );
                }
            }
        }

        // B. Missing Sec-Fetch-* on Claimed Modern HTTPS Browser UA (Soft Score + Corroborated PoW Only)
        $xfp = strtolower(trim(self::get_ctx_header($ctx, 'X-Forwarded-Proto')));
        $is_https = (!empty($ctx->server['HTTPS']) && strtolower((string) $ctx->server['HTTPS']) !== 'off')
            || (string) ($ctx->server['SERVER_PORT'] ?? '') === '443'
            || $xfp === 'https'
            || (function_exists('is_ssl') && is_ssl());

        if (!$is_https || $is_auth || $sec_site !== '' || $sec_mode !== '' || $sec_dest !== '') {
            return null;
        }

        // HTTP HEAD omits response bodies so a WebCrypto HTML solver cannot execute; CORS preflight OPTIONS omits Fetch Metadata.
        if (in_array($method, ['HEAD', 'OPTIONS'], true)) {
            return null;
        }

        // Unverified Cloudflare edge peer IPs belong to shared POPs where crawler IP matching and POP-bound PoW cookies cannot work.
        if ($client_ip !== '' && class_exists(ClientIpResolver::class) && ClientIpResolver::is_unverified_cloudflare_peer($client_ip)) {
            return null;
        }

        if (!self::is_modern_sec_fetch_browser_ua($ctx->userAgent)) {
            return null;
        }

        if (self::is_non_interactive_public_resource($norm_uri, $lower_uri, $method)) {
            return null;
        }

        if (
            class_exists(BotReconDefense::class)
            && $client_ip !== ''
            && (
                BotReconDefense::is_genuine_search_engine($client_ip, $ctx->userAgent, $ctx->uri, $method)
                || BotReconDefense::is_verified_ai_citation_bot($client_ip, $ctx->userAgent, $ctx->uri, $method)
                || BotReconDefense::is_pending_async_fcrdns_crawler($client_ip, $ctx->userAgent, $ctx->uri, $method)
                || (
                    class_exists(OfficialCrawlerRegistry::class)
                    && BotReconDefense::is_read_only_public_crawl($ctx->uri, $method)
                    && OfficialCrawlerRegistry::get_verified_crawler_identity($client_ip, $ctx->userAgent) !== null
                )
            )
        ) {
            return null;
        }

        $is_api_or_ajax = (function_exists('wp_is_json_request') && wp_is_json_request())
            || (defined('REST_REQUEST') && REST_REQUEST)
            || (function_exists('wp_doing_ajax') && wp_doing_ajax())
            || str_contains($lower_uri, '/wp-json/')
            || str_contains($lower_uri, 'rest_route=')
            || str_contains($lower_uri, 'wp-admin/admin-ajax.php')
            || str_contains($lower_uri, 'xmlrpc.php')
            || str_contains($lower_uri, 'wc-ajax=')
            || CommerceSessionGuard::is_commerce_or_membership_request($norm_uri)
            || CommerceSessionGuard::is_form_submission_request($norm_uri);

        if ($is_api_or_ajax) {
            return null;
        }

        $has_clearance = class_exists(BotReconDefense::class)
            && (BotReconDefense::has_valid_clearance_cookie($client_ip, $ctx->userAgent)
                || BotReconDefense::verify_and_clear_pow_header($client_ip, $ctx->userAgent));
        if ($has_clearance) {
            return null;
        }

        $current_score = 0.0;
        if ($client_ip !== '' && class_exists(ThreatScoreTracker::class)) {
            $current_score = ThreatScoreTracker::get_current_score($client_ip);
            $score_cooldown_key = 'webcareproscan_secfetch_scored_' . md5($client_ip);
            $already_scored = function_exists('get_transient') ? (bool) get_transient($score_cooldown_key) : false;
            if (!$already_scored) {
                ThreatScoreTracker::record_event($client_ip, 'header_anomaly', 8.0);
                if (function_exists('set_transient')) {
                    set_transient($score_cooldown_key, 1, 600);
                }
            }
        }

        $corroboration = 0;
        $accept_lang = trim(self::get_ctx_header($ctx, 'Accept-Language'));
        $accept      = trim(self::get_ctx_header($ctx, 'Accept'));
        $origin      = trim(self::get_ctx_header($ctx, 'Origin'));

        if ($accept_lang === '') {
            $corroboration++;
        }
        if ($accept === '' || $accept === '*/*') {
            $corroboration++;
        }
        if ($current_score >= 15.0) {
            $corroboration++;
        }
        if ($method === 'POST' && $origin === '' && trim($ctx->referer) === '') {
            $corroboration++;
        }

        if ($corroboration >= 2 || !empty($settings['waf_strict_sec_fetch_pow'])) {
            return WafVerdict::challenge(
                'WAF-SEC-FETCH-POW',
                self::translatable_string('Automated browser impersonation missing modern Fetch Metadata headers requires verification.'),
                [
                    'category'      => 'Protocol Anomaly Defense',
                    'status_code'   => 429,
                    'corroboration' => $corroboration,
                ]
            );
        }

        return null;
    }

    /**
     * Retrieve a request header from RequestContext using case-insensitive hyphen/underscore lookup.
     */
    private static function get_ctx_header(RequestContext $ctx, string $name): string {
        $lower = strtolower($name);
        if (isset($ctx->headers[$lower]) && is_string($ctx->headers[$lower])) {
            return $ctx->headers[$lower];
        }
        $underscored = str_replace('-', '_', $lower);
        if (isset($ctx->headers[$underscored]) && is_string($ctx->headers[$underscored])) {
            return $ctx->headers[$underscored];
        }
        $server_key = 'HTTP_' . strtoupper($underscored);
        if (isset($ctx->server[$server_key]) && is_string($ctx->server[$server_key])) {
            return $ctx->server[$server_key];
        }
        return '';
    }

    /**
     * Check whether the request Origin matches the local WordPress host or an explicitly allowlisted CORS origin.
     */
    private static function is_same_or_allowed_origin(RequestContext $ctx): bool {
        $origin = trim(self::get_ctx_header($ctx, 'Origin'));
        if ($origin === '' || $origin === 'null') {
            return false;
        }
        $origin_host = strtolower((string) (wp_parse_url($origin, PHP_URL_HOST) ?: ''));
        if ($origin_host === '') {
            return false;
        }

        $site_host = '';
        if (!empty($ctx->server['HTTP_HOST']) && is_string($ctx->server['HTTP_HOST'])) {
            $raw_host = explode(':', strtolower(trim($ctx->server['HTTP_HOST'])))[0];
            $site_host = $raw_host;
        } elseif (function_exists('home_url')) {
            $site_host = strtolower((string) (wp_parse_url((string) home_url(), PHP_URL_HOST) ?: ''));
        }

        if ($site_host !== '' && hash_equals($site_host, $origin_host)) {
            return true;
        }

        if (function_exists('apply_filters')) {
            $allowed = apply_filters('webcareproscan_allowed_cross_site_origins', [], $ctx);
            if (is_array($allowed)) {
                foreach ($allowed as $candidate) {
                    $cand_host = strtolower((string) (wp_parse_url((string) $candidate, PHP_URL_HOST) ?: $candidate));
                    if ($cand_host !== '' && hash_equals($cand_host, $origin_host)) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * Skip WebCrypto HTML PoW on machine-readable or non-interactive public endpoints (robots.txt,
     * favicons, XML/TXT sitemaps, RSS/Atom feeds, and oEmbed cards) that cannot execute browser JS.
     */
    private static function is_non_interactive_public_resource(string $norm_uri, string $lower_uri, string $method): bool {
        if ($method !== 'GET') {
            return false;
        }

        $path = strtolower((string) (wp_parse_url($norm_uri, PHP_URL_PATH) ?: $norm_uri));
        $path = '/' . ltrim($path, '/');

        if (in_array($path, [
            '/robots.txt',
            '/ads.txt',
            '/app-ads.txt',
            '/.well-known/security.txt',
            '/favicon.ico',
            '/favicon.png',
            '/sitemap.txt',
            '/sitemap.xml',
            '/sitemap_index.xml',
            '/wp-sitemap.xml',
        ], true)) {
            return true;
        }

        if (str_starts_with($path, '/apple-touch-icon')) {
            return true;
        }

        if (preg_match('#/(?:[a-z0-9_-]+-)?sitemap[a-z0-9_-]*\.xml$#', $path) === 1) {
            return true;
        }

        if (
            $path === '/feed'
            || str_ends_with($path, '/feed')
            || str_ends_with($path, '/feed/')
            || preg_match('/(?:^|[?&])feed=(?:rss2?|atom|rdf|comments-rss2)(?:&|$)/i', $lower_uri) === 1
        ) {
            return true;
        }

        if (str_ends_with($path, '/embed') || str_ends_with($path, '/embed/')) {
            return true;
        }

        return false;
    }

    /**
     * Match modern browser User-Agents expected to emit Fetch Metadata on HTTPS requests.
     * Excludes WebViews, privacy/OEM mobile browsers, iOS WebKit wrappers, and legacy Chrome/Firefox < 120.
     */
    private static function is_modern_sec_fetch_browser_ua(string $ua): bool {
        if ($ua === '' || preg_match('/\b(wv|FBAN|FBAV|Instagram|MicroMessenger|Electron|Line|HeadlessChrome|Ddg|DuckDuckGo|AlohaBrowser|UCBrowser|SamsungBrowser|MiuiBrowser|YaBrowser|baiduboxapp|Baidu|QQBrowser|VivoBrowser|OppoBrowser|HuaweiBrowser|Quark|CriOS|FxiOS|EdgiOS|OPiOS)\b/i', $ua)) {
            return false;
        }
        if (preg_match('/\b(?:Chrome|Edg)\/(?:1[2-9]\d|[2-9]\d{2})\./i', $ua)) {
            return true;
        }
        if (preg_match('/\bFirefox\/(?:1[2-9]\d|[2-9]\d{2})\./i', $ua)) {
            return true;
        }
        if (preg_match('/\bVersion\/(1[7-9]|[2-9]\d)\.\d+.*Safari\//i', $ua)) {
            return true;
        }
        return false;
    }
}
