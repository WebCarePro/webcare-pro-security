<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall;

use WebCareProScanner\Contracts\RequestContext;
use WebCareProScanner\Core\CanonicalRouteParser;
use WebCareProScanner\Firewall\CAF\ThreatScoreTracker;
use WebCareProScanner\Firewall\Core\ClientIpResolver;
use WebCareProScanner\Firewall\Core\CommerceSessionGuard;
use WebCareProScanner\System\AuditLogger;
use WebCareProScanner\System\SettingsManager;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * AdaptiveRateLimiter (CAF Phase 3)
 *
 * Sliding-Window Multi-Bucket Velocity Limiter & Smart Throttler.
 *
 * Mathematical Sliding Window Model:
 *   C_{eff} = C_{prev} * (1 - (t - t_{window_start}) / W) + C_{curr}
 *
 * Protects 5 isolated velocity boundaries:
 * 1. BUCKET_AUTH: /wp-login.php, xmlrpc.php, jwt-auth, wc-ajax=login (Strict limit: 5 / 300s)
 * 2. BUCKET_CHECKOUT: wc-ajax=checkout, /wp-json/wc/store/v1/checkout (Limit: 8 / 60s, JSON response)
 * 3. BUCKET_CART_AJAX: add_to_cart, update_order_review, get_refreshed_fragments (Limit: 30 / 60s, JSON response)
 * 4. BUCKET_REST_WRITE: POST/PUT/PATCH/DELETE on /wp-json/ (Limit: 30 / 60s)
 * 5. BUCKET_SEARCH_PROBE: ?s= and /wp-json/wp/v2/search (Limit: 25 / 60s)
 *
 * On throttle on checkout/cart boundaries, always emits valid WooCommerce-compatible JSON.
 *
 * Author: Mir Alamin (WebCare Pro)
 * Senior Linux SysAdmin & WordPress Security Engineer
 */
class AdaptiveRateLimiter {

    public const OPTION_SETTINGS      = 'webcareproscan_rate_limiter_settings';
    public const TRANSIENT_PREFIX     = 'webcareproscan_rl_';

    // Bucket Identifier Constants
    public const BUCKET_AUTH             = 'auth';
    public const BUCKET_CHECKOUT         = 'checkout';
    public const BUCKET_CART_AJAX        = 'cart_ajax';
    public const BUCKET_REST_WRITE       = 'rest_write';
    public const BUCKET_SEARCH_PROBE     = 'search_probe';
    public const BUCKET_GLOBAL           = 'global';
    public const BUCKET_AFFILIATE_REG    = 'affiliate_reg';
    public const BUCKET_AFFILIATE_PAYOUT = 'affiliate_payout';
    public const BUCKET_AFFILIATE_ENUM   = 'affiliate_enum';

    /**
     * Sensitive security and financial buckets that must fail closed under storage contention.
     *
     * @var array<int, string>
     */
    public const FAIL_CLOSED_BUCKETS = [
        self::BUCKET_AUTH,
        self::BUCKET_AFFILIATE_REG,
        self::BUCKET_AFFILIATE_PAYOUT,
    ];

    /**
     * Optional test hook to simulate rate-limit storage contention cleanly in PHPUnit.
     */
    public static bool $simulate_storage_contention_in_tests = false;

    /** @var bool Deterministic short-write test hook for locked shard writer */
    public static bool $simulate_short_write_in_tests = false;

    /** @var bool Deterministic flush-failure test hook for locked shard writer */
    public static bool $simulate_flush_failure_in_tests = false;

    /** @var bool Deterministic rename-failure test hook for locked shard writer */
    public static bool $simulate_rename_failure_in_tests = false;

    /** @var string|null Deterministic per-bucket storage failure test hook */
    public static ?string $simulate_storage_failure_bucket_in_tests = null;

    /** @var string|null Deterministic per-bucket commit failure test hook */
    public static ?string $simulate_commit_failure_bucket_in_tests = null;

    /** @var int|null Deterministic timestamp override (strictly guarded to WEBCAREPROSCAN_TESTING) */
    public static ?int $test_now_override = null;

    // Bucket Default Thresholds
    public const LIMIT_AUTH           = 5;   // 5 hits per 300s (5 min)
    public const WINDOW_AUTH          = 300;
    public const LIMIT_CHECKOUT       = 8;   // 8 hits per 60s
    public const WINDOW_CHECKOUT      = 60;
    public const LIMIT_CART_AJAX      = 30;  // 30 hits per 60s
    public const WINDOW_CART_AJAX     = 60;
    public const LIMIT_REST_WRITE     = 30;  // 30 mutations per 60s
    public const WINDOW_REST_WRITE    = 60;
    public const LIMIT_SEARCH_PROBE   = 25;  // 25 queries per 60s
    public const WINDOW_SEARCH_PROBE  = 60;
    public const LIMIT_GLOBAL         = 300; // 300 hits per 60s
    public const WINDOW_GLOBAL        = 60;

    /**
     * Get rate limiter settings.
     *
     * @return array
     */
    public static function get_settings(): array {
        $defaults = [
            'enabled'                => true,
            'limit_auth'             => self::LIMIT_AUTH,
            'window_auth'            => self::WINDOW_AUTH,
            'limit_checkout'         => self::LIMIT_CHECKOUT,
            'window_checkout'        => self::WINDOW_CHECKOUT,
            'limit_cart_ajax'        => self::LIMIT_CART_AJAX,
            'window_cart_ajax'       => self::WINDOW_CART_AJAX,
            'limit_rest_write'       => self::LIMIT_REST_WRITE,
            'window_rest_write'      => self::WINDOW_REST_WRITE,
            'limit_search_probe'     => self::LIMIT_SEARCH_PROBE,
            'window_search_probe'    => self::WINDOW_SEARCH_PROBE,
            'limit_global'           => self::LIMIT_GLOBAL,
            'window_global'          => self::WINDOW_GLOBAL,
            'retry_after_seconds'    => 30,
            'escalate_to_ban'        => false,
            'enable_auto_escalation' => false,
        ];

        $stored = get_option(self::OPTION_SETTINGS, []);
        return array_merge($defaults, is_array($stored) ? $stored : []);
    }

    /**
     * Update rate limiter settings.
     *
     * @param array $new_settings
     * @return array
     */
    public static function update_settings(array $new_settings): array {
        $current = self::get_settings();

        $updated = [
            'enabled'                => isset($new_settings['enabled']) ? !empty($new_settings['enabled']) : !empty($current['enabled']),
            'limit_auth'             => max(2, min(50, intval($new_settings['limit_auth'] ?? $current['limit_auth']))),
            'window_auth'            => max(60, min(1800, intval($new_settings['window_auth'] ?? $current['window_auth']))),
            'limit_checkout'         => max(3, min(60, intval($new_settings['limit_checkout'] ?? $current['limit_checkout']))),
            'window_checkout'        => max(30, min(300, intval($new_settings['window_checkout'] ?? $current['window_checkout']))),
            'limit_cart_ajax'        => max(10, min(200, intval($new_settings['limit_cart_ajax'] ?? $current['limit_cart_ajax']))),
            'window_cart_ajax'       => max(30, min(300, intval($new_settings['window_cart_ajax'] ?? $current['window_cart_ajax']))),
            'limit_rest_write'       => max(10, min(200, intval($new_settings['limit_rest_write'] ?? $current['limit_rest_write']))),
            'window_rest_write'      => max(30, min(300, intval($new_settings['window_rest_write'] ?? $current['window_rest_write']))),
            'limit_search_probe'     => max(5, min(100, intval($new_settings['limit_search_probe'] ?? ($new_settings['limit_search'] ?? $current['limit_search_probe'])))),
            'window_search_probe'    => max(30, min(300, intval($new_settings['window_search_probe'] ?? ($new_settings['window_search'] ?? $current['window_search_probe'])))),
            'limit_global'           => max(50, min(2000, intval($new_settings['limit_global'] ?? $current['limit_global']))),
            'window_global'          => max(30, min(300, intval($new_settings['window_global'] ?? $current['window_global']))),
            'retry_after_seconds'    => max(5, min(300, intval($new_settings['retry_after_seconds'] ?? $current['retry_after_seconds']))),
            'escalate_to_ban'        => false,
            'enable_auto_escalation' => false,
        ];

        update_option(self::OPTION_SETTINGS, $updated, false);

        $diff = SettingsManager::compute_settings_diff($current, $updated);
        if (!empty($diff) && class_exists('\WebCareProScanner\System\WebCareActivityLogger')) {
            \WebCareProScanner\System\WebCareActivityLogger::notice(
                'rate_limiter_settings_updated',
                'firewall',
                [
                    'changed_count' => count($diff),
                    'description'   => sprintf('Adaptive Rate Limiting multi-bucket thresholds updated (%d parameter(s)).', count($diff)),
                    'module'        => 'rate_limiter',
                    'diff'          => $diff,
                ]
            );
        }

        return $updated;
    }

    /**
     * Check velocity budget using Sliding-Window Counter for an explicit bucket and IP.
     *
     * Atomic concurrency implementation:
     * 1. APCu: uses atomic `apcu_inc` with `apcu_add` window initialization.
     * 2. Persistent Object Cache (Redis/Memcached): uses atomic `wp_cache_incr` with `wp_cache_add`.
     * 3. Single-transaction file lock: atomic single `flock(LOCK_EX)` across read->decode->increment->write->unlock.
     *
     * Formula:
     *   C_{eff} = C_{prev} * (1 - (now - window_start) / window) + C_{curr}
     *
     * @param string $bucket Name of velocity bucket ('auth', 'checkout', 'cart_ajax', 'rest_write', 'search_probe', 'global')
     * @param string $ip Client IP
     * @param int $limit Maximum allowed requests in window
     * @param int $window Window duration in seconds
     * @param string $identity_key Optional multi-dimensional identity key (e.g. session token, username hash) for NAT fairness
     * @return array ['allowed' => bool, 'remaining' => int, 'retry_after' => int, 'current' => float, 'limit' => int, 'window' => int]
     */
    public static function check_bucket_velocity(string $bucket, string $ip, int $limit, int $window, string $identity_key = ''): array {
        // Retain the peer in composite keys. A shared address by itself cannot identify a visitor.
        if ($identity_key === '' && ClientIpResolver::is_shared_proxy_peer($ip)) {
            return [
                'allowed'               => true,
                'remaining'             => $limit,
                'retry_after'           => 0,
                'current'               => 0,
                'limit'                 => $limit,
                'window'                => $window,
                'unverified_cf_skipped' => true,
            ];
        }
        $ip_hash = substr(md5($ip), 0, 16);
        $identity_suffix = $identity_key !== '' ? ('_' . substr(md5($identity_key), 0, 12)) : '';
        $base_key = self::TRANSIENT_PREFIX . $bucket . '_' . $ip_hash . $identity_suffix;
        $now = time();

        $current_window_idx = (int) floor($now / $window);
        $window_start = $current_window_idx * $window;
        $elapsed_in_window = max(0, $now - $window_start);

        $curr_key = $base_key . '_w' . $current_window_idx;
        $prev_key = $base_key . '_w' . ($current_window_idx - 1);
        $ttl = $window * 2;

        $simulated_contention = self::$simulate_storage_contention_in_tests
            && defined('WEBCAREPROSCAN_TESTING')
            && WEBCAREPROSCAN_TESTING;

        $is_apcu = !$simulated_contention && function_exists('apcu_inc') && function_exists('apcu_add') && ini_get('apc.enabled') && (php_sapi_name() !== 'cli' || ini_get('apc.enable_cli'));

        $counts = null;

        if ($is_apcu) {
            // Atomic APCu counter with retry
            apcu_add($curr_key, 0, $ttl);
            $inc_success = false;
            $curr_count = apcu_inc($curr_key, 1, $inc_success);
            if (!$inc_success || $curr_count === false) {
                // If increment failed, retry atomic apcu_add(..., 1) or second apcu_inc
                if (apcu_add($curr_key, 1, $ttl)) {
                    $curr_count = 1;
                } else {
                    $curr_count = apcu_inc($curr_key, 1, $inc_success);
                    if (!$inc_success || $curr_count === false) {
                        $curr_count = null; // Degrade to file transaction rather than non-atomic read-modify-write
                    }
                }
            }

            if ($curr_count !== null) {
                $prev_raw = apcu_fetch($prev_key);
                $prev_count = ($prev_raw !== false && is_numeric($prev_raw)) ? (int) $prev_raw : 0;
                $counts = ['curr' => (int) $curr_count, 'prev' => $prev_count];
            }
        } elseif (!$simulated_contention && wp_using_ext_object_cache()) {
            // Atomic persistent object cache (Redis/Memcached) with retry
            wp_cache_add($curr_key, 0, 'webcareproscan_rl', $ttl);
            $curr_count = wp_cache_incr($curr_key, 1, 'webcareproscan_rl');
            if ($curr_count === false) {
                if (wp_cache_add($curr_key, 1, 'webcareproscan_rl', $ttl)) {
                    $curr_count = 1;
                } else {
                    $curr_count = wp_cache_incr($curr_key, 1, 'webcareproscan_rl');
                    if ($curr_count === false) {
                        $curr_count = null; // Degrade to file transaction rather than non-atomic read-modify-write
                    }
                }
            }

            if ($curr_count !== null) {
                $prev_raw = wp_cache_get($prev_key, 'webcareproscan_rl');
                $prev_count = ($prev_raw !== false && is_numeric($prev_raw)) ? (int) $prev_raw : 0;
                $counts = ['curr' => (int) $curr_count, 'prev' => $prev_count];
            }
        }

        // If in-memory atomic backend was not configured or failed to atomically increment, use atomic file transaction
        if ($counts === null && !$simulated_contention) {
            $counts = self::file_atomic_window_increment($base_key, $current_window_idx, $ttl);
        }

        if ($counts !== null) {
            $curr_count = $counts['curr'];
            $prev_count = $counts['prev'];
        } else {
            // Controlled fail-safe policy under storage contention (P1/P2)
            // Never silently downgrade to a non-atomic transient counter.
            if (class_exists('\\WebCareProScanner\\System\\WebCareActivityLogger')) {
                \WebCareProScanner\System\WebCareActivityLogger::warning('rate_limit_lock_contention', 'firewall', [
                    'bucket'      => $bucket,
                    'ip'          => $ip,
                    'description' => sprintf('Rate limit lock contention on bucket %s for IP %s; applied fail-safe policy.', $bucket, $ip),
                ]);
            }

            // Sensitive auth, affiliate registration, and payout buckets fail closed (429) under contention
            if (in_array($bucket, self::FAIL_CLOSED_BUCKETS, true)) {
                return [
                    'allowed'     => false,
                    'remaining'   => 0,
                    'retry_after' => max(5, $window - $elapsed_in_window),
                    'current'     => $limit + 1,
                    'limit'       => $limit,
                    'window'      => $window,
                ];
            }

            // Ordinary shopper/public traffic: allow-with-degraded-log
            return [
                'allowed'     => true,
                'remaining'   => 1,
                'retry_after' => 0,
                'current'     => 1,
                'limit'       => $limit,
                'window'      => $window,
            ];
        }

        // Sliding window effective count: C_{prev} * (1 - elapsed/W) + C_{curr}
        $prev_weight = max(0.0, 1.0 - ($elapsed_in_window / (float) $window));
        $effective_count = round(($prev_count * $prev_weight) + $curr_count, 2);

        $allowed = ($effective_count <= (float) $limit);
        $remaining = max(0, (int) floor($limit - $effective_count));
        $retry_after = $allowed ? 0 : max(5, $window - $elapsed_in_window);

        return [
            'allowed'     => $allowed,
            'remaining'   => $remaining,
            'retry_after' => $retry_after,
            'current'     => (int) ceil($effective_count),
            'limit'       => $limit,
            'window'      => $window,
        ];
    }

    /**
     * Normalize a raw URI for rate limiting by stripping control characters and
     * running up to 3 passes of rawurldecode() until stable.
     *
     * @param string $raw_uri
     * @return string
     */
    public static function normalize_rate_limit_uri(string $raw_uri): string {
        $decoded_uri = str_replace(["\0", "\r", "\n"], '', $raw_uri);
        for ($i = 0; $i < 3; $i++) {
            $prev = $decoded_uri;
            $decoded_uri = rawurldecode($decoded_uri);
            $decoded_uri = str_replace(["\0", "\r", "\n"], '', $decoded_uri);
            if ($decoded_uri === $prev) {
                break;
            }
        }
        return $decoded_uri;
    }

    /**
     * Determine whether the rate limit response should be JSON/WooCommerce or plain text.
     *
     * @param string $raw_uri
     * @param string $bucket
     * @return bool
     */
    public static function is_json_or_commerce_response(string $raw_uri, string $bucket): bool {
        $decoded_uri = self::normalize_rate_limit_uri($raw_uri);
        $rest_route = CanonicalRouteParser::resolve_rest_route(['REQUEST_URI' => $raw_uri]);
        return (function_exists('wp_is_json_request') && wp_is_json_request()) ||
            str_contains($decoded_uri, '/wp-json/') ||
            $rest_route !== '' ||
            str_contains($decoded_uri, 'wc-ajax=') ||
            $bucket === self::BUCKET_CHECKOUT ||
            $bucket === self::BUCKET_CART_AJAX;
    }

    /**
     * Match interactive customer login, registration, and password-recovery portal routes.
     */
    public static function is_account_portal_path(string $decoded_uri, string $action = ''): bool {
        $clean_path = strtolower((string) (wp_parse_url($decoded_uri, PHP_URL_PATH) ?: $decoded_uri));
        if (preg_match('#/(?:my-account|member-account|membership-account|membership-login|register-membership|user-profile|my-profile|client-portal|lost-password|forgot-password)(?:/|$)#i', $clean_path) === 1) {
            return true;
        }
        return in_array(strtolower(trim($action)), ['lostpassword', 'retrievepassword', 'rp', 'resetpass', 'register'], true);
    }

    /**
     * Deterministically classify a request into an isolated rate-limit bucket.
     *
     * @param string $raw_uri Raw URI string.
     * @param string $method HTTP request method.
     * @param string $post_action POST action parameter.
     * @param string $search_query Search query parameter.
     * @param bool   $skip_auth_bucket Skip BUCKET_AUTH (e.g. verified Jetpack XML-RPC or passive wp-login status GET).
     * @param bool   $is_authenticated_visitor Whether visitor holds an authenticated WordPress cookie/user session.
     * @return string One of self::BUCKET_* constants.
     */
    public static function classify_bucket(
        string $raw_uri,
        string $method = 'GET',
        string $post_action = '',
        string $search_query = '',
        bool $skip_auth_bucket = false,
        bool $is_authenticated_visitor = false
    ): string {
        $decoded_uri = self::normalize_rate_limit_uri($raw_uri);
        $rest_route = strtolower(CanonicalRouteParser::resolve_rest_route(['REQUEST_URI' => $raw_uri]));
        $method_upper = strtoupper($method);

        if (!$skip_auth_bucket) {
            $is_portal_login_post = ($method_upper === 'POST')
                && self::is_account_portal_path($decoded_uri, $post_action)
                && !$is_authenticated_visitor
                && (!function_exists('is_user_logged_in') || !is_user_logged_in());

            if (
                str_contains($decoded_uri, 'wp-login.php') ||
                str_contains($decoded_uri, 'xmlrpc.php') ||
                str_contains($decoded_uri, 'wc-ajax=login') ||
                ($rest_route !== '' && str_starts_with($rest_route, '/jwt-auth/')) ||
                $is_portal_login_post
            ) {
                return self::BUCKET_AUTH;
            }
        }

        if (
            str_contains($decoded_uri, 'wc-ajax=checkout') ||
            ($rest_route !== '' && (str_starts_with($rest_route, '/wc/store/v1/checkout') || str_starts_with($rest_route, '/wc/v3/orders'))) ||
            in_array($post_action, ['woocommerce_checkout'], true)
        ) {
            return self::BUCKET_CHECKOUT;
        }

        if (
            str_contains($decoded_uri, 'wc-ajax=') ||
            str_contains($decoded_uri, 'add_to_cart') ||
            str_contains($decoded_uri, 'update_order_review') ||
            str_contains($decoded_uri, 'get_refreshed_fragments') ||
            ($rest_route !== '' && str_starts_with($rest_route, '/wc/store/v1/cart')) ||
            in_array($post_action, ['woocommerce_add_to_cart', 'woocommerce_update_order_review', 'woocommerce_json_search_products', 'aws_action', 'dgwt_wcas_ajax_search', 'jet_ajax_search'], true)
        ) {
            return self::BUCKET_CART_AJAX;
        }

        if (
            trim($search_query) !== '' ||
            ($rest_route !== '' && str_starts_with($rest_route, '/wp/v2/search'))
        ) {
            return self::BUCKET_SEARCH_PROBE;
        }

        if (
            ($rest_route !== '' || str_contains($decoded_uri, '/wp-json/')) &&
            in_array($method_upper, ['POST', 'PUT', 'PATCH', 'DELETE'], true)
        ) {
            return self::BUCKET_REST_WRITE;
        }

        return self::BUCKET_GLOBAL;
    }

    /**
     * Resolve a hardened multi-dimensional NAT identity key using strictly verified session identifiers.
     * Forged or unverified `wp_woocommerce_session_*` cookies are rejected and return `''`.
     */
    public static function resolve_rate_limit_identity_key(string $bucket, RequestContext $ctx): string {
        if ($bucket === self::BUCKET_AUTH) {
            $raw_log = $ctx->formParams['log'] ?? $ctx->formParams['username'] ?? null;
            if ($raw_log === null) {
                // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Passive authentication velocity bucketing
                if (isset($_POST['log']) && is_scalar($_POST['log'])) {
                    // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Passive authentication velocity bucketing
                    $raw_log = sanitize_user(wp_unslash((string) $_POST['log']));
                // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Passive authentication velocity bucketing
                } elseif (isset($_POST['username']) && is_scalar($_POST['username'])) {
                    // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Passive authentication velocity bucketing
                    $raw_log = sanitize_user(wp_unslash((string) $_POST['username']));
                }
            }
            $submitted_user = is_string($raw_log) ? $raw_log : (is_scalar($raw_log) ? (string) $raw_log : '');
            if ($submitted_user !== '') {
                return 'u:' . strtolower(trim(sanitize_user(wp_unslash($submitted_user))));
            }
            return '';
        }

        if ($bucket === self::BUCKET_CHECKOUT || $bucket === self::BUCKET_CART_AJAX) {
            $verified_shopper_id = class_exists(CommerceSessionGuard::class)
                ? CommerceSessionGuard::get_verified_shopper_identity_key()
                : '';
            if ($verified_shopper_id !== '') {
                return 'wc:' . $verified_shopper_id;
            }
            return '';
        }

        if ($bucket === self::BUCKET_SEARCH_PROBE) {
            if (ClientIpResolver::is_shared_proxy_peer($ctx->ip)) {
                $shopper = CommerceSessionGuard::get_verified_shopper_identity_key();
                return $shopper === '' ? '' : 'wc:' . $shopper;
            }
            $phpsessid = isset($ctx->cookies['PHPSESSID'])
                ? sanitize_text_field((string) $ctx->cookies['PHPSESSID'])
                : (isset($_COOKIE['PHPSESSID']) ? sanitize_text_field(wp_unslash((string) $_COOKIE['PHPSESSID'])) : '');
            $wc_cart = isset($ctx->cookies['woocommerce_cart_hash'])
                ? sanitize_text_field((string) $ctx->cookies['woocommerce_cart_hash'])
                : (isset($_COOKIE['woocommerce_cart_hash']) ? sanitize_text_field(wp_unslash((string) $_COOKIE['woocommerce_cart_hash'])) : '');
            $user_agent = $ctx->userAgent !== ''
                ? $ctx->userAgent
                : (isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash((string) $_SERVER['HTTP_USER_AGENT'])) : '');
            $sess_token = $phpsessid !== '' ? $phpsessid : ($wc_cart !== '' ? $wc_cart : $user_agent);
            if ($sess_token !== '') {
                return 's:' . substr((string) $sess_token, 0, 64);
            }
            return '';
        }

        if ($bucket === self::BUCKET_REST_WRITE) {
            $user_id = function_exists('get_current_user_id') ? (int) get_current_user_id() : 0;
            if ($user_id <= 0 && ClientIpResolver::is_shared_proxy_peer($ctx->ip)) {
                return '';
            }
            $rest_route = CanonicalRouteParser::resolve_rest_route(['REQUEST_URI' => $ctx->uri]);
            $route_path = $rest_route !== '' ? $rest_route : explode('?', self::normalize_rate_limit_uri($ctx->uri))[0];
            return 'rest:' . $user_id . ':' . substr($route_path, 0, 48);
        }

        return '';
    }

    /**
     * Unified request velocity evaluation used across RequestPipeline evaluators and standalone rate-limit checks.
     *
     * @param RequestContext       $ctx
     * @param array<string, mixed> $options Optional flags (`skip_auth_bucket`, `is_authenticated_visitor`).
     * @return array{allowed: bool, bucket: string, limit: int, window: int, current: int, retry_after: int, identity_key: string, exempt: bool}
     */
    public static function evaluate_request_for_pipeline(RequestContext $ctx, array $options = []): array {
        $settings = self::get_settings();
        if (empty($settings['enabled'])) {
            return ['allowed' => true, 'bucket' => self::BUCKET_GLOBAL, 'limit' => 0, 'window' => 0, 'current' => 0, 'retry_after' => 0, 'identity_key' => '', 'exempt' => true];
        }

        // Exempt logged-in administrators, store managers, editor/builders, and WP 7.2 authenticated /wp-admin/ prefetch GETs
        if (class_exists('\\WebCareProScanner\\Firewall\\FirewallEngine')) {
            if (
                FirewallEngine::is_authenticated_administrator()
                || FirewallEngine::is_authenticated_editor_or_builder()
                || FirewallEngine::is_authenticated_admin_prefetch($ctx)
            ) {
                return ['allowed' => true, 'bucket' => self::BUCKET_GLOBAL, 'limit' => 0, 'window' => 0, 'current' => 0, 'retry_after' => 0, 'identity_key' => '', 'exempt' => true];
            }
        }
        if (function_exists('current_user_can') && (current_user_can('manage_options') || current_user_can('manage_woocommerce'))) {
            return ['allowed' => true, 'bucket' => self::BUCKET_GLOBAL, 'limit' => 0, 'window' => 0, 'current' => 0, 'retry_after' => 0, 'identity_key' => '', 'exempt' => true];
        }

        $client_ip = $ctx->ip;
        if ($client_ip === '' || (in_array($client_ip, ['127.0.0.1', '::1'], true) && !ClientIpResolver::is_shared_proxy_peer($client_ip))) {
            return ['allowed' => true, 'bucket' => self::BUCKET_GLOBAL, 'limit' => 0, 'window' => 0, 'current' => 0, 'retry_after' => 0, 'identity_key' => '', 'exempt' => true];
        }

        $raw_uri = $ctx->uri !== '' ? $ctx->uri : '/';
        $method = $ctx->method !== '' ? strtoupper($ctx->method) : 'GET';

        $post_action = '';
        if (isset($ctx->formParams['action']) && is_scalar($ctx->formParams['action'])) {
            $post_action = sanitize_text_field(wp_unslash((string) $ctx->formParams['action']));
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Passive packet classification
        } elseif (isset($_POST['action']) && is_scalar($_POST['action'])) {
            // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Passive packet classification
            $post_action = sanitize_text_field(wp_unslash((string) $_POST['action']));
        }

        $search_query = '';
        if (isset($ctx->queryParams['s']) && is_scalar($ctx->queryParams['s'])) {
            $search_query = sanitize_text_field(wp_unslash((string) $ctx->queryParams['s']));
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Passive packet classification
        } elseif (isset($_GET['s']) && is_scalar($_GET['s'])) {
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Passive packet classification
            $search_query = sanitize_text_field(wp_unslash((string) $_GET['s']));
        }

        $bucket = self::classify_bucket(
            $raw_uri,
            $method,
            $post_action,
            $search_query,
            !empty($options['skip_auth_bucket']),
            !empty($options['is_authenticated_visitor'])
        );

        $limit  = (int) ($settings['limit_global'] ?? self::LIMIT_GLOBAL);
        $window = (int) ($settings['window_global'] ?? self::WINDOW_GLOBAL);

        if ($bucket === self::BUCKET_AUTH) {
            $limit  = (int) ($settings['limit_auth'] ?? self::LIMIT_AUTH);
            $window = (int) ($settings['window_auth'] ?? self::WINDOW_AUTH);
        } elseif ($bucket === self::BUCKET_CHECKOUT) {
            $limit  = (int) ($settings['limit_checkout'] ?? self::LIMIT_CHECKOUT);
            $window = (int) ($settings['window_checkout'] ?? self::WINDOW_CHECKOUT);
        } elseif ($bucket === self::BUCKET_CART_AJAX) {
            $limit  = (int) ($settings['limit_cart_ajax'] ?? self::LIMIT_CART_AJAX);
            $window = (int) ($settings['window_cart_ajax'] ?? self::WINDOW_CART_AJAX);
        } elseif ($bucket === self::BUCKET_SEARCH_PROBE) {
            $limit  = (int) ($settings['limit_search_probe'] ?? self::LIMIT_SEARCH_PROBE);
            $window = (int) ($settings['window_search_probe'] ?? self::WINDOW_SEARCH_PROBE);
        } elseif ($bucket === self::BUCKET_REST_WRITE) {
            $limit  = (int) ($settings['limit_rest_write'] ?? self::LIMIT_REST_WRITE);
            $window = (int) ($settings['window_rest_write'] ?? self::WINDOW_REST_WRITE);
        }

        $identity_key = self::resolve_rate_limit_identity_key($bucket, $ctx);

        // Customer-Safe Shopper Headroom Policy: Verified shoppers receive 50% headroom buffer on commerce interaction buckets
        if (
            class_exists(CommerceSessionGuard::class)
            && CommerceSessionGuard::has_active_shopper_session()
        ) {
            if ($bucket === self::BUCKET_CART_AJAX || $bucket === self::BUCKET_SEARCH_PROBE || $bucket === self::BUCKET_CHECKOUT) {
                $limit = (int) ceil($limit * 1.5);
            }
        }

        $shared_peer = class_exists(ClientIpResolver::class) && ClientIpResolver::is_shared_proxy_peer($client_ip);
        $is_customer_bucket = \WebCareProScanner\Firewall\Core\AutomaticBanPolicy::is_customer_site()
            && in_array($bucket, [self::BUCKET_AUTH, self::BUCKET_CHECKOUT, self::BUCKET_CART_AJAX], true);
        if (($shared_peer || $is_customer_bucket) && $identity_key === '') {
            return ['allowed' => true, 'bucket' => $bucket, 'limit' => $limit, 'window' => $window, 'current' => 0, 'retry_after' => 0, 'identity_key' => '', 'exempt' => true];
        }

        // Temporary 15-minute customer unblock exempts operational non-auth rate-limit buckets cleanly
        if (!$shared_peer && $bucket !== self::BUCKET_AUTH && function_exists('get_transient') && get_transient('webcareproscan_temp_allow_' . md5($client_ip))) {
            return ['allowed' => true, 'bucket' => $bucket, 'limit' => $limit, 'window' => $window, 'current' => 0, 'retry_after' => 0, 'identity_key' => $identity_key, 'exempt' => true];
        }

        $result = self::check_bucket_velocity($bucket, $client_ip, $limit, $window, $identity_key);
        if ($result['allowed'] && $identity_key !== '' && !$shared_peer && !$is_customer_bucket) {
            $ip_multiplier = ($bucket === self::BUCKET_AUTH) ? 4 : 5;
            $ip_ceiling    = $limit * $ip_multiplier;
            $ip_result     = self::check_bucket_velocity($bucket, $client_ip, $ip_ceiling, $window, '');
            if (!$ip_result['allowed']) {
                $result = $ip_result;
                $limit  = $ip_ceiling;
            }
        }

        // Dual-Axis IPv6 Aggregate Protection (/128 individual + /64 prefix budget against SLAAC rotation)
        if (!$shared_peer && !$is_customer_bucket && $result['allowed'] && str_contains($client_ip, ':') && class_exists(ClientIpResolver::class)) {
            $v6_bucket = ClientIpResolver::get_bucket_ip($client_ip);
            if ($v6_bucket !== '' && $v6_bucket !== $client_ip) {
                $v6_subnet_limit  = max($limit * 4, 24);
                $v6_subnet_result = self::check_bucket_velocity($bucket, $v6_bucket, $v6_subnet_limit, $window, '');
                if (!$v6_subnet_result['allowed']) {
                    $result = $v6_subnet_result;
                    $limit  = $v6_subnet_limit;
                }
            }
        }

        return [
            'allowed'      => !empty($result['allowed']),
            'bucket'       => $bucket,
            'limit'        => $limit,
            'window'       => $window,
            'current'      => (int) ($result['current'] ?? 0),
            'retry_after'  => (int) ($result['retry_after'] ?? ($settings['retry_after_seconds'] ?? 30)),
            'identity_key' => $identity_key,
            'exempt'       => false,
        ];
    }

    /**
     * Evaluate incoming request against context-aware 5-bucket velocity limiters.
     *
     * @param string $client_ip
     * @return bool True if permitted, false if throttled/blocked.
     */
    public static function check_request(string $client_ip): bool {
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- WAF route canonicalization retains raw URI prior to decode
        $raw_uri = isset($_SERVER['REQUEST_URI']) ? (string) wp_unslash($_SERVER['REQUEST_URI']) : '/';
        $method  = isset($_SERVER['REQUEST_METHOD']) ? strtoupper(sanitize_key(wp_unslash($_SERVER['REQUEST_METHOD']))) : 'GET';
        $ctx     = new RequestContext(ip: $client_ip, method: $method, uri: $raw_uri);
        $eval    = self::evaluate_request_for_pipeline($ctx);

        if ($eval['allowed']) {
            return true;
        }

        $settings    = self::get_settings();
        $bucket      = $eval['bucket'];
        $count       = $eval['current'];
        $limit       = $eval['limit'];
        $retry_after = (int) ($settings['retry_after_seconds'] ?? ($eval['retry_after'] ?: 30));

        // Record in differential threat score engine with category-specific tags & 60s cooldown deduplication
        if (class_exists('\\WebCareProScanner\\Firewall\\CAF\\ThreatScoreTracker')) {
            $event_tag = match ($bucket) {
                self::BUCKET_AUTH         => 'auth_velocity',
                self::BUCKET_CHECKOUT     => 'checkout_velocity',
                self::BUCKET_CART_AJAX    => 'commerce_velocity',
                self::BUCKET_SEARCH_PROBE => 'search_velocity',
                default                   => 'global_velocity',
            };
            $threat_weight = ($bucket === self::BUCKET_AUTH) ? 10.0 : 3.0;

            // Per-IP + per-bucket escalation cooldown (max 1 threat score increment per 60s, atomic)
            $cooldown_key = 'webcareproscan_rl_ts_cd_' . md5($client_ip . '_' . $bucket);
            if (self::atomic_cooldown_set($cooldown_key, 60)) {
                ThreatScoreTracker::record_event($client_ip, $event_tag, $threat_weight);
            }
        }

        // Record throttle telemetry
        self::record_throttle_incident($client_ip, $bucket, $count, $limit);

        // Notify if behavioral rate limit exceeded notification is active (debounced per IP)
        $rl_notif_lock = md5($client_ip . '_' . $bucket);
        if (!\WebCareProScanner\Firewall\Core\FastLocalStore::get('rl_notif', $rl_notif_lock)) {
            \WebCareProScanner\Firewall\Core\FastLocalStore::set('rl_notif', $rl_notif_lock, 1, 900); // 15-minute debounce per IP and bucket
            if (class_exists('\\WebCareProScanner\\Notifications\\NotificationDispatcher')) {
                \WebCareProScanner\Notifications\NotificationDispatcher::trigger('behavioral_rate_limit_exceeded', [
                    'severity' => 'high',
                    /* translators: 1: client IP, 2: rate limit bucket name, 3: request count, 4: limit */
                    'message'  => sprintf(__('Client IP %1$s exceeded the velocity threshold for %2$s (%3$d requests against limit of %4$d).', 'webcare-pro-security'), $client_ip, strtoupper($bucket), $count, $limit),
                    'details'  => [
                        'Offending IP'    => $client_ip,
                        'Boundary Bucket' => strtoupper($bucket),
                        'Request Count'   => $count,
                        'Window Limit'    => $limit,
                        'Retry-After'     => $retry_after . 's',
                    ],
                ]);
            }
        }

        status_header(429);
        header('Retry-After: ' . $retry_after);
        header('X-WebCare-Rate-Limit-Bucket: ' . rawurlencode($bucket));
        header('X-WebCare-Rate-Limit-Limit: ' . (int) $limit);
        header('X-WebCare-Rate-Limit-Current: ' . (int) $count);

        // Special handling for E-Commerce / Checkout: Return structured JSON to prevent UI corruption
        $is_wc_or_json = self::is_json_or_commerce_response($raw_uri, $bucket);

        if ($is_wc_or_json) {
            header('Content-Type: application/json; charset=utf-8');
            echo wp_json_encode([
                'result'      => 'failure',
                'status'      => 429,
                'error'       => 'too_many_requests',
                /* translators: %1$s: velocity bucket name, %2$d: retry after seconds */
                'message'     => sprintf(__('Too many %1$s requests. Please wait %2$d seconds before retrying.', 'webcare-pro-security'), esc_html($bucket), $retry_after),
                /* translators: %d: retry after seconds */
                'messages'    => sprintf('<ul class="woocommerce-error"><li>%s</li></ul>', esc_html(sprintf(__('Too many requests. Please wait %d seconds before retrying.', 'webcare-pro-security'), $retry_after))),
                'retry_after' => $retry_after,
                'bucket'      => $bucket,
            ]);
        } else {
            header('Content-Type: text/plain; charset=utf-8');
            echo esc_html(sprintf('HTTP 429 Too Many Requests: Rate limit exceeded on %s boundary. Please wait %d seconds before retrying.', $bucket, $retry_after));
        }
        exit;
    }

    /**
     * Record a throttling incident.
     */
    private static function record_throttle_incident(string $ip, string $bucket, int $count, int $limit): void {
        $stats = \WebCareProScanner\Firewall\Core\FastLocalStore::get('rl_stats', 'day', null);
        if (!is_array($stats)) {
            $stats = ['total_throttled' => 0, 'by_bucket' => []];
        }
        $stats['total_throttled']++;
        $stats['by_bucket'][$bucket] = ($stats['by_bucket'][$bucket] ?? 0) + 1;
        \WebCareProScanner\Firewall\Core\FastLocalStore::set('rl_stats', 'day', $stats, 86400);
    }

    /**
     * Get aggregate rate limiting telemetry.
     *
     * @return array
     */
    public static function get_telemetry(): array {
        $stats = \WebCareProScanner\Firewall\Core\FastLocalStore::get('rl_stats', 'day', null);
        if (!is_array($stats)) {
            $stats = ['total_throttled' => 0, 'by_bucket' => []];
        }

        $distributed = class_exists('\\WebCareProScanner\\Firewall\\DistributedVelocityShield')
            ? DistributedVelocityShield::get_telemetry()
            : [];

        return [
            'settings'                 => self::get_settings(),
            'total_throttled'          => $stats['total_throttled'] ?? 0,
            'total_throttled_requests' => $stats['total_throttled'] ?? 0,
            'active_tracked_ips'       => count($stats['by_bucket'] ?? []),
            'distributed_shield'       => $distributed,
            'by_bucket'                => $stats['by_bucket'] ?? [
                self::BUCKET_AUTH         => 0,
                self::BUCKET_CHECKOUT     => 0,
                self::BUCKET_CART_AJAX    => 0,
                self::BUCKET_REST_WRITE   => 0,
                self::BUCKET_SEARCH_PROBE => 0,
                self::BUCKET_GLOBAL       => 0,
            ],
        ];
    }


    /**
     * Get storage directory for file-backed rate limiting.
     *
     * @return string
     */
    private static function get_rate_limit_storage_dir(): string {
        return \WebCareProScanner\Firewall\Core\WafVaultManager::require_private_subdir('rate-limits') ?? '';
    }

    /**
     * Ensure rate-limit storage directory exists and is secured.
     *
     * @return bool
     */
    private static function ensure_storage_dir(): bool {
        $dir = self::get_rate_limit_storage_dir();
        if (empty($dir)) {
            return false;
        }
        if (!is_dir($dir)) {
            // phpcs:ignore WordPress.WP.AlternativeFileSystem.mkdir_mkdir
            wp_mkdir_p($dir);
        }
        if (!is_dir($dir) || !wp_is_writable($dir)) {
            return false;
        }

        $htaccess = $dir . '/.htaccess';
        if (!file_exists($htaccess)) {
            $content = "# WebCare Pro Security - Protect Rate Limiting State\nOptions -Indexes\n<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n";
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
            @file_put_contents($htaccess, $content);
        }
        $index = $dir . '/index.html';
        if (!file_exists($index)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
            @file_put_contents($index, "<!-- Directory listing disabled. -->");
        }
        return true;
    }

    /**
     * Execute a crash-atomic single-transaction JSON shard update via persistent sidecar lock +
     * same-directory temp file + complete write verification + fflush() + checked chmod + rename().
     *
     * @param string $base_key
     * @param callable(array<string, mixed>, int): array{store: array<string, mixed>, result: mixed, write?: bool} $mutator
     * @param string $shard_prefix Namespace shard file prefix ('rl', 'claim', or 'ticket').
     * @return mixed|null Returns mutator result or null on I/O, corruption, or lock contention failure.
     */
    private static function with_locked_shard(string $base_key, callable $mutator, string $shard_prefix = 'rl'): mixed {
        if (self::$simulate_storage_contention_in_tests && defined('WEBCAREPROSCAN_TESTING') && WEBCAREPROSCAN_TESTING) {
            return null;
        }
        if (!self::ensure_storage_dir()) {
            return null;
        }

        $safe_prefix = match ($shard_prefix) {
            'claim'  => 'claim',
            'ticket' => 'ticket',
            default  => 'rl',
        };
        $dir       = self::get_rate_limit_storage_dir();
        $shard     = substr(md5($base_key), 0, 2);
        $file      = $dir . "/{$safe_prefix}_{$shard}.json";
        $lock_file = $file . '.lock';

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $lock_fp = @fopen($lock_file, 'c+');
        if (!$lock_fp) {
            return null;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($lock_file, 0600);

        // Bounded blocking wait (up to 50ms) on persistent lock inode
        $locked = false;
        for ($i = 0; $i < 5; $i++) {
            if (@flock($lock_fp, LOCK_EX | LOCK_NB)) {
                $locked = true;
                break;
            }
            usleep(10000); // 10ms
        }

        if (!$locked) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($lock_fp);
            return null;
        }

        try {
            $store = [];
            if (is_file($file)) {
                if (!is_readable($file)) {
                    return null;
                }
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
                $raw = @file_get_contents($file);
                if (!is_string($raw) || $raw === '') {
                    return null;
                }
                $parsed = json_decode($raw, true);
                if (json_last_error() !== JSON_ERROR_NONE || !is_array($parsed)) {
                    return null;
                }
                $store = $parsed;
            }

            $now = time();
            foreach ($store as $k => $v) {
                if (!is_array($v) || (int) ($v['exp'] ?? 0) <= $now) {
                    unset($store[$k]);
                }
            }

            $outcome       = $mutator($store, $now);
            $updated_store = $outcome['store'];
            $result        = $outcome['result'];
            $should_write  = !array_key_exists('write', $outcome) || !empty($outcome['write']);

            if (!$should_write) {
                return $result;
            }

            $encoded_json = json_encode($updated_store);
            if (!is_string($encoded_json)) {
                return null;
            }

            $payload      = $encoded_json;
            $expected_len = strlen($payload);
            $tmp_file     = $file . '.tmp.' . bin2hex(random_bytes(6));

            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
            $tmp_fp = @fopen($tmp_file, 'wb');
            if (!$tmp_fp) {
                return null;
            }

            $is_testing    = defined('WEBCAREPROSCAN_TESTING') && WEBCAREPROSCAN_TESTING;
            $write_target  = ($is_testing && self::$simulate_short_write_in_tests)
                ? substr($payload, 0, max(1, $expected_len - 5))
                : $payload;
            $target_len    = strlen($write_target);
            $total_written = 0;
            $write_ok      = true;

            while ($total_written < $target_len) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
                $chunk = @fwrite($tmp_fp, substr($write_target, $total_written));
                if (!is_int($chunk) || $chunk <= 0) {
                    $write_ok = false;
                    break;
                }
                $total_written += $chunk;
            }

            if (!$write_ok || $total_written !== $expected_len) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                @fclose($tmp_fp);
                if (function_exists('wp_delete_file')) {
                    wp_delete_file($tmp_file);
                } else {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
                    @unlink($tmp_file);
                }
                return null;
            }

            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fflush
            $flushed = ($is_testing && self::$simulate_flush_failure_in_tests) ? false : @fflush($tmp_fp);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            $closed  = @fclose($tmp_fp);
            if (!$flushed || !$closed) {
                if (function_exists('wp_delete_file')) {
                    wp_delete_file($tmp_file);
                } else {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
                    @unlink($tmp_file);
                }
                return null;
            }

            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            if (!@chmod($tmp_file, 0600)) {
                if (function_exists('wp_delete_file')) {
                    wp_delete_file($tmp_file);
                } else {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
                    @unlink($tmp_file);
                }
                return null;
            }

            // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename
            $renamed = ($is_testing && self::$simulate_rename_failure_in_tests) ? false : @rename($tmp_file, $file);
            if (!$renamed) {
                if (function_exists('wp_delete_file')) {
                    wp_delete_file($tmp_file);
                } else {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
                    @unlink($tmp_file);
                }
                return null;
            }

            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            if (!@chmod($file, 0600)) {
                return null;
            }

            return $result;
        } finally {
            @flock($lock_fp, LOCK_UN);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($lock_fp);
        }
    }

    /**
     * Atomically record a bounded set of distinct keys inside a rolling TTL window under flock(LOCK_EX).
     *
     * @param string $bucket Bucket name.
     * @param string $ip Client IP.
     * @param array<int, string> $hashes Distinct candidate hashes from current request.
     * @param int $window_sec Rolling window TTL in seconds.
     * @param int $cap Hard cap on stored identifiers per IP.
     * @return array{count: int, exp: int}|null Null on lock/storage contention.
     */
    public static function record_distinct_keys_atomic(string $bucket, string $ip, array $hashes, int $window_sec, int $cap): ?array {
        $base_key = self::TRANSIENT_PREFIX . 'set_' . $bucket . '_' . substr(md5($ip), 0, 16);
        $clean_hashes = [];
        foreach ($hashes as $h) {
            $h_str = trim((string) $h);
            if ($h_str !== '') {
                $clean_hashes[$h_str] = true;
            }
        }
        if (empty($clean_hashes)) {
            return ['count' => 0, 'exp' => time() + $window_sec];
        }

        $res = self::with_locked_shard(
            $base_key,
            static function (array $store, int $now) use ($base_key, $clean_hashes, $window_sec, $cap): array {
                $entry = $store[$base_key]['data'] ?? null;
                $seen = [];
                $exp = $now + $window_sec;

                if (is_array($entry) && ($entry['exp'] ?? 0) > $now && is_array($entry['seen'] ?? null)) {
                    $seen = $entry['seen'];
                    $exp = (int) $entry['exp'];
                }

                foreach (array_keys($clean_hashes) as $h_str) {
                    if (!isset($seen[$h_str]) && count($seen) < $cap) {
                        $seen[$h_str] = $now;
                    }
                }

                $store[$base_key] = [
                    'data' => [
                        'seen' => $seen,
                        'exp'  => $exp,
                    ],
                    'exp' => $exp,
                ];

                return [
                    'store'  => $store,
                    'result' => [
                        'count' => count($seen),
                        'exp'   => $exp,
                    ],
                ];
            }
        );

        return is_array($res) ? $res : null;
    }

    /**
     * Atomically increment sliding-window counter in a single-transaction file lock.
     *
     * Holds ONE exclusive lock across fread -> decode -> increment -> rewind -> ftruncate -> fwrite -> fflush -> unlock.
     *
     * @param string $base_key
     * @param int $current_window_idx
     * @param int $ttl
     * @return array{curr: int, prev: int}|null
     */
    public static function file_atomic_window_increment(string $base_key, int $current_window_idx, int $ttl): ?array {
        $res = self::with_locked_shard(
            $base_key,
            static function (array $store, int $now) use ($base_key, $current_window_idx, $ttl): array {
                $existing = $store[$base_key]['data'] ?? null;
                $prev_count = 0;
                $curr_count = 1;

                if (is_array($existing) && ($existing['window_idx'] ?? 0) === $current_window_idx) {
                    $prev_count = (int) ($existing['prev'] ?? 0);
                    $curr_count = (int) ($existing['curr'] ?? 0) + 1;
                } elseif (is_array($existing) && ($existing['window_idx'] ?? 0) === ($current_window_idx - 1)) {
                    $prev_count = (int) ($existing['curr'] ?? 0);
                    $curr_count = 1;
                }

                $store[$base_key] = [
                    'data' => [
                        'window_idx' => $current_window_idx,
                        'prev'       => $prev_count,
                        'curr'       => $curr_count,
                    ],
                    'exp'  => $now + $ttl,
                ];

                return [
                    'store'  => $store,
                    'result' => [
                        'curr' => $curr_count,
                        'prev' => $prev_count,
                    ],
                ];
            }
        );

        return is_array($res) ? $res : null;
    }

    /**
     * Atomically increment an expiring integer counter inside an exclusive flock(LOCK_EX) shard.
     * Returns null when storage/locking fails so security callers can fail closed cleanly.
     */
    public static function increment_counter_atomic(
        string $bucket,
        string $key,
        int $ttl_seconds,
        int $step = 1,
        int $seed_floor = 0
    ): ?int {
        if (self::is_test_bucket_unavailable($bucket)) {
            return null;
        }
        $base_key = self::TRANSIENT_PREFIX . 'cnt_' . sanitize_key($bucket) . '_' . substr(hash('sha256', $key), 0, 24);
        $ttl      = max(30, $ttl_seconds);

        $res = self::with_locked_shard(
            $base_key,
            static function (array $store, int $now) use ($base_key, $ttl, $step, $seed_floor): array {
                $existing = $store[$base_key]['data'] ?? null;
                $current  = 0;
                if (is_array($existing) && ($store[$base_key]['exp'] ?? 0) > $now) {
                    $current = (int) ($existing['count'] ?? 0);
                }
                if ($seed_floor > $current) {
                    $current = $seed_floor;
                }
                $next = max(0, $current + $step);

                $store[$base_key] = [
                    'data' => ['count' => $next],
                    'exp'  => $now + $ttl,
                ];

                return [
                    'store'  => $store,
                    'result' => $next,
                    'write'  => true,
                ];
            }
        );

        return is_int($res) ? $res : null;
    }

    /**
     * Read current value of an atomic expiring counter (null on lock/storage unavailability).
     */
    public static function get_counter_atomic(string $bucket, string $key): ?int {
        if (self::is_test_bucket_unavailable($bucket)) {
            return null;
        }
        $base_key = self::TRANSIENT_PREFIX . 'cnt_' . sanitize_key($bucket) . '_' . substr(hash('sha256', $key), 0, 24);
        $res = self::with_locked_shard(
            $base_key,
            static function (array $store, int $now) use ($base_key): array {
                $existing = $store[$base_key]['data'] ?? null;
                $val      = 0;
                if (is_array($existing) && ($store[$base_key]['exp'] ?? 0) > $now) {
                    $val = (int) ($existing['count'] ?? 0);
                }
                return [
                    'store'  => $store,
                    'result' => $val,
                    'write'  => false,
                ];
            }
        );

        return is_int($res) ? $res : null;
    }

    /**
     * Atomically record an event timestamp into a true rolling sliding window under flock(LOCK_EX),
     * pruning entries older than ($now - $window_seconds), and return the active event count.
     *
     * Prevents epoch-boundary double bursts (e.g. N events before :15:00 + N events after :15:00).
     *
     * @param string   $bucket         Isolated counter bucket name.
     * @param string   $key            Entity/scope key.
     * @param int      $window_seconds Rolling window duration in seconds (minimum 30s).
     * @param int      $cap            Maximum retained event timestamps per key.
     * @param int|null $now_override   Deterministic timestamp override (strictly honored only in WEBCAREPROSCAN_TESTING).
     * @param bool $counter_window Use the clearable counter key and count events in (now - window, now].
     * @return int|null Active event count within the rolling window, or null on lock/storage unavailability.
     */
    public static function record_sliding_window_event_atomic(
        string $bucket,
        string $key,
        int $window_seconds,
        int $cap = 64,
        ?int $now_override = null,
        bool $counter_window = false
    ): ?int {
        if (self::is_test_bucket_unavailable($bucket)) {
            return null;
        }

        $base_key = self::TRANSIENT_PREFIX . ($counter_window ? 'cnt_' : 'swin_') . sanitize_key($bucket) . '_' . substr(hash('sha256', $key), 0, 24);
        $window   = max(30, $window_seconds);
        $max_cap  = max(16, $cap);
        $testing  = defined('WEBCAREPROSCAN_TESTING') && WEBCAREPROSCAN_TESTING;
        $override = ($testing && ($now_override !== null || self::$test_now_override !== null))
            ? ($now_override ?? self::$test_now_override)
            : null;

        $res = self::with_locked_shard(
            $base_key,
            static function (array $store, int $now) use ($base_key, $window, $max_cap, $override, $counter_window): array {
                $effective_now = $override ?? $now;
                // Catalog timestamps use integer seconds. Exclude events exactly one window old.
                $cutoff        = $effective_now - $window + (int) $counter_window;
                $existing      = $store[$base_key]['data']['events'] ?? [];
                $events        = [];

                if (is_array($existing)) {
                    foreach ($existing as $ts) {
                        if (is_numeric($ts)) {
                            $ts_int = (int) $ts;
                            if ($ts_int >= $cutoff && $ts_int <= ($effective_now + 60)) {
                                $events[] = $ts_int;
                            }
                        }
                    }
                }

                $events[] = $effective_now;
                if (count($events) > $max_cap) {
                    $events = array_slice($events, -$max_cap);
                }

                $store[$base_key] = [
                    'data' => $counter_window ? ['events' => $events, 'count' => count($events)] : ['events' => $events],
                    'exp'  => max($now, $effective_now) + $window,
                ];

                return [
                    'store'  => $store,
                    'result' => count($events),
                    'write'  => true,
                ];
            }
        );

        return is_int($res) ? $res : null;
    }

    /**
     * Remove an atomic expiring counter cleanly.
     */
    public static function delete_counter_atomic(string $bucket, string $key): bool {
        $base_key = self::TRANSIENT_PREFIX . 'cnt_' . sanitize_key($bucket) . '_' . substr(hash('sha256', $key), 0, 24);
        $res = self::with_locked_shard(
            $base_key,
            static function (array $store, int $now) use ($base_key): array {
                if (!isset($store[$base_key])) {
                    return ['store' => $store, 'result' => true, 'write' => false];
                }
                unset($store[$base_key]);
                return ['store' => $store, 'result' => true, 'write' => true];
            }
        );
        return $res === true;
    }

    /**
     * Atomically record a member hash into a rolling sliding-window set under flock(LOCK_EX),
     * pruning expired members and incrementing total event count in a single lock acquisition.
     *
     * @return array{members_count: int, total_hits: int, already_logged: bool}|null
     */
    public static function record_sliding_member_atomic(
        string $bucket,
        string $key,
        string $member_hash,
        int $window_seconds,
        int $cap = 64
    ): ?array {
        if (self::is_test_bucket_unavailable($bucket)) {
            return null;
        }
        $base_key = self::TRANSIENT_PREFIX . 'set_' . sanitize_key($bucket) . '_' . substr(hash('sha256', $key), 0, 24);
        $window   = max(60, $window_seconds);

        $res = self::with_locked_shard(
            $base_key,
            static function (array $store, int $now) use ($base_key, $member_hash, $window, $cap): array {
                $cutoff   = $now - $window;
                $existing = $store[$base_key]['data'] ?? null;
                $members  = [];
                $hits     = 0;
                $logged   = false;

                if (is_array($existing) && ($existing['window_start'] ?? 0) >= $cutoff) {
                    $hits   = (int) ($existing['hits'] ?? 0);
                    $logged = !empty($existing['logged']);
                    foreach ((array) ($existing['members'] ?? []) as $mh => $ts) {
                        if (is_string($mh) && is_numeric($ts) && (int) $ts >= $cutoff) {
                            $members[$mh] = (int) $ts;
                        }
                    }
                }

                if ($member_hash !== '') {
                    $members[$member_hash] = $now;
                }
                if ($cap > 0 && count($members) > $cap) {
                    asort($members);
                    $members = array_slice($members, -$cap, $cap, true);
                }
                $hits++;

                $store[$base_key] = [
                    'data' => [
                        'window_start' => is_array($existing) && ($existing['window_start'] ?? 0) >= $cutoff ? (int) $existing['window_start'] : $now,
                        'members'      => $members,
                        'hits'         => $hits,
                        'logged'       => $logged,
                    ],
                    'exp' => $now + $window,
                ];

                return [
                    'store'  => $store,
                    'result' => [
                        'members_count'  => count($members),
                        'total_hits'     => $hits,
                        'already_logged' => $logged,
                    ],
                    'write'  => true,
                ];
            }
        );

        return is_array($res) ? $res : null;
    }

    /**
     * Atomically mark a sliding-member bucket as logged within its current window (deduplicating incident alerts).
     */
    public static function mark_sliding_bucket_logged_atomic(string $bucket, string $key, int $window_seconds): bool {
        $base_key = self::TRANSIENT_PREFIX . 'set_' . sanitize_key($bucket) . '_' . substr(hash('sha256', $key), 0, 24);
        $window   = max(60, $window_seconds);

        $res = self::with_locked_shard(
            $base_key,
            static function (array $store, int $now) use ($base_key, $window): array {
                $existing = $store[$base_key]['data'] ?? null;
                if (!is_array($existing)) {
                    return ['store' => $store, 'result' => false, 'write' => false];
                }
                if (!empty($existing['logged'])) {
                    return ['store' => $store, 'result' => false, 'write' => false];
                }
                $existing['logged'] = true;
                $store[$base_key] = [
                    'data' => $existing,
                    'exp'  => $now + $window,
                ];
                return ['store' => $store, 'result' => true, 'write' => true];
            }
        );
        return $res === true;
    }

    /**
     * Build deterministic storage key inside isolated `claim_*` shards.
     */
    private static function claim_base_key(string $bucket, string $key): string {
        return self::TRANSIENT_PREFIX . 'once_' . $bucket . '_' . substr(hash('sha256', $key), 0, 24);
    }

    /**
     * Build deterministic storage key inside isolated `ticket_*` shards.
     */
    private static function ticket_base_key(string $bucket, string $key): string {
        return self::TRANSIENT_PREFIX . 'tkt_' . $bucket . '_' . substr(hash('sha256', $key), 0, 24);
    }

    /**
     * Check whether a deterministic PHPUnit hook injects a storage failure for the specified bucket.
     */
    private static function is_test_bucket_unavailable(string $bucket, bool $is_commit = false): bool {
        if (!defined('WEBCAREPROSCAN_TESTING') || !WEBCAREPROSCAN_TESTING) {
            return false;
        }
        $target = $is_commit
            ? self::$simulate_commit_failure_bucket_in_tests
            : self::$simulate_storage_failure_bucket_in_tests;
        return $target !== null && $target === $bucket;
    }

    /**
     * Build deterministic storage key inside isolated `tx_*` transaction coordinator shards.
     */
    private static function tx_base_key(string $tx_id): string {
        return self::TRANSIENT_PREFIX . 'tx_' . substr(hash('sha256', $tx_id), 0, 24);
    }

    /**
     * Single durable transaction commit point stored atomically in an isolated `tx_*` shard.
     * Any abrupt process crash before this record is persisted leaves all participants recoverable;
     * any crash after this record is persisted reconciles all participants consistently as committed.
     */
    public static function commit_transaction_atomic(
        string $tx_id,
        int $ttl_seconds,
        string $bucket = 'affwp_conv_tx',
        int $cap = 2048
    ): bool {
        if ($tx_id === '' || self::is_test_bucket_unavailable($bucket, true)) {
            return false;
        }

        $base_key = self::tx_base_key($tx_id);
        $ttl = max(60, $ttl_seconds);

        $res = self::with_locked_shard(
            $base_key,
            static function (array $store, int $now) use ($base_key, $ttl, $cap): array {
                if (!isset($store[$base_key]) && $cap > 0 && count($store) >= $cap) {
                    return [
                        'store'  => $store,
                        'result' => false,
                        'write'  => false,
                    ];
                }

                $store[$base_key] = [
                    'committed' => true,
                    'exp'       => $now + $ttl,
                ];

                return [
                    'store'  => $store,
                    'result' => true,
                    'write'  => true,
                ];
            },
            'tx'
        );

        return $res === true;
    }

    /**
     * Remove a transaction commit record either during clean in-process rollback (before return)
     * or after all participant shards have durably materialized their committed state.
     */
    public static function delete_transaction_atomic(string $tx_id): bool {
        if ($tx_id === '') {
            return false;
        }

        $base_key = self::tx_base_key($tx_id);

        $res = self::with_locked_shard(
            $base_key,
            static function (array $store, int $now) use ($base_key): array {
                if (!isset($store[$base_key])) {
                    return [
                        'store'  => $store,
                        'result' => true,
                        'write'  => false,
                    ];
                }

                unset($store[$base_key]);

                return [
                    'store'  => $store,
                    'result' => true,
                    'write'  => true,
                ];
            },
            'tx'
        );

        return $res === true;
    }

    /**
     * Check whether a conversion transaction reached the durable commit point.
     *
     * @return bool|null True if durably committed, false if absent/uncommitted, null if shard unreadable.
     */
    public static function is_transaction_committed(string $tx_id): ?bool {
        if ($tx_id === '') {
            return false;
        }
        if (self::is_test_bucket_unavailable('affwp_conv_tx')) {
            return null;
        }

        $base_key = self::tx_base_key($tx_id);

        $res = self::with_locked_shard(
            $base_key,
            static function (array $store, int $now) use ($base_key): array {
                $entry = $store[$base_key] ?? null;
                $committed = is_array($entry)
                    && !empty($entry['committed'])
                    && (int) ($entry['exp'] ?? 0) > $now;

                return [
                    'store'  => $store,
                    'result' => $committed,
                    'write'  => false,
                ];
            },
            'tx'
        );

        return is_bool($res) ? $res : null;
    }

    /**
     * Reconcile a claim entry whose lease expired by querying the durable transaction coordinator.
     *
     * @param array<string, mixed> $store
     * @return string 'none'|'committed'|'promoted'|'reclaimed'|'unavailable'
     */
    private static function reconcile_claim_entry(array &$store, string $key, int $now): string {
        $entry = $store[$key] ?? null;
        if (!is_array($entry) || (int) ($entry['exp'] ?? 0) <= $now) {
            return 'none';
        }

        if (($entry['state'] ?? 'committed') !== 'pending') {
            return 'committed';
        }

        if ((int) ($entry['lease_exp'] ?? 0) > $now) {
            return 'committed';
        }

        $tx_status = self::is_transaction_committed((string) ($entry['tx_id'] ?? ''));
        if ($tx_status === null) {
            return 'unavailable';
        }

        if ($tx_status === true) {
            $store[$key]['state'] = 'committed';
            unset($store[$key]['lease_exp']);
            return 'promoted';
        }

        unset($store[$key]);
        return 'reclaimed';
    }

    /**
     * Reconcile expired pending entries across an entire claim shard before capacity rejection.
     *
     * @param array<string, mixed> $store
     * @return array{ok: bool, dirty: bool}
     */
    private static function reconcile_claim_shard_pending(array &$store, int $now): array {
        $dirty = false;
        foreach (array_keys($store) as $k) {
            $status = self::reconcile_claim_entry($store, (string) $k, $now);
            if ($status === 'unavailable') {
                return ['ok' => false, 'dirty' => $dirty];
            }
            if ($status === 'promoted' || $status === 'reclaimed') {
                $dirty = true;
            }
        }
        return ['ok' => true, 'dirty' => $dirty];
    }

    /**
     * Shared atomic claim writer for committed single-use reservations (`claim`) and pending leases (`reserve`).
     *
     * @return array{claimed: bool, reason: string}
     */
    private static function write_claim_or_reserve(
        string $bucket,
        string $key,
        string $state,
        ?string $tx_id,
        int $ttl_seconds,
        int $lease_seconds,
        int $cap
    ): array {
        if (self::is_test_bucket_unavailable($bucket)) {
            return ['claimed' => false, 'reason' => 'storage_unavailable'];
        }
        if ($state === 'pending' && ($tx_id === null || $tx_id === '')) {
            return ['claimed' => false, 'reason' => 'storage_unavailable'];
        }

        $base_key  = self::claim_base_key($bucket, $key);
        $ttl       = max(60, $ttl_seconds);
        $lease_ttl = max(5, $lease_seconds);

        $res = self::with_locked_shard(
            $base_key,
            static function (array $store, int $now) use ($base_key, $state, $tx_id, $ttl, $lease_ttl, $cap): array {
                $status = self::reconcile_claim_entry($store, $base_key, $now);
                $dirty  = ($status === 'promoted' || $status === 'reclaimed');

                if ($status === 'unavailable') {
                    return [
                        'store'  => $store,
                        'result' => ['claimed' => false, 'reason' => 'storage_unavailable'],
                        'write'  => false,
                    ];
                }

                if ($status === 'committed' || $status === 'promoted') {
                    return [
                        'store'  => $store,
                        'result' => ['claimed' => false, 'reason' => 'already_claimed'],
                        'write'  => $dirty,
                    ];
                }

                if ($cap > 0 && count($store) >= $cap) {
                    $sweep = self::reconcile_claim_shard_pending($store, $now);
                    $dirty = $dirty || $sweep['dirty'];
                    if (!$sweep['ok']) {
                        return [
                            'store'  => $store,
                            'result' => ['claimed' => false, 'reason' => 'storage_unavailable'],
                            'write'  => $dirty,
                        ];
                    }
                    if (count($store) >= $cap) {
                        return [
                            'store'  => $store,
                            'result' => ['claimed' => false, 'reason' => 'capacity_exhausted'],
                            'write'  => $dirty,
                        ];
                    }
                }

                if ($state === 'pending') {
                    $store[$base_key] = [
                        'data'      => 1,
                        'state'     => 'pending',
                        'tx_id'     => $tx_id,
                        'lease_exp' => $now + $lease_ttl,
                        'exp'       => $now + $ttl,
                    ];
                    $reason = 'reserved';
                } else {
                    $store[$base_key] = [
                        'data'  => 1,
                        'state' => 'committed',
                        'exp'   => $now + $ttl,
                    ];
                    $reason = 'claimed';
                }

                return [
                    'store'  => $store,
                    'result' => ['claimed' => true, 'reason' => $reason],
                    'write'  => true,
                ];
            },
            'claim'
        );

        return is_array($res) ? $res : ['claimed' => false, 'reason' => 'storage_unavailable'];
    }

    /**
     * Atomically verify and claim a single-use token inside an isolated exclusive flock(LOCK_EX) claim shard.
     * NEVER evicts unexpired active claims: when saturated at $cap, rejects cleanly with 'capacity_exhausted'
     * and preserves all existing active claims. Fails closed under lock or storage contention.
     *
     * @param string $bucket Namespace bucket.
     * @param string $key Raw identifier/hash to reserve exclusively.
     * @param int $ttl_seconds Reservation lifetime in seconds.
     * @param int $cap Maximum active unexpired claims retained per isolated 1/256 claim shard.
     * @return array{claimed: bool, reason: string}
     */
    public static function claim_single_use_key_atomic(string $bucket, string $key, int $ttl_seconds, int $cap = 2048): array {
        return self::write_claim_or_reserve($bucket, $key, 'committed', null, $ttl_seconds, 15, $cap);
    }

    /**
     * Phase-1 recoverable reservation of a single-use claim owned by $tx_id.
     * If the process crashes before commit_transaction_atomic($tx_id), the expired pending lease
     * recovers automatically without burning the key.
     *
     * @return array{claimed: bool, reason: string}
     */
    public static function reserve_single_use_key_atomic(
        string $bucket,
        string $key,
        string $tx_id,
        int $ttl_seconds,
        int $lease_seconds = 15,
        int $cap = 2048
    ): array {
        return self::write_claim_or_reserve($bucket, $key, 'pending', $tx_id, $ttl_seconds, $lease_seconds, $cap);
    }

    /**
     * Phase-2 commit: promote an active $tx_id reservation to permanent single-use committed state.
     */
    public static function commit_single_use_key_atomic(string $bucket, string $key, string $tx_id, int $ttl_seconds): bool {
        if ($tx_id === '' || self::is_test_bucket_unavailable($bucket, true)) {
            return false;
        }

        $base_key = self::claim_base_key($bucket, $key);
        $ttl = max(60, $ttl_seconds);

        $res = self::with_locked_shard(
            $base_key,
            static function (array $store, int $now) use ($base_key, $tx_id, $ttl): array {
                $entry = $store[$base_key] ?? null;
                if (
                    !is_array($entry)
                    || (int) ($entry['exp'] ?? 0) <= $now
                    || !is_string($entry['tx_id'] ?? null)
                    || !hash_equals($entry['tx_id'], $tx_id)
                ) {
                    return [
                        'store'  => $store,
                        'result' => false,
                        'write'  => false,
                    ];
                }

                $store[$base_key] = [
                    'data'  => 1,
                    'state' => 'committed',
                    'tx_id' => $tx_id,
                    'exp'   => $now + $ttl,
                ];

                return [
                    'store'  => $store,
                    'result' => true,
                    'write'  => true,
                ];
            },
            'claim'
        );

        return $res === true;
    }

    /**
     * Roll back a single-use reservation owned strictly by $tx_id (never touches another transaction's claim).
     */
    public static function release_single_use_key_atomic(string $bucket, string $key, string $tx_id): bool {
        if ($tx_id === '') {
            return false;
        }

        $base_key = self::claim_base_key($bucket, $key);

        $res = self::with_locked_shard(
            $base_key,
            static function (array $store, int $now) use ($base_key, $tx_id): array {
                $entry = $store[$base_key] ?? null;
                if (
                    !is_array($entry)
                    || !is_string($entry['tx_id'] ?? null)
                    || !hash_equals($entry['tx_id'], $tx_id)
                ) {
                    return [
                        'store'  => $store,
                        'result' => false,
                        'write'  => false,
                    ];
                }

                unset($store[$base_key]);

                return [
                    'store'  => $store,
                    'result' => true,
                    'write'  => true,
                ];
            },
            'claim'
        );

        return $res === true;
    }

    /**
     * Reconcile a leased ticket entry whose lease expired by querying the durable transaction coordinator.
     *
     * @param array<string, mixed> $store
     * @return string 'none'|'ready'|'in_flight'|'consumed'|'reclaimed'|'unavailable'
     */
    private static function reconcile_ticket_entry(array &$store, string $key, int $now): string {
        $entry = $store[$key] ?? null;
        if (!is_array($entry) || (int) ($entry['exp'] ?? 0) <= $now || !is_array($entry['data'] ?? null)) {
            if (isset($store[$key])) {
                unset($store[$key]);
                return 'consumed';
            }
            return 'none';
        }

        if (empty($entry['lease_tx']) || !is_string($entry['lease_tx'])) {
            return 'ready';
        }

        if ((int) ($entry['lease_exp'] ?? 0) > $now) {
            return 'in_flight';
        }

        $tx_status = self::is_transaction_committed($entry['lease_tx']);
        if ($tx_status === null) {
            return 'unavailable';
        }

        if ($tx_status === true) {
            unset($store[$key]);
            return 'consumed';
        }

        unset($store[$key]['lease_tx'], $store[$key]['lease_exp']);
        return 'reclaimed';
    }

    /**
     * Atomically store a short-lived server-issued authorization ticket inside an isolated ticket shard.
     * Never evicts active unexpired tickets on saturation.
     *
     * @param array<string, mixed> $payload
     */
    public static function store_atomic_ticket(string $bucket, string $key, array $payload, int $ttl_seconds, int $cap = 2048, bool $only_if_absent = false): bool {
        if (self::is_test_bucket_unavailable($bucket)) {
            return false;
        }

        $base_key = self::ticket_base_key($bucket, $key);
        $ttl = max(60, $ttl_seconds);

        $res = self::with_locked_shard(
            $base_key,
            static function (array $store, int $now) use ($base_key, $payload, $ttl, $cap, $only_if_absent): array {
                if ($only_if_absent && isset($store[$base_key])) {
                    $status = self::reconcile_ticket_entry($store, $base_key, $now);
                    if ($status === 'ready' || $status === 'reclaimed' || $status === 'in_flight') {
                        return [
                            'store'  => $store,
                            'result' => false,
                            'write'  => false,
                        ];
                    }
                }
                $dirty = false;
                if (!isset($store[$base_key]) && $cap > 0 && count($store) >= $cap) {
                    foreach (array_keys($store) as $k) {
                        $status = self::reconcile_ticket_entry($store, (string) $k, $now);
                        if ($status === 'consumed' || $status === 'reclaimed') {
                            $dirty = true;
                        } elseif ($status === 'unavailable') {
                            return [
                                'store'  => $store,
                                'result' => false,
                                'write'  => $dirty,
                            ];
                        }
                    }
                    if (count($store) >= $cap) {
                        return [
                            'store'  => $store,
                            'result' => false,
                            'write'  => $dirty,
                        ];
                    }
                }

                $store[$base_key] = [
                    'data' => $payload,
                    'exp'  => $now + $ttl,
                ];

                return [
                    'store'  => $store,
                    'result' => true,
                    'write'  => true,
                ];
            },
            'ticket'
        );

        return $res === true;
    }

    /**
     * Read an unexpired ticket payload non-destructively inside its exclusive flock(LOCK_EX) shard.
     *
     * @return array<string, mixed>|null Null when absent, expired, or storage is contended.
     */
    public static function peek_atomic_ticket(string $bucket, string $key): ?array {
        if (self::is_test_bucket_unavailable($bucket)) {
            return null;
        }
        $base_key = self::ticket_base_key($bucket, $key);

        $res = self::with_locked_shard(
            $base_key,
            static function (array $store, int $now) use ($base_key): array {
                $status = self::reconcile_ticket_entry($store, $base_key, $now);
                if (!in_array($status, ['ready', 'reclaimed'], true) || !isset($store[$base_key]['data']) || !is_array($store[$base_key]['data'])) {
                    return [
                        'store'  => $store,
                        'result' => null,
                        'write'  => ($status === 'consumed' || $status === 'reclaimed'),
                    ];
                }
                return [
                    'store'  => $store,
                    'result' => $store[$base_key]['data'],
                    'write'  => false,
                ];
            },
            'ticket'
        );

        return is_array($res) ? $res : null;
    }

    /**
     * Delete an atomic ticket entry (e.g., admin manual IP unlock) under flock(LOCK_EX).
     */
    public static function delete_atomic_ticket(string $bucket, string $key): bool {
        $base_key = self::ticket_base_key($bucket, $key);
        $res = self::with_locked_shard(
            $base_key,
            static function (array $store, int $now) use ($base_key): array {
                if (!isset($store[$base_key])) {
                    return ['store' => $store, 'result' => true, 'write' => false];
                }
                unset($store[$base_key]);
                return ['store' => $store, 'result' => true, 'write' => true];
            },
            'ticket'
        );
        return $res === true;
    }

    /**
     * Atomically verify and consume (single-use) a server-issued ticket inside its isolated ticket shard.
     * Respects active transactional leases held by acquire_atomic_ticket_lease().
     *
     * @return array<string, mixed>|null Null when missing, expired, in-flight, or storage contended.
     */
    public static function consume_atomic_ticket(string $bucket, string $key): ?array {
        $base_key = self::ticket_base_key($bucket, $key);

        $res = self::with_locked_shard(
            $base_key,
            static function (array $store, int $now) use ($base_key): array {
                $status = self::reconcile_ticket_entry($store, $base_key, $now);
                if ($status === 'none' || $status === 'in_flight' || $status === 'unavailable') {
                    return [
                        'store'  => $store,
                        'result' => null,
                        'write'  => false,
                    ];
                }
                if ($status === 'consumed') {
                    return [
                        'store'  => $store,
                        'result' => null,
                        'write'  => true,
                    ];
                }

                $data = $store[$base_key]['data'] ?? null;
                unset($store[$base_key]);

                return [
                    'store'  => $store,
                    'result' => is_array($data) ? $data : null,
                    'write'  => true,
                ];
            },
            'ticket'
        );

        return is_array($res) ? $res : null;
    }

    /**
     * Phase-1 recoverable ticket lock: acquire an exclusive short-lived lease ($tx_id) on a stored ticket
     * without deleting it until the single transaction commit point is durable.
     *
     * @return array{status: string, payload: array<string, mixed>|null}
     */
    public static function acquire_atomic_ticket_lease(string $bucket, string $key, string $tx_id, int $lease_seconds = 15): array {
        if ($tx_id === '' || self::is_test_bucket_unavailable($bucket)) {
            return ['status' => 'storage_unavailable', 'payload' => null];
        }

        $base_key = self::ticket_base_key($bucket, $key);
        $lease_ttl = max(5, $lease_seconds);

        $res = self::with_locked_shard(
            $base_key,
            static function (array $store, int $now) use ($base_key, $tx_id, $lease_ttl): array {
                $status = self::reconcile_ticket_entry($store, $base_key, $now);
                if ($status === 'unavailable') {
                    return [
                        'store'  => $store,
                        'result' => ['status' => 'storage_unavailable', 'payload' => null],
                        'write'  => false,
                    ];
                }
                if ($status === 'none' || $status === 'consumed') {
                    return [
                        'store'  => $store,
                        'result' => ['status' => 'missing', 'payload' => null],
                        'write'  => $status === 'consumed',
                    ];
                }
                if ($status === 'in_flight') {
                    $existing_tx = (string) ($store[$base_key]['lease_tx'] ?? '');
                    if ($existing_tx !== '' && !hash_equals($existing_tx, $tx_id)) {
                        return [
                            'store'  => $store,
                            'result' => ['status' => 'in_flight', 'payload' => null],
                            'write'  => false,
                        ];
                    }
                }

                $data = $store[$base_key]['data'] ?? null;
                if (!is_array($data)) {
                    unset($store[$base_key]);
                    return [
                        'store'  => $store,
                        'result' => ['status' => 'missing', 'payload' => null],
                        'write'  => true,
                    ];
                }

                $store[$base_key]['lease_tx']  = $tx_id;
                $store[$base_key]['lease_exp'] = $now + $lease_ttl;

                return [
                    'store'  => $store,
                    'result' => ['status' => 'acquired', 'payload' => $data],
                    'write'  => true,
                ];
            },
            'ticket'
        );

        return is_array($res) ? $res : ['status' => 'storage_unavailable', 'payload' => null];
    }

    /**
     * Phase-2 commit: permanently consume and delete a ticket leased by $tx_id.
     */
    public static function commit_atomic_ticket(string $bucket, string $key, string $tx_id): bool {
        if ($tx_id === '' || self::is_test_bucket_unavailable($bucket, true)) {
            return false;
        }

        $base_key = self::ticket_base_key($bucket, $key);

        $res = self::with_locked_shard(
            $base_key,
            static function (array $store, int $now) use ($base_key, $tx_id): array {
                $entry = $store[$base_key] ?? null;
                if (
                    !is_array($entry)
                    || (int) ($entry['exp'] ?? 0) <= $now
                    || !is_string($entry['lease_tx'] ?? null)
                    || !hash_equals($entry['lease_tx'], $tx_id)
                ) {
                    return [
                        'store'  => $store,
                        'result' => false,
                        'write'  => false,
                    ];
                }

                unset($store[$base_key]);

                return [
                    'store'  => $store,
                    'result' => true,
                    'write'  => true,
                ];
            },
            'ticket'
        );

        return $res === true;
    }

    /**
     * Roll back a ticket lease owned by $tx_id so the legitimate visitor can retry after transient storage failure.
     */
    public static function release_atomic_ticket(string $bucket, string $key, string $tx_id): bool {
        if ($tx_id === '') {
            return false;
        }

        $base_key = self::ticket_base_key($bucket, $key);

        $res = self::with_locked_shard(
            $base_key,
            static function (array $store, int $now) use ($base_key, $tx_id): array {
                $entry = $store[$base_key] ?? null;
                if (
                    !is_array($entry)
                    || (int) ($entry['exp'] ?? 0) <= $now
                    || !is_string($entry['lease_tx'] ?? null)
                    || !hash_equals($entry['lease_tx'], $tx_id)
                ) {
                    return [
                        'store'  => $store,
                        'result' => false,
                        'write'  => false,
                    ];
                }

                unset($store[$base_key]['lease_tx'], $store[$base_key]['lease_exp']);

                return [
                    'store'  => $store,
                    'result' => true,
                    'write'  => true,
                ];
            },
            'ticket'
        );

        return $res === true;
    }

    /**
     * Atomically record an expiration lock / cooldown key without race conditions.
     * Returns true if lock was acquired (cooldown set), false if already active.
     */
    public static function atomic_cooldown_set(string $cooldown_key, int $ttl_seconds = 60): bool {
        $is_apcu = function_exists('apcu_add') && ini_get('apc.enabled') && (php_sapi_name() !== 'cli' || ini_get('apc.enable_cli'));
        if ($is_apcu) {
            return (bool) apcu_add($cooldown_key, 1, $ttl_seconds);
        }

        if (function_exists('wp_using_ext_object_cache') && wp_using_ext_object_cache()) {
            return (bool) wp_cache_add($cooldown_key, 1, 'webcareproscan_rl', $ttl_seconds);
        }

        // For single-server MySQL or file-backed environments: use atomic compare-and-replace
        global $wpdb;
        $opt_key = 'webcareproscan_cooldown_' . substr(md5($cooldown_key), 0, 20);
        $now = time();
        $target_exp = $now + $ttl_seconds;

        return NextGen\RuntimeSqlRaspEngine::run_internal_query(static function () use ($wpdb, $opt_key, $target_exp, $now): bool {
            // 1. Attempt atomic initial insert
            if (add_option($opt_key, $target_exp, '', false)) {
                return true;
            }

            // 2. If already exists, check if still active
            $existing = get_option($opt_key, false);
            if ($existing !== false && is_numeric($existing) && (int) $existing > $now) {
                return false;
            }

            // 3. If expired, perform an atomic conditional UPDATE (only one concurrent process can succeed)
            if ($wpdb && isset($wpdb->options)) {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
                $updated = $wpdb->query(
                    $wpdb->prepare(
                        "UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND CAST(option_value AS UNSIGNED) <= %d",
                        (string) $target_exp,
                        $opt_key,
                        $now
                    )
                );
                return $updated > 0;
            }

            // Concurrency defense: If database is unavailable, fail closed rather than executing non-atomic delete_option() + add_option()
            return false;
        });
    }
}
