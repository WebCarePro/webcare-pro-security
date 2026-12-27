<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall;

use WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine;
use WebCareProScanner\Firewall\Core\FastLocalStore;
use WebCareProScanner\System\SettingsManager;
use WebCareProScanner\System\AuditLogger;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * LearningModeEngine
 *
 * Adaptive Route-Aware Learning Mode 2.0.
 * Profiles incoming traffic per WordPress route (Frontend, Admin-AJAX, REST API, WP-Admin, Auth),
 * mapping expected parameter schemas and calculating dynamic confidence scores.
 * Automatically graduates mature routes into active blocking enforcement while keeping
 * newly observed or rare custom plugin endpoints in safe learning mode.
 */
class LearningModeEngine {

    const OPTION_PROFILES              = 'webcareproscan_learning_route_profiles';
    private const string COUNTER_NAMESPACE = 'learning_route_requests';
    private const string WINDOW_NAMESPACE = 'learning_route_window';
    const OPTION_SETTINGS              = 'webcareproscan_learning_settings';
    const DEFAULT_GRADUATION_THRESHOLD = 25; // Legitimate requests required to graduate a route
    public const OPTION_OBSERVATIONS   = 'webcareproscan_caf_learning_observations';
    public const OPTION_SYNTHESIZED    = 'webcareproscan_caf_synthesized_exemptions';
    public const MAX_OBSERVATIONS      = 250;

    /**
     * Get route profiles configuration settings.
     *
     * @return array
     */
    public static function get_settings(): array {
        $defaults = [
            'adaptive_learning_enabled' => true,
            'graduation_threshold'      => self::DEFAULT_GRADUATION_THRESHOLD,
            'auto_graduate_mature'      => true,
            'auto_graduate'             => true,
            'auto_tune_admin_benign'    => true,
            'graduation_confidence'     => 85,
        ];
        $stored = get_option(self::OPTION_SETTINGS, []);
        $merged = array_merge($defaults, is_array($stored) ? $stored : []);
        $auto_grad = isset($merged['auto_graduate']) ? !empty($merged['auto_graduate']) : !empty($merged['auto_graduate_mature']);
        $merged['auto_graduate'] = $auto_grad;
        $merged['auto_graduate_mature'] = $auto_grad;
        return $merged;
    }

    /**
     * Update Learning Mode settings.
     *
     * @param array $new_settings
     * @return array
     */
    public static function update_settings(array $new_settings): array {
        $current = self::get_settings();
        $auto_grad = isset($new_settings['auto_graduate'])
            ? !empty($new_settings['auto_graduate'])
            : (isset($new_settings['auto_graduate_mature']) ? !empty($new_settings['auto_graduate_mature']) : !empty($current['auto_graduate']));

        $updated = [
            'adaptive_learning_enabled' => isset($new_settings['adaptive_learning_enabled']) ? !empty($new_settings['adaptive_learning_enabled']) : !empty($current['adaptive_learning_enabled']),
            'graduation_threshold'      => max(5, min(500, intval($new_settings['graduation_threshold'] ?? self::DEFAULT_GRADUATION_THRESHOLD))),
            'auto_graduate_mature'      => $auto_grad,
            'auto_graduate'             => $auto_grad,
            'auto_tune_admin_benign'    => isset($new_settings['auto_tune_admin_benign']) ? !empty($new_settings['auto_tune_admin_benign']) : !empty($current['auto_tune_admin_benign']),
            'graduation_confidence'     => max(50, min(99, intval($new_settings['graduation_confidence'] ?? 85))),
        ];
        RuntimeSqlRaspEngine::update_internal_option(self::OPTION_SETTINGS, $updated, false);

        // Audit Trail: Log behavioral learning settings change
        $diff = \WebCareProScanner\System\SettingsManager::compute_settings_diff($current, $updated);
        if (!empty($diff) && class_exists('\WebCareProScanner\System\WebCareActivityLogger')) {
            \WebCareProScanner\System\WebCareActivityLogger::notice(
                'behavioral_learning_updated',
                'firewall',
                [
                    'changed_count' => count($diff),
                    'description'   => sprintf('Behavioral Learning Mode policy updated (%d parameter(s)).', count($diff)),
                    'module'        => 'behavioral_waf',
                    'diff'          => $diff,
                ]
            );
        }

        return $updated;
    }

    /**
     * Determine the canonical route key for the current request.
     *
     * @return string
     */
    public static function get_current_route_key(): string {
        $uri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '/';

        // 1. Auth routes
        if (strpos($uri, 'wp-login.php') !== false) {
            return 'auth:wp-login';
        }
        if (strpos($uri, 'xmlrpc.php') !== false) {
            return 'endpoint:xmlrpc';
        }

        // 2. Admin AJAX routes
        if (strpos($uri, 'admin-ajax.php') !== false) {
            // phpcs:disable WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing -- Passive route inspection for WAF learning profiling
            $action = isset($_GET['action']) ? sanitize_key(wp_unslash($_GET['action'])) : (isset($_POST['action']) ? sanitize_key(wp_unslash($_POST['action'])) : 'unknown');
            // phpcs:enable WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing
            return 'ajax:' . ($action ?: 'unknown');
        }

        // 3. REST API routes
        // phpcs:disable WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing -- Passive route inspection for WAF learning profiling
        $raw_rest_route = isset($_GET['rest_route']) ? sanitize_text_field(wp_unslash($_GET['rest_route'])) : '';
        if (strpos($uri, '/wp-json/') !== false || strpos($raw_rest_route, '/') === 0) {
            $rest_path = '';
            if (strpos($uri, '/wp-json/') !== false) {
                $rest_path = substr($uri, strpos($uri, '/wp-json/') + 9);
            } elseif (!empty($raw_rest_route)) {
                $rest_path = ltrim($raw_rest_route, '/');
            }
            $rest_path = trim((string) strtok($rest_path, '?'), '/');
            // phpcs:enable WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing
            if ($rest_path === '' || $rest_path === '0') {
                return 'rest:root';
            }
            return 'rest:' . implode('/', array_slice(explode('/', $rest_path, 3), 0, 2));
        }

        // 4. WP-Admin screen routes
        $is_admin = function_exists('is_admin') ? is_admin() : (strpos($uri, '/wp-admin/') !== false);
        if ($is_admin || strpos($uri, '/wp-admin/') !== false) {
            $script = isset($_SERVER['SCRIPT_NAME']) ? basename(sanitize_text_field(wp_unslash($_SERVER['SCRIPT_NAME']))) : 'admin.php';
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended
            $page = isset($_GET['page']) ? sanitize_key(wp_unslash($_GET['page'])) : '';
            return 'admin:' . $script . ($page ? "?page={$page}" : '');
        }

        // 5. Frontend Public routes
        return 'frontend:public';
    }

    /**
     * Check if a route has graduated from learning mode into active blocking enforcement.
     *
     * @param string|null $route_key
     * @return bool
     */
    public static function is_route_graduated(?string $route_key = null): bool {
        $settings = self::get_settings();
        if (empty($settings['adaptive_learning_enabled'])) {
            return false;
        }

        $key = $route_key ?: self::get_current_route_key();
        $profiles = get_option(self::OPTION_PROFILES, []);

        if (empty($profiles[$key])) {
            return false;
        }

        $p = $profiles[$key];

        // Manual override takes precedence
        if (!empty($p['forced_status'])) {
            return $p['forced_status'] === 'enforcing'
                || ($p['forced_status'] === 'learning' && !self::is_forced_learning_active($p));
        }

        return ($p['status'] ?? 'learning') === 'graduated';
    }

    /** Capture only the original route and bounded parameter names. */
    public static function profile_benign_request(): void {
        if (empty(self::get_settings()['adaptive_learning_enabled'])) {
            return;
        }

        // Skip static asset hits
        $uri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '';
        if (preg_match('/\.(css|js|png|jpg|jpeg|gif|ico|svg|woff|woff2|ttf|map)$/i', $uri)) {
            return;
        }

        $route = self::get_current_route_key();
        $params = self::parameter_names();
        $failed = false;
        $paid = false;
        $finished = false;
        $batch_ok = null;
        if (str_starts_with($route, 'rest:')) {
            // A 207 can represent an empty list or partial failure. Keep only the verdict.
            add_filter('rest_post_dispatch', static function ($response, $server, $request) use (&$batch_ok) {
                if ($request instanceof \WP_REST_Request
                    && preg_match('#^/(?:batch/v1|wp/v2/batch|wc/store(?:/v\d+)?/batch)/?$#iD', $request->get_route())
                ) {
                    $batch_ok = $response instanceof \WP_REST_Response
                        && self::successful_batch($request, $response);
                }
                return $response;
            }, PHP_INT_MAX, 3);
        }
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- classify a public callback only.
        $callback = isset($_GET['wc-api']) || str_contains(strtolower($uri), '/wc-api/');
        if ($callback) {
            add_action('woocommerce_payment_complete', static function () use (&$paid): void {
                $paid = true;
            });
        }
        add_action('wp_login_failed', static function () use (&$failed): void {
            $failed = true;
        });
        add_action('shutdown', static function () use ($route, $params, $callback, &$paid, &$failed, &$finished, &$batch_ok): void {
            if ($finished) {
                return;
            }
            $finished = true;
            $status = http_response_code();
            $error = error_get_last();
            if ($failed || $batch_ok === false || ($status === 207 && $batch_ok !== true)
                || ($callback && !$paid) || !$status || $status < 200 || $status >= 300
                || ($error && in_array($error['type'], [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR, E_RECOVERABLE_ERROR], true))) {
                return;
            }
            try {
                if ($route === self::get_current_route_key()) {
                    self::credit_route($route, $params);
                }
            } catch (\Throwable) {
                // Optional profiling must never interrupt other shutdown handlers.
                return;
            }
        }, PHP_INT_MAX - 1);
    }

    private static function successful_batch(\WP_REST_Request $request, \WP_REST_Response $response): bool {
        if ($response->get_status() !== 207) {
            return false;
        }
        $items = $request->get_param('requests');
        $data = $response->get_data();
        $results = is_array($data) ? ($data['responses'] ?? null) : null;
        if (!is_array($items) || !$items || count($items) > 50 || !array_is_list($items)
            || !is_array($results) || count($results) !== count($items) || !array_is_list($results)) {
            return false;
        }
        foreach ($results as $result) {
            $code = is_array($result) ? ($result['status'] ?? null) : null;
            if (!is_int($code) || $code < 200 || $code >= 300 || $code === 207) {
                return false;
            }
        }
        return true;
    }

    /** @return string[] */
    private static function parameter_names(): array {
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        $get_keys = array_keys(array_slice($_GET, 0, 64, true));
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $post_keys = array_keys(array_slice($_POST, 0, 64, true));
        return array_slice(array_values(array_unique(array_filter(array_map(
            static fn($key): string => substr(sanitize_key((string) $key), 0, 80),
            array_slice(array_merge($get_keys, $post_keys), 0, 64)
        )))), 0, 64);
    }

    /** @param string[] $observed_params */
    private static function credit_route(string $route_key, array $observed_params): void {
        $settings = self::get_settings();
        if (empty($settings['adaptive_learning_enabled'])) {
            return;
        }

        $profiles = get_option(self::OPTION_PROFILES, []);
        if (!is_array($profiles)) {
            $profiles = [];
        }

        $threshold = max(1, (int) ($settings['graduation_threshold'] ?? self::DEFAULT_GRADUATION_THRESHOLD));

        $profile = is_array($profiles[$route_key] ?? null) ? $profiles[$route_key] : [];
        $graduated = ($profile['status'] ?? '') === 'graduated' && is_array($profile['learned_params'] ?? null);
        if ($graduated && !array_diff($observed_params, $profile['learned_params'])) {
            return;
        }

        $now = time();
        $new = !$graduated && !self::has_checkpoint($profile, $route_key, $now);
        $pending = $route_key === 'frontend:public' && !$profile;
        $progress = 0;
        try {
            if ($new) {
                $progress = 1;
                $expires = $now + DAY_IN_SECONDS;
                if ($pending) {
                    // Keep the quiet public route out of the database until its first checkpoint.
                    $counter = FastLocalStore::increment(self::COUNTER_NAMESPACE, $route_key, DAY_IN_SECONDS);
                    $progress = $counter['count'];
                    $expires = $counter['reset_at'];
                    if (!$observed_params && $progress < min(20, $threshold)) {
                        return;
                    }
                }
                $fresh = self::new_profile($route_key, $progress, $threshold);
                $fresh['window_id'] = bin2hex(random_bytes(16));
                $fresh['window_expires'] = $expires;
                $fresh['forced_status'] = $profile['forced_status'] ?? null;
                $fresh['learning_until'] = (int) ($profile['learning_until'] ?? 0);
                $fresh['threat_count'] = max(0, (int) ($profile['threat_count'] ?? 0));
                $fresh['request_count'] += $fresh['threat_count'];
                if ($progress > 1) {
                    $fresh['first_seen'] = '';
                }
                $profiles[$route_key] = $fresh;
            } elseif (!$graduated) {
                $progress = FastLocalStore::increment_from_checkpoint(
                    self::WINDOW_NAMESPACE,
                    $route_key . ':' . $profile['window_id'],
                    $profile['benign_count'],
                    $profile['window_expires'],
                    $route_key === 'rest:wp/v2'
                );
                if ($progress === null) {
                    return;
                }
            }
        } catch (\RuntimeException | \Random\RandomException) {
            // Route profiling is optional. An unavailable counter must not block the request.
            return;
        }
        $p = &$profiles[$route_key];
        $prev_status = $p['status'] ?? 'learning';
        $prev_param_count = count($p['learned_params'] ?? []);

        if (!$graduated) {
            $p['request_count'] = $progress + (int) $p['threat_count'];
            $p['benign_count'] = $progress;
            $p['confidence'] = min(100, intval(($progress / $threshold) * 100));
        }
        $p['last_seen'] = current_time('mysql');

        // Merge newly observed parameters
        $p['learned_params'] = array_slice(array_values(array_unique(array_merge($p['learned_params'] ?? [], $observed_params))), 0, 64);

        // Auto-graduate when threshold met
        if (!$graduated && !empty($settings['auto_graduate_mature']) && $progress >= $threshold) {
            $p['status'] = 'graduated';
        }
        // Only flag option updates if new params were discovered or graduation status shifted
        $params_changed = count($p['learned_params']) > $prev_param_count;
        $status_changed = ($p['status'] !== $prev_status);
        // Use a private window checkpoint for routine counts. Keep semantic changes in MySQL.
        $periodic = $progress > 0 && $progress % 20 === 0;
        if ($periodic && !$new && !$params_changed && !$status_changed && $route_key === 'rest:wp/v2') {
            try {
                $periodic = !FastLocalStore::save_local_count(
                    self::WINDOW_NAMESPACE,
                    $route_key . ':' . $profile['window_id'],
                    $progress,
                    $profile['window_expires']
                );
            } catch (\RuntimeException) {
                // Keep the database checkpoint when private storage is unavailable.
            }
        }
        $should_save = $new || $params_changed || $status_changed || $periodic;

        if (!$should_save) {
            return;
        }

        // Limit stored route profiles to top 150 active routes
        if (count($profiles) > 150) {
            uasort($profiles, fn($a, $b) => ($b['request_count'] ?? 0) <=> ($a['request_count'] ?? 0));
            $profiles = array_slice($profiles, 0, 150, true);
        }

        if (RuntimeSqlRaspEngine::update_internal_option(self::OPTION_PROFILES, $profiles, false)) {
            if ($pending) {
                FastLocalStore::delete(self::COUNTER_NAMESPACE, $route_key);
            }
            if ($status_changed && isset($profiles[$route_key])) {
                AuditLogger::log(
                    'route_graduated',
                    sprintf('Adaptive Learning Mode: Route "%s" met the learning threshold (%d benign requests) and graduated to Active Enforcement.', $route_key, $p['benign_count'])
                );
            }
        }
    }

    private static function has_checkpoint(array $profile, string $route, int $now): bool {
        return ($profile['route_key'] ?? null) === $route
            && ($profile['status'] ?? null) === 'learning'
            && is_string($profile['window_id'] ?? null)
            && preg_match('/^[a-f0-9]{32}$/D', $profile['window_id']) === 1
            && is_int($profile['window_expires'] ?? null)
            && $profile['window_expires'] > $now && $profile['window_expires'] <= $now + DAY_IN_SECONDS
            && is_int($profile['benign_count'] ?? null) && $profile['benign_count'] > 0
            && is_int($profile['threat_count'] ?? null) && $profile['threat_count'] >= 0
            && ($profile['request_count'] ?? null) === $profile['benign_count'] + $profile['threat_count']
            && is_array($profile['learned_params'] ?? null);
    }

    private static function new_profile(string $route, int $count, int $threshold): array {
        $now = current_time('mysql');
        return [
            'route_key'      => $route,
            'request_count'  => $count,
            'benign_count'   => $count,
            'threat_count'   => 0,
            'learned_params' => [],
            'confidence'     => min(100, (int) (($count / max(1, $threshold)) * 100)),
            'status'         => 'learning',
            'forced_status'  => null,
            'first_seen'     => $now,
            'last_seen'      => $now,
        ];
    }

    /** Include pending public observations when reviewing or editing a route. */
    private static function with_pending_count(array $profiles): array {
        $key = 'frontend:public';
        if (!isset($profiles[$key])) {
            try {
                $count = (int) \WebCareProScanner\Vault\FastStateStore::get(self::COUNTER_NAMESPACE, $key, 0);
            } catch (\RuntimeException) {
                return $profiles;
            }
            if ($count > 0) {
                $profiles[$key] = self::new_profile($key, $count, (int) self::get_settings()['graduation_threshold']);
                // Counter-only observations do not contain precise timestamps.
                $profiles[$key]['first_seen'] = '';
                $profiles[$key]['last_seen'] = '';
            }
        }
        return $profiles;
    }

    /**
     * Record a threat violation encountered on a route.
     *
     * @param string $route_key
     * @return void
     */
    public static function record_threat_encountered(string $route_key): void {
        $profiles = get_option(self::OPTION_PROFILES, []);
        if ($route_key === 'frontend:public') {
            $profiles = self::with_pending_count((array) $profiles);
        }
        if (isset($profiles[$route_key])) {
            $profiles[$route_key]['request_count']++;
            $profiles[$route_key]['threat_count']++;
            $profiles[$route_key]['last_seen'] = current_time('mysql');
            RuntimeSqlRaspEngine::update_internal_option(self::OPTION_PROFILES, $profiles, false);
        }
    }

    /**
     * Get all active route profiles.
     *
     * @return array
     */
    public static function get_route_profiles(): array {
        $profiles = get_option(self::OPTION_PROFILES, []);
        if (!is_array($profiles)) {
            return [];
        }

        $profiles = self::with_pending_count($profiles);
        // Display live progress only. A missing or expired counter cannot graduate a route.
        $key = 'rest:wp/v2';
        $saved = $profiles[$key] ?? null;
        if (is_array($saved) && self::has_checkpoint($saved, $key, time())) {
            try {
                $count = FastLocalStore::local_count(self::WINDOW_NAMESPACE, $key . ':' . $saved['window_id']);
                if (is_int($count) && $count > $saved['benign_count'] && $count <= PHP_INT_MAX - $saved['threat_count']) {
                    $threshold = max(1, (int) self::get_settings()['graduation_threshold']);
                    $profiles[$key]['benign_count'] = $count;
                    $profiles[$key]['request_count'] = $count + $saved['threat_count'];
                    $profiles[$key]['confidence'] = (int) min(100, $count / $threshold * 100);
                }
            } catch (\RuntimeException) {
                // Retain the last confirmed database checkpoint.
            }
        }
        foreach ($profiles as &$profile) {
            unset($profile['window_id'], $profile['window_expires']);
            if (($profile['forced_status'] ?? '') === 'learning' && !self::is_forced_learning_active($profile)) {
                $profile['forced_status'] = 'enforcing';
            }
        }
        unset($profile);

        // Sort by request count descending
        uasort($profiles, fn($a, $b) => ($b['request_count'] ?? 0) <=> ($a['request_count'] ?? 0));
        return array_values($profiles);
    }

    public static function is_forced_learning_active(mixed $profile): bool {
        return is_array($profile) && ($profile['forced_status'] ?? '') === 'learning'
            && (int) ($profile['learning_until'] ?? 0) > time();
    }

    /**
     * Manually graduate or force enforcement mode for a specific route.
     *
     * @param string $route_key
     * @param string $action ('graduate' | 'enforce' | 'learn' | 'reset')
     * @return array
     */
    public static function set_route_status(string $route_key, string $action): array {
        $profiles = get_option(self::OPTION_PROFILES, []);

        if ($action === 'reset' || $action === 'learn') {
            FastLocalStore::delete(self::COUNTER_NAMESPACE, $route_key);
            $window = $profiles[$route_key]['window_id'] ?? null;
            if (is_string($window)) {
                FastLocalStore::delete(self::WINDOW_NAMESPACE, $route_key . ':' . $window);
            }
        }
        if ($action === 'reset') {
            unset($profiles[$route_key]);
            RuntimeSqlRaspEngine::update_internal_option(self::OPTION_PROFILES, $profiles, false);
            return ['success' => true, 'message' => "Route profile for '{$route_key}' was reset."];
        }

        if ($route_key === 'frontend:public') {
            $profiles = self::with_pending_count((array) $profiles);
        }
        if (!isset($profiles[$route_key])) {
            $profiles[$route_key] = [
                'route_key'      => $route_key,
                'request_count'  => 0,
                'benign_count'   => 0,
                'threat_count'   => 0,
                'learned_params' => [],
                'confidence'     => 100,
                'status'         => 'graduated',
                'forced_status'  => null,
                'first_seen'     => current_time('mysql'),
                'last_seen'      => current_time('mysql'),
            ];
        }

        if ($action === 'graduate') {
            $profiles[$route_key]['status'] = 'graduated';
            $profiles[$route_key]['confidence'] = 100;
            $profiles[$route_key]['forced_status'] = null;
        } elseif ($action === 'enforce') {
            $profiles[$route_key]['forced_status'] = 'enforcing';
        } elseif ($action === 'learn') {
            unset($profiles[$route_key]['window_id'], $profiles[$route_key]['window_expires']);
            $profiles[$route_key]['forced_status'] = 'learning';
            $profiles[$route_key]['status'] = 'learning';
        }

        $profiles[$route_key]['learning_until'] = $action === 'learn'
            ? time() + \WebCareProScanner\System\SettingsManager::WAF_LEARNING_WINDOW
            : 0;
        RuntimeSqlRaspEngine::update_internal_option(self::OPTION_PROFILES, $profiles, false);

        AuditLogger::log(
            'route_status_updated',
            sprintf('Route "%s" status manually updated to "%s".', $route_key, $action)
        );
        unset($profiles[$route_key]['window_id'], $profiles[$route_key]['window_expires']);

        return [
            'success'   => true,
            'message'   => "Route '{$route_key}' status updated to '{$action}'.",
            'profile'   => $profiles[$route_key],
        ];
    }

    /**
     * Get aggregate statistics on Route Learning Mode 2.0.
     *
     * @return array
     */
    public static function get_summary_stats(): array {
        $profiles = self::get_route_profiles();
        $total_routes = count($profiles);
        $graduated = 0;
        $learning = 0;
        $total_requests = 0;
        $total_threats = 0;
        $sum_confidence = 0;

        foreach ($profiles as $p) {
            $total_requests += $p['request_count'] ?? 0;
            $total_threats  += $p['threat_count'] ?? 0;
            $sum_confidence += $p['confidence'] ?? 0;

            if (!self::is_forced_learning_active($p)
                && (($p['status'] ?? '') === 'graduated' || !empty($p['forced_status']))) {
                $graduated++;
            } else {
                $learning++;
            }
        }

        $avg_confidence = $total_routes > 0 ? round($sum_confidence / $total_routes, 1) : 0;

        return [
            'total_routes'          => $total_routes,
            'total_profiles'        => $total_routes,
            'graduated_routes'      => $graduated,
            'graduated_count'       => $graduated,
            'learning_routes'       => $learning,
            'learning_count'        => $learning,
            'total_requests'        => $total_requests,
            'total_benign_requests' => $total_requests,
            'total_threats'         => $total_threats,
            'average_confidence'    => $avg_confidence,
            'settings'              => self::get_settings(),
        ];
    }

    /**
     * Recursively redact sensitive keys and sanitize values from observation payloads.
     *
     * @param array<string|int, mixed> $payload
     * @return array<string|int, mixed>
     */
    public static function redact_sensitive_payload(array $payload): array {
        $sensitive_keys = [
            'pwd', 'pass', 'password', 'user_pass', 'new_pass', 'secret',
            'token', 'access_token', 'refresh_token', 'auth', 'authorization',
            'cookie', 'cookie_sample', 'nonce', '_wpnonce', 'api_key', 'apikey',
            'session_token', 'app_password', 'private_key',
        ];

        $sanitized = [];
        foreach ($payload as $k => $v) {
            $key_str = strtolower((string) $k);
            $is_sensitive = false;
            foreach ($sensitive_keys as $pattern) {
                if ($key_str === $pattern || str_contains($key_str, $pattern)) {
                    $is_sensitive = true;
                    break;
                }
            }

            if ($is_sensitive) {
                $sanitized[$k] = '******** [REDACTED]';
            } elseif (is_array($v)) {
                $sanitized[$k] = self::redact_sensitive_payload($v);
            } elseif (is_scalar($v)) {
                $sanitized[$k] = sanitize_text_field(substr((string) $v, 0, 500));
            } else {
                $sanitized[$k] = '[OBJECT/RESOURCE]';
            }
        }
        return $sanitized;
    }

    /**
     * Record a passive learning mode observation when a rule would have blocked a request.
     *
     * @param array<string, mixed> $rule            Rule metadata
     * @param string               $client_ip       Client IP
     * @param string               $request_uri     Target URI
     * @param array<string, mixed> $request_payload Key-value payload elements
     */
    public static function record_observation(array $rule, string $client_ip, string $request_uri, array $request_payload = []): void {
        $observations = get_option(self::OPTION_OBSERVATIONS, []);
        if (!is_array($observations)) {
            $observations = [];
        }

        $now        = time();
        $obs_id     = 'OBS-' . strtoupper(substr(md5($client_ip . $request_uri . microtime(true)), 0, 8));
        $clean_uri  = (string) wp_parse_url($request_uri, PHP_URL_PATH);
        $raw_method = isset($_SERVER['REQUEST_METHOD']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'])) : 'GET';
        $method     = strtoupper($raw_method);
        $is_logged  = function_exists('is_user_logged_in') && is_user_logged_in();
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Passive observation of request auth context
        $has_nonce  = !empty($_SERVER['HTTP_X_WP_NONCE']) || !empty($_REQUEST['_wpnonce']);

        $redacted_payload = self::redact_sensitive_payload($request_payload);

        $entry = [
            'id'             => $obs_id,
            'rule_id'        => $rule['id'] ?? 'WAF-GENERIC',
            'rule_name'      => $rule['name'] ?? 'Firewall Rule',
            'rule_category'  => $rule['category'] ?? 'Security Policy',
            'ip'             => $client_ip,
            'method'         => $method,
            'uri'            => substr($clean_uri, 0, 300),
            'clean_route'    => substr($clean_uri, 0, 150),
            'payload_sample' => substr((string) wp_json_encode($redacted_payload), 0, 500),
            'is_logged_in'   => $is_logged,
            'has_nonce'      => $has_nonce,
            'auth_context'   => $is_logged ? ($has_nonce ? 'authenticated_nonce' : 'authenticated_session') : 'anonymous_guest',
            'observed_at'    => $now,
            'status'         => 'observed',
        ];

        array_unshift($observations, $entry);

        if (count($observations) > self::MAX_OBSERVATIONS) {
            $observations = array_slice($observations, 0, self::MAX_OBSERVATIONS);
        }

        RuntimeSqlRaspEngine::update_internal_option(self::OPTION_OBSERVATIONS, $observations, false);
    }

    /**
     * Synthesize a targeted safe-pass exemption for a blocked finding/incident ID.
     *
     * @param string $finding_id Incident reference ID (e.g. WEBCARE-XXXX or OBS-XXXX)
     * @return array<string, mixed>
     */
    public static function synthesize_exemption(string $finding_id): array {
        $incident = self::locate_incident_record($finding_id);
        if (!$incident) {
            return [
                'success' => false,
                /* translators: %s: incident or finding ID */
                'message' => sprintf(__('Incident record "%s" not found in active WAF telemetry or learning observations.', 'webcare-pro-security'), esc_html($finding_id)),
            ];
        }

        $raw_uri       = (string) ($incident['uri'] ?? ($incident['url'] ?? ($incident['request_uri'] ?? '')));
        $clean_path    = (string) (wp_parse_url($raw_uri, PHP_URL_PATH) ?: '/');
        $rule_id       = (string) ($incident['rule_id'] ?? ($incident['id'] ?? 'WAF-GENERIC'));
        $rule_category = (string) ($incident['category'] ?? ($incident['rule_category'] ?? 'Generic'));

        $param_target = '';
        if (!empty($incident['match_value'])) {
            $param_target = (string) $incident['match_value'];
        } elseif (!empty($incident['payload'])) {
            if (preg_match('/(?:param|field|key)[:=]\s*([a-zA-Z0-9_-]+)/i', (string) $incident['payload'], $m)) {
                $param_target = $m[1];
            }
        }

        $capability = 'manage_options';
        if (str_contains($clean_path, 'admin-ajax.php') || str_contains($clean_path, 'wp-json')) {
            $capability = 'edit_posts';
        }

        $exemption_id   = 'EXEMPT-' . strtoupper(substr(md5($clean_path . $rule_id . $param_target), 0, 8));
        $exemption_rule = [
            'id'            => $exemption_id,
            'source_id'     => $finding_id,
            'route'         => $clean_path,
            'rule_id'       => $rule_id,
            'rule_category' => $rule_category,
            'param_key'     => $param_target,
            'capability'    => $capability,
            'description'   => sprintf(
                'Surgical safe-pass for "%s" on route "%s" (%s) synthesized via 1-click learning mode.',
                $param_target ?: $rule_id,
                $clean_path,
                $capability
            ),
            'created_at'    => time(),
            'status'        => 'active',
        ];

        $synthesized = get_option(self::OPTION_SYNTHESIZED, []);
        if (!is_array($synthesized)) {
            $synthesized = [];
        }

        $synthesized[$exemption_id] = $exemption_rule;
        update_option(self::OPTION_SYNTHESIZED, $synthesized, false);

        self::mark_observation_synthesized($finding_id);

        return [
            'success'   => true,
            /* translators: %s: exemption ID */
            'message'   => sprintf(__('Surgical safe-pass exemption "%s" created successfully.', 'webcare-pro-security'), esc_html($exemption_id)),
            'exemption' => $exemption_rule,
        ];
    }

    /**
     * Revoke / undo an active synthesized exemption and restore normal enforcement.
     *
     * @param string $target Identifier: either exemption rule ID (EXEMPT-XXXX) or source finding/incident ID
     * @return array<string, mixed>
     */
    public static function revoke_exemption(string $target): array {
        $synthesized = get_option(self::OPTION_SYNTHESIZED, []);
        if (!is_array($synthesized)) {
            $synthesized = [];
        }

        $removed_id = null;
        $source_id  = null;

        if (isset($synthesized[$target])) {
            $removed_id = $target;
            $source_id  = $synthesized[$target]['source_id'] ?? null;
            unset($synthesized[$target]);
        } else {
            foreach ($synthesized as $exId => $rule) {
                if (($rule['source_id'] ?? '') === $target || ($rule['id'] ?? '') === $target) {
                    $removed_id = $exId;
                    $source_id  = $rule['source_id'] ?? null;
                    unset($synthesized[$exId]);
                    break;
                }
            }
        }

        if ($removed_id === null) {
            return [
                'success' => false,
                /* translators: %s: target exemption or observation ID */
                'message' => sprintf(__('No active synthesized exemption found for "%s".', 'webcare-pro-security'), esc_html($target)),
            ];
        }

        update_option(self::OPTION_SYNTHESIZED, $synthesized, false);

        $lookup_id = $source_id ?: $target;
        self::revert_observation_status((string) $lookup_id);

        return [
            'success'    => true,
            /* translators: %s: exemption ID */
            'message'    => sprintf(__('Surgical exemption "%s" revoked. Normal firewall enforcement restored.', 'webcare-pro-security'), esc_html($removed_id)),
            'revoked_id' => $removed_id,
            'source_id'  => $source_id,
        ];
    }

    /**
     * Get all active synthesized exemptions.
     *
     * @return list<array<string, mixed>>
     */
    public static function get_synthesized_exemptions(): array {
        $stored = get_option(self::OPTION_SYNTHESIZED, []);
        return is_array($stored) ? array_values($stored) : [];
    }

    /**
     * Check if a request matches any active synthesized exemption.
     */
    public static function is_request_exempted(string $route, string $rule_id): bool {
        $exemptions = self::get_synthesized_exemptions();
        if (empty($exemptions)) {
            return false;
        }

        $clean_route = (string) (wp_parse_url($route, PHP_URL_PATH) ?: $route);

        foreach ($exemptions as $ex) {
            if (($ex['status'] ?? '') !== 'active') {
                continue;
            }
            if (!empty($ex['rule_id']) && $ex['rule_id'] !== $rule_id) {
                continue;
            }
            if (!empty($ex['route']) && !str_contains($clean_route, (string) $ex['route'])) {
                continue;
            }
            if (!empty($ex['capability']) && function_exists('current_user_can')) {
                if (!current_user_can((string) $ex['capability'])) {
                    continue;
                }
            }

            return true;
        }

        return false;
    }

    private static function revert_observation_status(string $id): void {
        $observations = get_option(self::OPTION_OBSERVATIONS, []);
        if (!is_array($observations)) {
            return;
        }

        $modified = false;
        foreach ($observations as &$obs) {
            if (($obs['id'] ?? '') === $id || ($obs['source_id'] ?? '') === $id) {
                $obs['status'] = 'pending';
                $modified      = true;
                break;
            }
        }
        unset($obs);

        if ($modified) {
            RuntimeSqlRaspEngine::update_internal_option(self::OPTION_OBSERVATIONS, $observations, false);
        }
    }

    /**
     * @return array<string, mixed>|null
     */
    private static function locate_incident_record(string $id): ?array {
        $observations = get_option(self::OPTION_OBSERVATIONS, []);
        if (is_array($observations)) {
            foreach ($observations as $obs) {
                if (($obs['id'] ?? '') === $id) {
                    return $obs;
                }
            }
        }

        if (class_exists(WafFileLogger::class)) {
            $logs    = WafFileLogger::query_logs(['limit' => 100]);
            $entries = $logs['logs'] ?? ($logs['items'] ?? []);
            if (!empty($entries) && is_array($entries)) {
                foreach ($entries as $item) {
                    if (($item['incident_id'] ?? '') === $id || ($item['id'] ?? '') === $id) {
                        return $item;
                    }
                }
            }
        }

        return null;
    }

    private static function mark_observation_synthesized(string $id): void {
        $observations = get_option(self::OPTION_OBSERVATIONS, []);
        if (!is_array($observations)) {
            return;
        }

        foreach ($observations as &$obs) {
            if (($obs['id'] ?? '') === $id) {
                $obs['status'] = 'synthesized';
                break;
            }
        }
        unset($obs);

        RuntimeSqlRaspEngine::update_internal_option(self::OPTION_OBSERVATIONS, $observations, false);
    }
}
