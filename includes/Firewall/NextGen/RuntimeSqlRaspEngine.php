<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall\NextGen;

use WebCareProScanner\Contracts\SecurityModuleInterface;
use WebCareProScanner\Firewall\Core\RaspPrivilegeGuard;
use WebCareProScanner\Firewall\FirewallEngine;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * RuntimeSqlRaspEngine
 *
 * Hooks WordPress's `query` filter strictly for unauthenticated guest requests hitting
 * AJAX / non-core REST / custom plugin entrypoints to abort zero-day SQL injection AST anomalies
 * before MySQL executes them.
 */
class RuntimeSqlRaspEngine implements SecurityModuleInterface {

    const OPTION_EVENTS = 'webcareproscan_sql_rasp_events';

    /** @var bool Prevent recursive option updates while inside query filter */
    private static bool $in_guard = false;

    /** @var int Internal query re-entrancy depth counter */
    private static int $internal_query_depth = 0;

    /** @var array<int, array{hash: string, timestamp: int}> Bound authentication records for password rehash */
    private static array $verified_password_users = [];

    /** @var array<int, int> Bound cookie-issuance records strictly for post-signon activation-key cleanup */
    private static array $verified_login_users = [];

    /** @var array<int, int> Bound cryptographic/verified authentication transitions (password check, 2FA, WebAuthn, opted-in SSO) */
    private static array $verified_auth_users = [];

    /** @var array<int, array{activation_key: string, timestamp: int}> Bound authentication records for password reset */
    private static array $verified_reset_users = [];

    public static function reset_runtime_auth_state(): void {
        self::$verified_password_users = [];
        self::$verified_login_users    = [];
        self::$verified_auth_users     = [];
        self::$verified_reset_users    = [];
        self::$internal_query_depth    = 0;
    }

    /**
     * Safely execute an internal query closure with re-entrancy depth tracking.
     * Queries executed within this callback bypass SQL RASP without fragile substring heuristics.
     *
     * @template T
     * @param callable(): T $callback
     * @return T
     */
    public static function run_internal_query(callable $callback): mixed {
        self::$internal_query_depth++;
        try {
            return $callback();
        } finally {
            if (self::$internal_query_depth > 0) {
                self::$internal_query_depth--;
            }
        }
    }

    /**
     * Execute WordPress `add_option()` under the internal SQL RASP re-entrancy guard.
     *
     * @param string    $option
     * @param mixed     $value
     * @param bool|null $autoload
     */
    public static function add_internal_option(string $option, mixed $value = '', ?bool $autoload = false): bool {
        return (bool) self::run_internal_query(
            static fn(): bool => function_exists('add_option') && add_option($option, $value, '', $autoload)
        );
    }

    /**
     * Execute WordPress `update_option()` under the internal SQL RASP re-entrancy guard.
     *
     * @param string    $option
     * @param mixed     $value
     * @param bool|null $autoload
     */
    public static function update_internal_option(string $option, mixed $value, ?bool $autoload = false): bool {
        return (bool) self::run_internal_query(
            static fn(): bool => function_exists('update_option') && update_option($option, $value, $autoload)
        );
    }

    /**
     * Execute WordPress `delete_option()` under the internal SQL RASP re-entrancy guard.
     */
    public static function delete_internal_option(string $option): bool {
        return (bool) self::run_internal_query(
            static fn(): bool => function_exists('delete_option') && delete_option($option)
        );
    }

    /**
     * Execute WordPress `update_user_meta()` under the internal SQL RASP re-entrancy guard.
     *
     * @param int    $user_id
     * @param string $meta_key
     * @param mixed  $meta_value
     * @param mixed  $prev_value
     */
    public static function update_internal_user_meta(int $user_id, string $meta_key, mixed $meta_value, mixed $prev_value = ''): int|bool {
        return self::run_internal_query(
            static fn(): int|bool => function_exists('update_user_meta')
                ? update_user_meta($user_id, $meta_key, $meta_value, $prev_value)
                : false
        );
    }

    /**
     * Execute WordPress `delete_user_meta()` under the internal SQL RASP re-entrancy guard.
     *
     * @param int    $user_id
     * @param string $meta_key
     * @param mixed  $meta_value
     */
    public static function delete_internal_user_meta(int $user_id, string $meta_key, mixed $meta_value = ''): bool {
        return (bool) self::run_internal_query(
            static fn(): bool => function_exists('delete_user_meta') && delete_user_meta($user_id, $meta_key, $meta_value)
        );
    }

    public static function get_verified_password_user(int $uid): ?array {
        return self::$verified_password_users[$uid] ?? null;
    }

    public function get_id(): string {
        return 'runtime-sql-rasp';
    }

    public function get_enable_key(): string {
        return 'waf_nextgen_sql_rasp_enabled';
    }

    public function get_manifest(): array {
        return [
            'title'       => did_action('init') ? __('Runtime SQL Query AST RASP Guard', 'webcare-pro-security') : 'Runtime SQL Query AST RASP Guard',
            'description' => did_action('init') ? __('Inspects live database queries during unauthenticated plugin/AJAX/REST requests to neutralize zero-day blind and second-order SQL injections before execution.', 'webcare-pro-security') : 'Inspects live database queries during unauthenticated plugin/AJAX/REST requests to neutralize zero-day blind and second-order SQL injections before execution.',
            'category'    => 'nextgen',
            'version'     => defined('WEBCAREPROSCAN_VERSION') ? WEBCAREPROSCAN_VERSION : '2.12.0',
            'author'      => 'Mir Alamin (WebCare Pro)',
            'enable_key'  => 'waf_nextgen_sql_rasp_enabled',
            'deep_link'   => 'admin.php?page=webcare-pro-firewall&tab=waf-rules',
            'badge'       => 'Next-Gen RASP',
        ];
    }

    public function is_applicable(): bool {
        return true;
    }

    public function boot(): void {
        add_filter('query', [__CLASS__, 'inspect_guest_sql_query'], 1);
        add_filter('check_password', [__CLASS__, 'observe_verified_password_check'], 9999, 4);
        add_action('set_auth_cookie', [__CLASS__, 'observe_verified_signon_cookie'], 1, 6);
        add_action('wp_login', [__CLASS__, 'observe_verified_wp_login'], 1, 2);
        add_action('validate_password_reset', [__CLASS__, 'observe_verified_password_reset'], 1, 2);
    }

    /**
     * Resolve normalized Core file path supporting realpath-resolved shared-host layouts.
     */
    private static function matches_core_file_path(string $frame_file, string $relative_wp_path): bool {
        if ($frame_file === '' || !defined('ABSPATH')) {
            return false;
        }
        $norm_frame      = wp_normalize_path(realpath($frame_file) ?: $frame_file);
        $raw_target      = wp_normalize_path(rtrim((string) ABSPATH, '/\\') . '/' . ltrim($relative_wp_path, '/'));
        $real_target_raw = realpath(rtrim((string) ABSPATH, '/\\') . '/' . ltrim($relative_wp_path, '/'));
        $real_target     = $real_target_raw !== false ? wp_normalize_path($real_target_raw) : $raw_target;

        return $norm_frame === $real_target || wp_normalize_path($frame_file) === $raw_target;
    }

    /**
     * Record when WordPress Core verifies a user's password during authentic authentication.
     * Validates caller provenance to prevent third-party plugins from forging authentication events.
     *
     * @param bool       $check
     * @param string     $password
     * @param mixed      $hash
     * @param int|string $user_id
     * @return bool
     */
    public static function observe_verified_password_check($check, $password, $hash, $user_id = 0) {
        if ($check !== true || !is_numeric($user_id) || (int) $user_id <= 0 || !is_string($hash) || $hash === '') {
            return $check;
        }

        $uid = (int) $user_id;

        // Verify caller provenance: MUST be invoked by WordPress Core's wp_check_password()
        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace -- Cryptographic caller verification
        $frames         = debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 8);
        $own_file       = wp_normalize_path(__FILE__);
        $wpinc_rel      = defined('WPINC') ? trim((string) WPINC, '/') : 'wp-includes';
        $is_core_caller = false;

        for ($i = 0; $i < count($frames); $i++) {
            $file = isset($frames[$i]['file']) ? wp_normalize_path((string) $frames[$i]['file']) : '';

            // Skip observer's own frame if present
            if ($file === $own_file) {
                continue;
            }

            // Skip WordPress hook dispatcher frames
            if (
                self::matches_core_file_path($file, $wpinc_rel . '/class-wp-hook.php')
                || self::matches_core_file_path($file, $wpinc_rel . '/plugin.php')
            ) {
                continue;
            }

            // The direct caller invoking apply_filters('check_password', ...) must be exact canonical wp-includes/pluggable.php
            if (self::matches_core_file_path($file, $wpinc_rel . '/pluggable.php')) {
                $is_core_caller = true;
                break;
            }

            // If any other file (such as a third-party plugin or spoofed path) invoked the filter, reject immediately
            break;
        }

        if (!$is_core_caller) {
            return $check;
        }

        // Verify target user exists and the authenticated hash matches current user_pass
        $target_user = function_exists('get_userdata') ? get_userdata($uid) : null;
        if (!($target_user instanceof \WP_User) || !hash_equals((string) ($target_user->user_pass ?? ''), $hash)) {
            return $check;
        }

        // Record verified password authentication for both post-login activation cleanup and verified credential transitions
        $now = time();
        self::$verified_login_users[$uid] = $now;
        self::$verified_auth_users[$uid]  = $now;

        // Password rehash is only performed by WordPress Core if the hash actually needs rehashing.
        // In WordPress 6.8+, wp_password_needs_rehash($hash, $user_id) evaluates whether a hash needs migrating to modern bcrypt ($wp).
        // If wp_password_needs_rehash does not exist or returns false, Core will never invoke wp_set_password. Fail closed for user_pass writes.
        if (!function_exists('wp_password_needs_rehash') || !wp_password_needs_rehash($hash, $uid)) {
            return $check;
        }

        // Bind one-time authorization record strictly to user ID, expected rehash operation, and authenticated hash
        self::$verified_password_users[$uid] = [
            'operation'     => 'password_rehash',
            'original_hash' => $hash,
            'timestamp'     => time(),
        ];

        return $check;
    }

    /**
     * Record canonical WordPress auth cookie issuance inside wp_set_auth_cookie()
     * so subsequent post-auth cleanup inside wp_signon() is permitted without opening plugin writes.
     *
     * @param string $auth_cookie
     * @param int    $expire
     * @param int    $expiration
     * @param mixed  $user_id
     * @param string $scheme
     * @param string $token
     * @return void
     */
    public static function observe_verified_signon_cookie($auth_cookie, $expire = 0, $expiration = 0, $user_id = 0, $scheme = '', $token = ''): void {
        if (!is_numeric($user_id) || (int) $user_id <= 0) {
            return;
        }
        $uid = (int) $user_id;

        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace -- Cryptographic caller verification
        $frames    = debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 10);
        $own_file  = wp_normalize_path(__FILE__);
        $wpinc_rel = defined('WPINC') ? trim((string) WPINC, '/') : 'wp-includes';

        for ($i = 0; $i < count($frames); $i++) {
            $file = isset($frames[$i]['file']) ? wp_normalize_path((string) $frames[$i]['file']) : '';
            if (
                $file === $own_file
                || self::matches_core_file_path($file, $wpinc_rel . '/class-wp-hook.php')
                || self::matches_core_file_path($file, $wpinc_rel . '/plugin.php')
            ) {
                continue;
            }
            if (self::matches_core_file_path($file, $wpinc_rel . '/pluggable.php')) {
                self::$verified_login_users[$uid] = time();
            }
            break;
        }
    }

    /**
     * Record cryptographically verified internal authentication transitions from WebCare Pro 2FA / WebAuthn modules.
     */
    public static function observe_verified_internal_auth(int $user_id, string $method = '2fa'): void {
        if ($user_id <= 0 || !in_array($method, ['2fa', 'webauthn'], true)) {
            return;
        }

        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace -- Provenance check ensuring internal Auth callers only
        $frames       = debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 4);
        $caller_file  = isset($frames[1]['file']) ? wp_normalize_path(realpath((string) $frames[1]['file']) ?: (string) $frames[1]['file']) : '';
        $allowed_2fa  = wp_normalize_path(dirname(__DIR__, 2) . '/Auth/TwoFactorAuth.php');
        $allowed_fido = wp_normalize_path(dirname(__DIR__, 2) . '/Auth/WebAuthnManager.php');
        $ok_caller    = ($method === '2fa' && $caller_file === $allowed_2fa)
            || ($method === 'webauthn' && $caller_file === $allowed_fido);

        if (!$ok_caller) {
            return;
        }

        $now = time();
        self::$verified_auth_users[$user_id]  = $now;
        self::$verified_login_users[$user_id] = $now;
    }

    /**
     * Allow explicitly opted-in passwordless/SSO authentication transitions during `wp_login`.
     * Never grants credential-mutation authority from bare `wp_set_auth_cookie()` calls.
     *
     * @param string   $user_login
     * @param \WP_User|mixed $user
     */
    public static function observe_verified_wp_login(string $user_login, $user = null): void {
        if (!($user instanceof \WP_User) || (int) $user->ID <= 0) {
            return;
        }
        $uid = (int) $user->ID;
        if (
            function_exists('apply_filters')
            && (bool) apply_filters('webcareproscan_rasp_verified_auth_transition', false, $uid, $user_login, $user)
        ) {
            $now = time();
            self::$verified_auth_users[$uid]  = $now;
            self::$verified_login_users[$uid] = $now;
        }
    }

    /**
     * Record when WordPress Core validates a password reset key for a target WP_User.
     * Validates caller provenance to prevent third-party plugins from forging reset events.
     *
     * @param mixed              $errors
     * @param \WP_User|\WP_Error $user
     * @return void
     */
    public static function observe_verified_password_reset($errors, $user): void {
        if (!($user instanceof \WP_User) || (int) $user->ID <= 0 || ($errors instanceof \WP_Error && $errors->has_errors())) {
            return;
        }

        $uid          = (int) $user->ID;
        $existing_key = isset($user->user_activation_key) ? trim((string) $user->user_activation_key) : '';
        if ($existing_key === '') {
            return;
        }

        // Verify caller provenance: MUST originate from authentic Core wp-login.php, user.php, or WooCommerce
        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace -- Cryptographic caller verification
        $frames               = debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 8);
        $own_file             = wp_normalize_path(__FILE__);
        $canonical_hook       = defined('ABSPATH') && defined('WPINC') ? wp_normalize_path(ABSPATH . WPINC . '/class-wp-hook.php') : '';
        $canonical_plugin     = defined('ABSPATH') && defined('WPINC') ? wp_normalize_path(ABSPATH . WPINC . '/plugin.php') : '';
        $canonical_login      = defined('ABSPATH') ? wp_normalize_path(ABSPATH . 'wp-login.php') : '';
        $canonical_user       = defined('ABSPATH') && defined('WPINC') ? wp_normalize_path(ABSPATH . WPINC . '/user.php') : '';
        $canonical_wc_handler = defined('WP_PLUGIN_DIR') ? wp_normalize_path(WP_PLUGIN_DIR . '/woocommerce/includes/class-wc-form-handler.php') : '';
        $is_valid_caller      = false;

        for ($i = 0; $i < count($frames); $i++) {
            $file = isset($frames[$i]['file']) ? wp_normalize_path((string) $frames[$i]['file']) : '';

            // Skip observer's own frame if present
            if ($file === $own_file) {
                continue;
            }

            // Skip WordPress hook dispatcher frames
            if ($file === $canonical_hook || $file === $canonical_plugin) {
                continue;
            }

            if (
                ($canonical_login !== '' && $file === $canonical_login)
                || ($canonical_user !== '' && $file === $canonical_user)
                || ($canonical_wc_handler !== '' && $file === $canonical_wc_handler)
            ) {
                $is_valid_caller = true;
                break;
            }

            // If any other file (such as a third-party plugin or spoofed path) invoked the hook, reject immediately
            break;
        }

        if (!$is_valid_caller) {
            return;
        }

        // Bind one-time authorization record to user ID and exact activation key
        self::$verified_reset_users[$uid] = [
            'activation_key' => $existing_key,
            'timestamp'      => time(),
        ];
    }

    public function get_settings_defaults(): array {
        return [
            'waf_nextgen_sql_rasp_enabled'  => true,
            'waf_nextgen_sql_rasp_auto_ban' => false,
        ];
    }

    public function get_settings_schema(): array {
        return [
            'waf_nextgen_sql_rasp_enabled' => [
                'default' => true,
                'type'    => 'bool',
                'label'   => did_action('init') ? __('Runtime SQL Query AST RASP Guard', 'webcare-pro-security') : 'Runtime SQL Query AST RASP Guard',
            ],
            'waf_nextgen_sql_rasp_auto_ban' => [
                'default' => false,
                'type'    => 'bool',
                'label'   => did_action('init') ? __('Auto-Ban SQL RASP Offenders on Cloudflare Edge', 'webcare-pro-security') : 'Auto-Ban SQL RASP Offenders on Cloudflare Edge',
            ],
        ];
    }

    public function get_rest_routes(): array {
        return [
            [
                'route'    => '/nextgen/sql-rasp-events',
                'methods'  => 'GET',
                'callback' => static function () {
                    $events = self::get_recorded_events();
                    return new \WP_REST_Response([
                        'success' => true,
                        'events'  => $events,
                    ], 200);
                },
            ],
        ];
    }

    public function get_cron_tasks(): array {
        return [];
    }

    public function get_mcp_tools(): array {
        return [
            [
                'name'        => 'webcareproscan_get_sql_rasp_events',
                'description' => 'List intercepted zero-day SQL injection AST anomalies caught inside WordPress query RASP.',
                'category'    => 'read',
                'isMutating'  => false,
                'inputSchema' => ['type' => 'object', 'properties' => new \stdClass()],
                'handler'     => static function () {
                    $events = self::get_recorded_events();
                    return [
                        'isError' => false,
                        'content' => [[
                            'type' => 'text',
                            'text' => (string) wp_json_encode(['events' => $events]),
                        ]],
                    ];
                },
            ],
        ];
    }

    /**
     * Evaluate whether current request satisfies the strict 3-gate guest plugin surface check.
     * Always evaluates zero-cost URI and runtime checks BEFORE invoking WordPress user/DB lookups.
     */
    public static function is_guest_plugin_surface(): bool {
        return self::guest_surface(null);
    }

    private static function guest_surface(?string $whitelist): bool {
        if ((defined('WP_CLI') && WP_CLI) || (function_exists('wp_doing_cron') && wp_doing_cron()) || (function_exists('wp_installing') && wp_installing())) {
            return false;
        }

        // Loopback interfaces and host server outbound IP addresses (never unconfigured proxy peers) are internal surfaces
        $client_ip = class_exists(FirewallEngine::class) ? FirewallEngine::get_client_ip() : (isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '');
        if ($client_ip !== '' && class_exists(FirewallEngine::class)) {
            if (FirewallEngine::is_server_origin_or_loopback($client_ip) || FirewallEngine::is_ip_whitelisted($client_ip, $whitelist)) {
                return false;
            }
        }

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Raw URI routing path requires multi-pass decoding without percent octet distortion
        $raw_request_uri = isset($_SERVER['REQUEST_URI']) ? (string) wp_unslash($_SERVER['REQUEST_URI']) : '';
        $request_uri = str_replace(["\0", "\r", "\n"], '', $raw_request_uri);
        $request_path = (string) (wp_parse_url($request_uri, PHP_URL_PATH) ?? '');
        $path_candidates = [$request_path];
        foreach (['PATH_INFO', 'PHP_SELF'] as $server_path_key) {
            if (isset($_SERVER[$server_path_key])) {
                // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Server routing paths require multi-pass decoding without percent octet distortion
                $server_val = str_replace(["\0", "\r", "\n"], '', (string) wp_unslash($_SERVER[$server_path_key]));
                if ($server_val !== '') {
                    $path_candidates[] = $server_val;
                }
            }
        }

        $normalized_paths = array_map(static function (string $path): string {
            $path = strtolower((string) (wp_parse_url($path, PHP_URL_PATH) ?? $path));
            $path = FirewallEngine::normalize_inspect_value($path);
            return (string) preg_replace('#/+#', '/', $path);
        }, $path_candidates);
        $has_ajax_surface = false;
        $has_rest_surface = false;
        $has_xmlrpc_surface = false;
        foreach ($normalized_paths as $path) {
            $has_ajax_surface = $has_ajax_surface || strpos($path, 'admin-ajax.php') !== false || strpos($path, 'admin-post.php') !== false;
            $has_rest_surface = $has_rest_surface || strpos($path, '/wp-json/') !== false;
            $has_xmlrpc_surface = $has_xmlrpc_surface || (bool) preg_match('#(?:^|/)xmlrpc\.php(?:/|$)#', $path);
        }

        $path_rest_route = '';
        foreach ($normalized_paths as $path) {
            if (preg_match('#/wp-json(/[^?]+)#i', $path, $route_match)) {
                $path_rest_route = '/' . trim($route_match[1], '/');
                break;
            }
        }
        $rest_route = $path_rest_route !== ''
            ? $path_rest_route
            : (class_exists(FirewallEngine::class) ? FirewallEngine::resolve_normalized_rest_route($request_uri) : '');
        $is_webcare_rest_route = str_starts_with(strtolower($rest_route), '/webcare-pro-security/');
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only routing check for WooCommerce AJAX surface.
        $has_wc_ajax_surface = isset($_GET['wc-ajax']) && is_string($_GET['wc-ajax']) && $_GET['wc-ajax'] !== '';
        $is_frontend_public_route = !function_exists('is_admin') || !is_admin();
        $is_target_surface = $has_ajax_surface
            || $has_xmlrpc_surface
            || $has_wc_ajax_surface
            || ($has_rest_surface && !$is_webcare_rest_route)
            || ($rest_route !== '' && !$is_webcare_rest_route)
            || ($is_frontend_public_route && !$is_webcare_rest_route);
        if (!$is_target_surface) {
            return false;
        }

        if ((defined('DOING_CRON') && DOING_CRON) || (defined('WP_CLI') && WP_CLI)) {
            if (!\WebCareProScanner\Firewall\DeclarativePatchVerifier::is_test_context()) {
                return false;
            }
        }

        // Authentication can issue queries before WordPress has resolved the current user.
        // Inspect them as unauthenticated instead of starting authentication again.
        if (doing_filter('determine_current_user')) {
            return true;
        }

        if (function_exists('is_user_logged_in') && is_user_logged_in()) {
            if (function_exists('current_user_can') && current_user_can('manage_options')) {
                return false;
            }
            if (class_exists(FirewallEngine::class) && (FirewallEngine::is_authenticated_administrator() || FirewallEngine::is_trusted_plugin_check_or_cli_runtime())) {
                return false;
            }
        } elseif (class_exists(FirewallEngine::class)) {
            if (FirewallEngine::is_authenticated_administrator() || FirewallEngine::is_trusted_plugin_check_or_cli_runtime()) {
                return false;
            }
        }

        return true;
    }

    /**
     * Request-scoped cache of normalized query shape verdicts to accelerate repeated SELECTs.
     *
     * @var array<string, string|null>
     */
    private static array $query_shape_cache = [];

    /**
     * Reset query shape cache.
     */
    public static function reset_query_shape_cache(): void {
        self::$query_shape_cache = [];
    }

    /**
     * Single-pass lexical SQL skeletonizer: strips string literals FIRST before unwrapping
     * conditional comments and stripping standard SQL comments. Prevents block-comment tokens
     * inside quotes from swallowing live SQL keywords between separate string literals.
     *
     * @param string $sql
     * @param bool   $mask_string_literals When true (default), replaces quoted string literals with `''`.
     */
    public static function normalize_sql_skeleton(string $sql, bool $mask_string_literals = true, bool $space_comments = true): string {
        $len        = strlen($sql);
        $i          = 0;
        $out        = '';
        $cond_depth = 0;

        while ($i < $len) {
            $ch = $sql[$i];

            if ($ch === '\'' || $ch === '"') {
                $quote     = $ch;
                $lit_start = $i;
                $i++;
                while ($i < $len) {
                    $c = $sql[$i];
                    if ($c === '\\') {
                        $i = min($len, $i + 2);
                        continue;
                    }
                    if ($c === $quote) {
                        if (($i + 1) < $len && $sql[$i + 1] === $quote) {
                            $i += 2;
                            continue;
                        }
                        $i++;
                        break;
                    }
                    $i++;
                }
                $out .= $mask_string_literals ? "''" : substr($sql, $lit_start, $i - $lit_start);
                continue;
            }

            if ($ch === '`') {
                $out .= '`';
                $i++;
                while ($i < $len) {
                    $c = $sql[$i];
                    $out .= $c;
                    if ($c === '`') {
                        if (($i + 1) < $len && $sql[$i + 1] === '`') {
                            $out .= '`';
                            $i += 2;
                            continue;
                        }
                        $i++;
                        break;
                    }
                    $i++;
                }
                continue;
            }

            if ($ch === '/' && ($i + 2) < $len && $sql[$i + 1] === '*' && $sql[$i + 2] === '!') {
                $i += 3;
                while ($i < $len && ctype_digit($sql[$i])) {
                    $i++;
                }
                $out .= ' ';
                $cond_depth++;
                continue;
            }

            if ($cond_depth > 0 && $ch === '*' && ($i + 1) < $len && $sql[$i + 1] === '/') {
                $i += 2;
                $out .= ' ';
                $cond_depth--;
                continue;
            }

            if ($ch === '/' && ($i + 1) < $len && $sql[$i + 1] === '*') {
                $i += 2;
                $end = strpos($sql, '*/', $i);
                $i   = ($end === false) ? $len : ($end + 2);
                if ($space_comments) {
                    $out .= ' ';
                }
                continue;
            }

            if ($ch === '#') {
                $end = strpos($sql, "\n", $i + 1);
                $i   = ($end === false) ? $len : ($end + 1);
                $out .= ' ';
                continue;
            }

            if ($ch === '-' && ($i + 1) < $len && $sql[$i + 1] === '-' && (($i + 2) === $len || in_array($sql[$i + 2], [' ', "\t", "\r", "\n", "\x0b", "\x0c"], true))) {
                $end = strpos($sql, "\n", min($len, $i + 2));
                $i   = ($end === false) ? $len : ($end + 1);
                $out .= ' ';
                continue;
            }

            $out .= $ch;
            $i++;
        }

        return $out;
    }

    /**
     * Pure testable SQL AST anomaly analyzer (strips quoted literals before structural checks).
     *
     * @param string $sql
     * @return string|null Anomaly identifier if dangerous AST construct found, null otherwise.
     */
    public static function detect_sql_anomaly(string $sql): ?string {
        global $wpdb;

        $trimmed = trim($sql);
        if ($trimmed === '') {
            return null;
        }

        // Fast-path caching: Check parameterized query shape fingerprint for idempotent SELECTs
        $is_select = str_starts_with(strtoupper($trimmed), 'SELECT');
        $cache_key = '';
        if ($is_select && strlen($trimmed) < 2048) {
            $cache_key = md5((string) preg_replace("/'(?:\\\\.|''|[^'\\\\])*'|\"(?:\\\\.|\"\"|[^\"\\\\])*\"|\b\d+\b/", '?', $trimmed));
            if (array_key_exists($cache_key, self::$query_shape_cache)) {
                return self::$query_shape_cache[$cache_key];
            }
        }

        $prefix       = isset($wpdb->prefix) ? (string) $wpdb->prefix : 'wp_';
        $users_tbl    = isset($wpdb->users) ? preg_quote($wpdb->users, '/') : preg_quote($prefix . 'users', '/');
        $usermeta_tbl = isset($wpdb->usermeta) ? preg_quote($wpdb->usermeta, '/') : preg_quote($prefix . 'usermeta', '/');
        $options_tbl  = isset($wpdb->options) ? preg_quote($wpdb->options, '/') : preg_quote($prefix . 'options', '/');
        $posts_tbl    = isset($wpdb->posts) ? preg_quote($wpdb->posts, '/') : preg_quote($prefix . 'posts', '/');
        $wc_orders    = preg_quote($prefix . 'wc_orders', '/');
        $wc_keys      = preg_quote($prefix . 'woocommerce_api_keys', '/');

        // Never block if currently inside an internal plugin operation (never exempt by query prefix)
        if (self::$internal_query_depth > 0) {
            return null;
        }

        // Single-pass lexical SQL skeletonizer: mask string literals FIRST before stripping comments
        // so `'/*' ... '*/'` cannot conceal UNION SELECT between two literals.
        // Check spaced comments first (catches `UNION/*x*/SELECT`), then collapsed comments (catches `UN/**/ION SEL/**/ECT`).
        $skeleton_spaced    = self::normalize_sql_skeleton($trimmed, true, true);
        $skeleton_collapsed = str_contains($trimmed, '/*') ? self::normalize_sql_skeleton($trimmed, true, false) : $skeleton_spaced;
        $uncommented        = self::normalize_sql_skeleton($trimmed, false, true);

        // 1. Cross-table UNION SELECT / UNION (SELECT) / UNION TABLE (MySQL 8+) touching credential, options, or WooCommerce sensitive tables
        $union_rx = '/(?:^|[^a-z_]|[\d.eE])UNION(?:\s+|\()+(?:(?:ALL|DISTINCT)(?:\s+|\()+)?(?:SELECT|TABLE)\b/i';
        $tbl_rx   = '/\b(?:' . $users_tbl . '|' . $usermeta_tbl . '|' . $options_tbl . '|' . $wc_orders . '|' . $wc_keys . ')\b/i';
        if ((preg_match($union_rx, $skeleton_spaced) && preg_match($tbl_rx, $skeleton_spaced))
            || ($skeleton_collapsed !== $skeleton_spaced && preg_match($union_rx, $skeleton_collapsed) && preg_match($tbl_rx, $skeleton_collapsed))
        ) {
            return 'UNION_SELECT_CREDENTIAL_TABLE';
        }
        $skeleton = $skeleton_spaced;

        // 2. INFORMATION_SCHEMA metadata probing or time/file SQLi primitives in unquoted SQL skeleton
        if (preg_match('/(?<![a-zA-Z0-9_])`?INFORMATION_SCHEMA`?\s*\.\s*`?(?:TABLES|COLUMNS|SCHEMATA|USER_PRIVILEGES)`?(?![a-zA-Z0-9_])/i', $skeleton)) {
            if (self::is_legitimate_security_or_core_caller() || self::is_safe_single_table_existence_check($skeleton, $uncommented)) {
                return null;
            }
            return 'INFORMATION_SCHEMA_PROBE';
        }
        if (preg_match('/\b(?:SLEEP|BENCHMARK|PG_SLEEP)\s*\(/i', $skeleton)) {
            return 'TIME_BLIND_SQL_FUNCTION';
        }
        // Context-sensitive GET_LOCK detection:
        // MySQL advisory locks (e.g. "SELECT GET_LOCK('lock_name', 10)") are legitimately used by plugins for concurrency.
        // Only flag GET_LOCK when chained into injection logic (WHERE/AND/OR/UNION/CASE/WHEN/IF/HAVING) or boolean comparisons.
        if (preg_match('/\b(?:AND|OR|UNION|CASE|WHEN|IF|HAVING)\b[\s\S]*?\bGET_LOCK\s*\(/i', $skeleton)
            || preg_match('/\bGET_LOCK\s*\([\s\S]*?\)\s*(?:AND|OR|=|!=|<|>|IS|LIKE)/i', $skeleton)
        ) {
            return 'TIME_BLIND_SQL_FUNCTION';
        }
        if (preg_match('/\bLOAD_FILE\s*\(/i', $skeleton) || preg_match('/\bINTO\s+(?:OUT|DUMP)FILE\b/i', $skeleton)) {
            return 'FILE_IO_SQLI_PRIMITIVE';
        }

        // Stacked queries execution attempt (e.g., ; DROP TABLE ... or ; UPDATE ...)
        if (preg_match('/;\s*(?:DROP\s+(?:TABLE|DATABASE)|ALTER\s+TABLE|TRUNCATE\s+TABLE|UPDATE\s+|INSERT\s+INTO|REPLACE\s+INTO|DELETE\s+FROM|CREATE\s+USER|GRANT\s+)\b/i', $skeleton)) {
            return 'STACKED_QUERY_ATTEMPT';
        }

        // Error-based SQL injection extraction primitives (EXTRACTVALUE, UPDATEXML, MySQL 8 GTID/Geo/EXP, FLOOR(RAND()))
        if (preg_match('/\b(?:EXTRACTVALUE|UPDATEXML|GTID_SUBSET|GTID_SUBTRACT|ST_LatFromGeoHash|ST_LongFromGeoHash|ST_PointFromGeoHash)\s*\(/i', $skeleton)
            || preg_match('/\bEXP\s*\(\s*~\s*\(\s*SELECT\b/i', $skeleton)
            || (preg_match('/\bFLOOR\s*\(\s*RAND\s*\(/i', $skeleton) && preg_match('/\bCOUNT\s*\(/i', $skeleton))
        ) {
            return 'ERROR_BASED_SQLI_PRIMITIVE';
        }

        // 3. Critical privilege / sensitive-table mutations using structural DML parser (CTEs, modifiers, multi-table JOINs, schema-qualified tables)
        $raw_users_tbl    = isset($wpdb->users) ? (string) $wpdb->users : $prefix . 'users';
        $raw_usermeta_tbl = isset($wpdb->usermeta) ? (string) $wpdb->usermeta : $prefix . 'usermeta';
        $raw_options_tbl  = isset($wpdb->options) ? (string) $wpdb->options : $prefix . 'options';
        $raw_posts_tbl    = isset($wpdb->posts) ? (string) $wpdb->posts : $prefix . 'posts';

        $dml = self::parse_outer_dml_statement($skeleton);
        if (!empty($dml['cte_overflow'])) {
            return 'OVERSIZED_DML_CTE_LIMIT';
        }
        if (!empty($dml['has_cte']) && (!empty($dml['incomplete']) || !empty($dml['truncated']))) {
            return 'OVERSIZED_OR_INCOMPLETE_CTE_DML';
        }

        $dml_verb   = (string) ($dml['verb'] ?? '');
        $dml_tables = !empty($dml['tables'])
            ? $dml['tables']
            : (!empty($dml['table']) ? [(string) $dml['table']] : []);

        if ($dml_verb !== '' && in_array($dml_verb, ['INSERT', 'REPLACE', 'UPDATE', 'DELETE'], true)) {
            $sensitive_hit_in_raw = preg_match(
                '/\b(?:' . preg_quote($raw_users_tbl, '/') . '|' . preg_quote($raw_usermeta_tbl, '/') . '|' . preg_quote($raw_options_tbl, '/') . ')\b/i',
                $skeleton
            ) === 1;

            if (!empty($dml['incomplete']) || !empty($dml['truncated'])) {
                $incomplete_update_target = ($dml_verb === 'UPDATE' && empty($dml['is_update_set']));
                $posts_delete_hit         = ($dml_verb === 'DELETE' && preg_match('/\b' . preg_quote($raw_posts_tbl, '/') . '\b/i', $skeleton) === 1);
                if (empty($dml_tables) || $incomplete_update_target || $sensitive_hit_in_raw || $posts_delete_hit) {
                    return 'OVERSIZED_OR_INCOMPLETE_DML';
                }
            }

            foreach ($dml_tables as $dml_table) {
                $dml_table = (string) $dml_table;
                if (strcasecmp($dml_table, $raw_users_tbl) === 0) {
                    if (self::is_legitimate_users_table_mutation($trimmed)) {
                        return null;
                    }
                    return 'UNAUTH_USERS_TABLE_MUTATION';
                }

                if (
                    strcasecmp($dml_table, $raw_usermeta_tbl) === 0
                    && !self::is_legitimate_usermeta_table_mutation($uncommented, $dml_verb, $dml)
                ) {
                    return 'UNAUTH_USERMETA_PRIVILEGE_MUTATION';
                }

                if (
                    strcasecmp($dml_table, $raw_options_tbl) === 0
                    && self::is_critical_options_table_mutation($uncommented, $dml_verb, count($dml_tables))
                    && !self::is_verified_authenticated_editor_core_option_write($uncommented)
                    && !self::is_verified_authenticated_editorial_plugin_option_cleanup($uncommented, $dml_verb)
                ) {
                    return 'UNAUTH_CRITICAL_OPTION_SQL_MUTATION';
                }

                if (
                    $dml_verb === 'DELETE'
                    && strcasecmp($dml_table, $raw_posts_tbl) === 0
                    && empty($dml['has_top_level_where'])
                ) {
                    return 'UNAUTH_MASS_POST_DELETE';
                }
            }
        }

        if ($cache_key !== '') {
            if (count(self::$query_shape_cache) >= 512) {
                self::$query_shape_cache = [];
            }
            self::$query_shape_cache[$cache_key] = null;
        }

        return null;
    }

    /**
     * Bounded structural parser for outer MySQL 8.4 DML statements.
     *
     * Handles leading nested/recursive CTEs (`WITH [RECURSIVE] ... AS (...)`),
     * valid DML modifiers (`LOW_PRIORITY`, `DELAYED`, `HIGH_PRIORITY`, `QUICK`, `IGNORE`),
     * multi-table UPDATE/DELETE target & JOIN lists (`JOIN`, comma joins, `USING`),
     * optional `INTO`/`FROM`, quoted/schema-qualified tables, top-level `WHERE`,
     * and explicit `incomplete` / `truncated` / `cte_overflow` parser-limit flags.
     *
     * @param string $skeleton Lexical SQL skeleton produced by normalize_sql_skeleton(..., true).
     * @return array{
     *     verb:string,
     *     table:string,
     *     tables:list<string>,
     *     schema:string,
     *     schemas:list<string>,
     *     has_cte:bool,
     *     has_modifiers:bool,
     *     has_top_level_where:bool,
     *     is_update_set:bool,
     *     incomplete:bool,
     *     truncated:bool,
     *     cte_overflow:bool
     * }|array{}
     */
    public static function parse_outer_dml_statement(string $skeleton): array {
        $len = strlen($skeleton);
        if ($len === 0) {
            return [];
        }

        // Tokenize structural words, backtick/double-quoted identifiers, parens, dots, commas, semicolons.
        $tokens       = [];
        $i            = 0;
        $max_scan     = min($len, 65536);
        $truncated    = ($len > 65536);
        $cte_overflow = false;

        while ($i < $max_scan) {
            $ch = $skeleton[$i];
            if ($ch === ' ' || $ch === "\t" || $ch === "\n" || $ch === "\r") {
                $i++;
                continue;
            }
            if ($ch === '(' || $ch === ')' || $ch === ',' || $ch === '.' || $ch === ';') {
                $tokens[] = ['type' => 'punct', 'val' => $ch];
                $i++;
                continue;
            }
            if ($ch === '`') {
                $i++;
                $ident = '';
                while ($i < $max_scan) {
                    if ($skeleton[$i] === '`') {
                        if ($i + 1 < $max_scan && $skeleton[$i + 1] === '`') {
                            $ident .= '`';
                            $i += 2;
                            continue;
                        }
                        $i++;
                        break;
                    }
                    $ident .= $skeleton[$i];
                    $i++;
                }
                $tokens[] = ['type' => 'ident', 'val' => $ident];
                continue;
            }
            if (ctype_alpha($ch) || $ch === '_') {
                $start = $i;
                while ($i < $max_scan && (ctype_alnum($skeleton[$i]) || $skeleton[$i] === '_' || $skeleton[$i] === '$')) {
                    $i++;
                }
                $word     = substr($skeleton, $start, $i - $start);
                $tokens[] = ['type' => 'word', 'val' => strtoupper($word), 'raw' => $word];
                continue;
            }
            $i++;
        }

        $count = count($tokens);
        if ($count === 0) {
            return [];
        }

        $incomplete_result = static function (bool $has_cte, bool $truncated_flag, bool $cte_overflow_flag, string $verb = ''): array {
            return [
                'verb'                => $verb,
                'table'               => '',
                'tables'              => [],
                'schema'              => '',
                'schemas'             => [],
                'has_cte'             => $has_cte,
                'has_modifiers'       => false,
                'has_top_level_where' => false,
                'is_update_set'       => false,
                'incomplete'          => true,
                'truncated'           => $truncated_flag,
                'cte_overflow'        => $cte_overflow_flag,
            ];
        };

        $idx           = 0;
        $has_cte       = false;
        $has_modifiers = false;

        // Skip leading MySQL 8.4 WITH [RECURSIVE] cte_name [(cols)] AS (...) chain cleanly
        if ($tokens[0]['type'] === 'word' && $tokens[0]['val'] === 'WITH') {
            $has_cte = true;
            $idx     = 1;
            if ($idx < $count && $tokens[$idx]['type'] === 'word' && $tokens[$idx]['val'] === 'RECURSIVE') {
                $idx++;
            }

            $cte_guard = 0;
            while ($idx < $count && $cte_guard < 32) {
                $cte_guard++;
                $found_as = false;
                // Consume CTE alias + optional column list before AS (...)
                while ($idx < $count) {
                    if ($tokens[$idx]['type'] === 'punct' && $tokens[$idx]['val'] === '(') {
                        $depth = 1;
                        $idx++;
                        while ($idx < $count && $depth > 0) {
                            if ($tokens[$idx]['type'] === 'punct') {
                                if ($tokens[$idx]['val'] === '(') {
                                    $depth++;
                                } elseif ($tokens[$idx]['val'] === ')') {
                                    $depth--;
                                }
                            }
                            $idx++;
                        }
                        if ($depth !== 0) {
                            return $incomplete_result(true, $truncated, false);
                        }
                        continue;
                    }
                    if ($tokens[$idx]['type'] === 'word' && $tokens[$idx]['val'] === 'AS') {
                        $found_as = true;
                        $idx++;
                        break;
                    }
                    if ($tokens[$idx]['type'] === 'punct' && $tokens[$idx]['val'] === ';') {
                        return [];
                    }
                    $idx++;
                }

                if (!$found_as) {
                    return $incomplete_result(true, $truncated, false);
                }

                // Consume CTE body parenthesized block (handling arbitrary nesting)
                if ($idx >= $count || $tokens[$idx]['type'] !== 'punct' || $tokens[$idx]['val'] !== '(') {
                    return $incomplete_result(true, $truncated, false);
                }
                $depth = 1;
                $idx++;
                while ($idx < $count && $depth > 0) {
                    if ($tokens[$idx]['type'] === 'punct') {
                        if ($tokens[$idx]['val'] === '(') {
                            $depth++;
                        } elseif ($tokens[$idx]['val'] === ')') {
                            $depth--;
                        }
                    }
                    $idx++;
                }
                if ($depth !== 0) {
                    return $incomplete_result(true, $truncated, false);
                }

                if ($idx < $count && $tokens[$idx]['type'] === 'punct' && $tokens[$idx]['val'] === ',') {
                    $idx++;
                    if ($cte_guard >= 32) {
                        $cte_overflow = true;
                        return $incomplete_result(true, $truncated, true);
                    }
                    continue;
                }
                break;
            }

            if ($idx < $count && $cte_guard >= 32 && ($tokens[$idx]['type'] !== 'word' || !in_array($tokens[$idx]['val'], ['SELECT', 'INSERT', 'REPLACE', 'UPDATE', 'DELETE', 'VALUES', 'TABLE'], true))) {
                $cte_overflow = true;
                return $incomplete_result(true, $truncated, true);
            }
        }

        if ($idx >= $count || $tokens[$idx]['type'] !== 'word') {
            return $has_cte ? $incomplete_result(true, $truncated, $cte_overflow) : [];
        }

        $verb = $tokens[$idx]['val'];
        if (!in_array($verb, ['INSERT', 'REPLACE', 'UPDATE', 'DELETE'], true)) {
            if ($has_cte && $truncated && !in_array($verb, ['SELECT', 'VALUES', 'TABLE'], true)) {
                return $incomplete_result(true, true, $cte_overflow);
            }
            return [];
        }
        $idx++;

        // Consume MySQL DML priority/safety modifiers and optional INTO / FROM keywords
        $allowed_mods = match ($verb) {
            'INSERT'  => ['LOW_PRIORITY', 'DELAYED', 'HIGH_PRIORITY', 'IGNORE', 'INTO'],
            'REPLACE' => ['LOW_PRIORITY', 'DELAYED', 'INTO'],
            'UPDATE'  => ['LOW_PRIORITY', 'IGNORE'],
            'DELETE'  => ['LOW_PRIORITY', 'QUICK', 'IGNORE', 'FROM'],
        };

        $priority_mods = ['LOW_PRIORITY', 'DELAYED', 'HIGH_PRIORITY', 'QUICK', 'IGNORE'];
        $saw_from      = false;
        while ($idx < $count && $tokens[$idx]['type'] === 'word' && in_array($tokens[$idx]['val'], $allowed_mods, true)) {
            if (in_array($tokens[$idx]['val'], $priority_mods, true)) {
                $has_modifiers = true;
            }
            if ($verb === 'DELETE' && $tokens[$idx]['val'] === 'FROM') {
                $saw_from = true;
            }
            $idx++;
        }

        // Parse [schema.]table identifiers cleanly across single-table and multi-table JOIN/comma/USING syntax
        $read_ident = static function (array $tok): string {
            if ($tok['type'] === 'ident') {
                return $tok['val'];
            }
            if ($tok['type'] === 'word') {
                return (string) ($tok['raw'] ?? $tok['val']);
            }
            return '';
        };

        $non_table_keywords = [
            'INNER', 'LEFT', 'RIGHT', 'FULL', 'OUTER', 'CROSS', 'NATURAL',
            'JOIN', 'STRAIGHT_JOIN', 'ON', 'USING', 'WHERE', 'SET', 'VALUES',
            'VALUE', 'SELECT', 'WITH', 'FROM', 'INTO', 'AS', 'PARTITION',
            'LATERAL', 'ONLY', 'LOW_PRIORITY', 'DELAYED', 'HIGH_PRIORITY',
            'QUICK', 'IGNORE', 'USE', 'FORCE', 'INDEX', 'KEY', 'FOR',
            'ORDER', 'BY', 'GROUP', 'HAVING', 'LIMIT', 'OFFSET', 'AND', 'OR',
        ];

        $read_table_ref = static function () use (&$idx, $count, $tokens, $read_ident, $non_table_keywords): ?array {
            if ($idx >= $count) {
                return null;
            }
            $tok = $tokens[$idx];
            if ($tok['type'] === 'word' && in_array($tok['val'], $non_table_keywords, true)) {
                return null;
            }
            $first = $read_ident($tok);
            if ($first === '') {
                return null;
            }
            $idx++;
            $schema = '';
            $table  = $first;
            if (
                $idx + 1 < $count
                && $tokens[$idx]['type'] === 'punct'
                && $tokens[$idx]['val'] === '.'
            ) {
                $second = $read_ident($tokens[$idx + 1]);
                if ($second !== '' && $second !== '*') {
                    $schema = $first;
                    $table  = $second;
                    $idx += 2;
                }
            }
            return ['schema' => $schema, 'table' => $table];
        };

        $tables       = [];
        $schemas      = [];
        $from_tables  = [];
        $from_schemas = [];
        $push_ref     = static function (array $ref, bool $in_from) use (&$tables, &$schemas, &$from_tables, &$from_schemas): void {
            if ($ref['table'] !== '' && !in_array($ref['table'], $tables, true)) {
                $tables[] = $ref['table'];
            }
            if ($ref['schema'] !== '' && !in_array($ref['schema'], $schemas, true)) {
                $schemas[] = $ref['schema'];
            }
            if ($in_from) {
                if ($ref['table'] !== '' && !in_array($ref['table'], $from_tables, true)) {
                    $from_tables[] = $ref['table'];
                }
                if ($ref['schema'] !== '' && !in_array($ref['schema'], $from_schemas, true)) {
                    $from_schemas[] = $ref['schema'];
                }
            }
        };

        $is_update_set       = false;
        $has_top_level_where = false;

        if ($verb === 'INSERT' || $verb === 'REPLACE') {
            $first_ref = $read_table_ref();
            if ($first_ref === null) {
                return $incomplete_result($has_cte, $truncated, $cte_overflow, $verb);
            }
            $push_ref($first_ref, false);
        } else {
            // UPDATE / DELETE multi-table table_references walker
            $expect_table = true;
            $paren_kinds  = [];

            while ($idx < $count) {
                $tok   = $tokens[$idx];
                $depth = count($paren_kinds);
                $in_expr = ($depth > 0 && $paren_kinds[$depth - 1] === 'expr');

                if ($tok['type'] === 'punct') {
                    if ($tok['val'] === ';') {
                        break;
                    }
                    if ($tok['val'] === '(') {
                        if ($in_expr || !$expect_table) {
                            $paren_kinds[] = 'expr';
                        } else {
                            $next_tok = ($idx + 1 < $count) ? $tokens[$idx + 1] : null;
                            $is_subq  = ($next_tok && $next_tok['type'] === 'word' && in_array($next_tok['val'], ['SELECT', 'WITH'], true));
                            if ($is_subq) {
                                $paren_kinds[] = 'expr';
                                $expect_table  = false;
                            } else {
                                $paren_kinds[] = 'join';
                            }
                        }
                        $idx++;
                        continue;
                    }
                    if ($tok['val'] === ')') {
                        if (!empty($paren_kinds)) {
                            array_pop($paren_kinds);
                        }
                        $idx++;
                        continue;
                    }
                    if ($tok['val'] === ',' && !$in_expr) {
                        $expect_table = true;
                        $idx++;
                        continue;
                    }
                    $idx++;
                    continue;
                }

                if ($in_expr) {
                    $idx++;
                    continue;
                }

                $wval = ($tok['type'] === 'word') ? $tok['val'] : '';

                if ($depth === 0) {
                    if ($verb === 'UPDATE' && $wval === 'SET') {
                        $is_update_set = true;
                        $idx++;
                        break;
                    }
                    if ($verb === 'DELETE' && in_array($wval, ['WHERE', 'ORDER', 'LIMIT'], true)) {
                        if ($wval === 'WHERE') {
                            $has_top_level_where = true;
                        }
                        break;
                    }
                }

                if ($verb === 'DELETE' && $depth === 0 && $wval === 'FROM') {
                    $saw_from     = true;
                    $expect_table = true;
                    $idx++;
                    continue;
                }

                if ($verb === 'DELETE' && $depth === 0 && $wval === 'USING') {
                    $next_is_paren = ($idx + 1 < $count && $tokens[$idx + 1]['type'] === 'punct' && $tokens[$idx + 1]['val'] === '(');
                    if (!$next_is_paren) {
                        $saw_from     = true;
                        $expect_table = true;
                    }
                    $idx++;
                    continue;
                }

                if ($wval === 'JOIN' || $wval === 'STRAIGHT_JOIN') {
                    $expect_table = true;
                    $idx++;
                    continue;
                }

                if ($expect_table) {
                    if ($tok['type'] === 'word' && in_array($wval, ['INNER', 'LEFT', 'RIGHT', 'FULL', 'OUTER', 'CROSS', 'NATURAL', 'LATERAL', 'ONLY'], true)) {
                        $idx++;
                        continue;
                    }
                    $ref = $read_table_ref();
                    if ($ref !== null) {
                        $push_ref($ref, $saw_from || $verb === 'UPDATE');
                        $expect_table = false;
                        continue;
                    }
                    $expect_table = false;
                }

                $idx++;
            }

            if ($verb === 'DELETE' && !empty($from_tables)) {
                $tables  = $from_tables;
                $schemas = $from_schemas;
            }
        }

        $depth = 0;
        while ($idx < $count) {
            $tok = $tokens[$idx];
            if ($tok['type'] === 'punct') {
                if ($tok['val'] === '(') {
                    $depth++;
                } elseif ($tok['val'] === ')' && $depth > 0) {
                    $depth--;
                } elseif ($tok['val'] === ';' && $depth === 0) {
                    break;
                }
            } elseif ($depth === 0 && $tok['type'] === 'word') {
                if ($verb === 'UPDATE' && $tok['val'] === 'SET') {
                    $is_update_set = true;
                } elseif ($tok['val'] === 'WHERE') {
                    $has_top_level_where = true;
                }
            }
            $idx++;
        }

        /** @var list<string> $tables Populated by the table reference collector. */
        $missing_set = $verb === 'UPDATE' && !$is_update_set;
        // CTE overflow returns an incomplete result at the parser limit above.
        $incomplete = $missing_set || $truncated || empty($tables);

        return [
            'verb'                => $verb,
            'table'               => $tables[0] ?? '',
            'tables'              => $tables,
            'schema'              => $schemas[0] ?? '',
            'schemas'             => $schemas,
            'has_cte'             => $has_cte,
            'has_modifiers'       => $has_modifiers,
            'has_top_level_where' => $has_top_level_where,
            'is_update_set'       => $is_update_set,
            'incomplete'          => $incomplete,
            'truncated'           => $truncated,
            'cte_overflow'        => $cte_overflow,
        ];
    }

    /**
     * Check whether a backtrace file belongs to internal RASP/WAF, $wpdb, or a WordPress DB/cache drop-in wrapper.
     */
    private static function is_internal_db_wrapper_frame(string $file): bool {
        return str_contains($file, '/includes/Firewall/')
            || str_contains($file, '/wp-includes/class-wpdb.php')
            || str_contains($file, '/wp-includes/wp-db.php')
            || str_contains($file, '/wp-includes/class-wp-hook.php')
            || str_contains($file, '/wp-includes/plugin.php')
            || str_contains($file, '/wp-includes/option.php')
            || str_ends_with($file, '/wp-content/db.php')
            || str_ends_with($file, '/wp-content/object-cache.php');
    }

    /**
     * Check whether a backtrace frame belongs to internal RASP/WAF, $wpdb (or a \wpdb drop-in subclass),
     * or a WordPress DB/hook/cache wrapper.
     *
     * @param array<string, mixed> $frame
     */
    private static function is_internal_db_wrapper_trace_frame(array $frame): bool {
        $file = isset($frame['file']) ? wp_normalize_path((string) $frame['file']) : '';
        if ($file === '' || self::is_internal_db_wrapper_frame($file)) {
            return true;
        }
        if (
            str_contains($file, '/wp-content/plugins/')
            || str_contains($file, '/wp-content/themes/')
            || str_contains($file, '/wp-content/mu-plugins/')
            || str_contains($file, '/wp-content/uploads/')
        ) {
            return false;
        }
        if (!empty($frame['class']) && is_string($frame['class'])) {
            if (strcasecmp($frame['class'], 'wpdb') === 0) {
                return true;
            }
            if (class_exists($frame['class'], false) && is_subclass_of($frame['class'], 'wpdb')) {
                return true;
            }
        }
        return false;
    }

    /**
     * Check whether a file resolves via realpath() into WordPress Core library directories
     * (WPINC / wp-admin/includes) and is not a generic AJAX/POST/cron/XML-RPC entry point.
     */
    private static function is_verified_core_library_frame(string $file_path): bool {
        if ($file_path === '' || !defined('ABSPATH') || ABSPATH === '') {
            return false;
        }
        $norm = wp_normalize_path($file_path);
        if (
            str_contains($norm, "eval()'d code")
            || str_ends_with($norm, '/wp-admin/admin-ajax.php')
            || str_ends_with($norm, '/wp-admin/admin-post.php')
            || str_ends_with($norm, '/xmlrpc.php')
            || str_ends_with($norm, '/wp-cron.php')
        ) {
            return false;
        }
        $file_real = realpath($file_path);
        if ($file_real === false) {
            return false;
        }
        $resolved_file = wp_normalize_path($file_real);
        if (!str_ends_with(strtolower($resolved_file), '.php')) {
            return false;
        }
        $wpinc = defined('WPINC') ? trim((string) WPINC, '/\\') : 'wp-includes';
        $core_roots = [
            rtrim((string) ABSPATH, '/\\') . '/' . $wpinc,
            rtrim((string) ABSPATH, '/\\') . '/wp-admin/includes',
        ];
        foreach ($core_roots as $root) {
            $root_real = realpath($root);
            if ($root_real === false) {
                continue;
            }
            $root_dir = rtrim(wp_normalize_path($root_real), '/') . '/';
            if (str_starts_with($resolved_file, $root_dir)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Sensitive tables that must never be exposed via unauthenticated INFORMATION_SCHEMA queries
     * (except verified security scanners / Core schema maintenance).
     *
     * @return string[]
     */
    private static function get_sensitive_rasp_table_names(): array {
        global $wpdb;
        $prefix = isset($wpdb->prefix) ? (string) $wpdb->prefix : 'wp_';

        return array_values(array_unique(array_filter([
            isset($wpdb->users) ? strtolower((string) $wpdb->users) : strtolower($prefix . 'users'),
            isset($wpdb->usermeta) ? strtolower((string) $wpdb->usermeta) : strtolower($prefix . 'usermeta'),
            isset($wpdb->options) ? strtolower((string) $wpdb->options) : strtolower($prefix . 'options'),
            strtolower($prefix . 'wc_orders'),
            strtolower($prefix . 'woocommerce_api_keys'),
            'wp_users',
            'wp_usermeta',
            'wp_options',
            'wp_wc_orders',
            'wp_woocommerce_api_keys',
        ])));
    }

    /**
     * Normalize safe single-table / single-column existence AST variants against INFORMATION_SCHEMA.(TABLES|COLUMNS):
     * strips optional `(SELECT DATABASE())` wrapper inside TABLE_SCHEMA equality and optional `SELECT EXISTS (...)` wrapper.
     */
    private static function normalize_metadata_probe_ast(string $skeleton): string {
        $ast = (string) preg_replace(
            '/\b(`?TABLE_SCHEMA`?\s*=\s*)\(\s*SELECT\s+DATABASE\s*\(\s*\)\s*\)/i',
            '$1DATABASE()',
            $skeleton
        );
        if (preg_match('/^\s*SELECT\s+EXISTS\s*\((.+)\)\s*(?:AS\s+`?[a-zA-Z0-9_]+`?)?\s*;?\s*$/is', $ast, $m)) {
            $ast = trim($m[1]);
        }
        return $ast;
    }

    /**
     * Unescape SQL literal content (handling doubled quotes and backslash escapes).
     */
    private static function unquote_sql_literal(string $quoted_literal): string {
        if (strlen($quoted_literal) < 2) {
            return $quoted_literal;
        }
        $quote = $quoted_literal[0];
        if (($quote !== '\'' && $quote !== '"') || !str_ends_with($quoted_literal, $quote)) {
            return $quoted_literal;
        }
        $inner = substr($quoted_literal, 1, -1);
        // First collapse doubled quote escapes ('' or "")
        $inner = str_replace($quote . $quote, $quote, $inner);
        // Single-pass MySQL backslash unescape so \\, \', \", \n, \r, \t, \0 decode accurately
        $inner = preg_replace_callback(
            '/\\\\([\\\\\'\"nrt0])/',
            static function (array $m): string {
                return match ($m[1]) {
                    '\\' => '\\',
                    '\'' => '\'',
                    '"'  => '"',
                    'n'  => "\n",
                    'r'  => "\r",
                    't'  => "\t",
                    '0'  => "\0",
                };
            },
            $inner
        ) ?? $inner;
        return $inner;
    }

    /**
     * Extract all quoted string literals from a comment-unwrapped SQL fragment.
     *
     * @return string[]
     */
    private static function extract_sql_string_literals(string $fragment): array {
        $literals = [];
        if (preg_match_all('/\'(?:\\\\.|\'\'|[^\'\\\\])*\'|"(?:\\\\.|""|[^"\\\\])*"/', $fragment, $matches)) {
            foreach ($matches[0] as $raw) {
                $literals[] = self::unquote_sql_literal($raw);
            }
        }
        return $literals;
    }

    /**
     * Check whether any extracted literal in a comment-unwrapped SQL fragment names a sensitive Core/WC table.
     */
    private static function sql_references_sensitive_table_literal(string $uncommented_sql): bool {
        if ($uncommented_sql === '') {
            return false;
        }
        $sensitive = self::get_sensitive_rasp_table_names();
        foreach (self::extract_sql_string_literals($uncommented_sql) as $lit) {
            $normalized = strtolower(str_replace(['\\%', '\\_'], ['%', '_'], trim($lit)));
            if ($normalized !== '' && in_array($normalized, $sensitive, true)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Split a comment-unwrapped SQL statement at the top-level `WHERE` keyword (outside quotes, backticks, and parens).
     *
     * @return array{0: string, 1: string, 2: bool} [before_where, after_where, has_where]
     */
    private static function split_top_level_sql_where(string $uncommented): array {
        $len         = strlen($uncommented);
        $i           = 0;
        $paren_depth = 0;

        while ($i < $len) {
            $ch = $uncommented[$i];

            if ($ch === '\'' || $ch === '"') {
                $quote = $ch;
                $i++;
                while ($i < $len) {
                    $c = $uncommented[$i];
                    if ($c === '\\') {
                        $i = min($len, $i + 2);
                        continue;
                    }
                    if ($c === $quote) {
                        if (($i + 1) < $len && $uncommented[$i + 1] === $quote) {
                            $i += 2;
                            continue;
                        }
                        $i++;
                        break;
                    }
                    $i++;
                }
                continue;
            }

            if ($ch === '`') {
                $i++;
                while ($i < $len) {
                    $c = $uncommented[$i];
                    if ($c === '`') {
                        if (($i + 1) < $len && $uncommented[$i + 1] === '`') {
                            $i += 2;
                            continue;
                        }
                        $i++;
                        break;
                    }
                    $i++;
                }
                continue;
            }

            if ($ch === '(') {
                $paren_depth++;
                $i++;
                continue;
            }
            if ($ch === ')') {
                if ($paren_depth > 0) {
                    $paren_depth--;
                }
                $i++;
                continue;
            }

            if ($paren_depth === 0 && ($ch === 'w' || $ch === 'W') && ($i + 5) <= $len) {
                $prev_ok = ($i === 0) || !preg_match('/[a-zA-Z0-9_]/', $uncommented[$i - 1]);
                $next_ok = (($i + 5) === $len) || !preg_match('/[a-zA-Z0-9_]/', $uncommented[$i + 5]);
                if ($prev_ok && $next_ok && strcasecmp(substr($uncommented, $i, 5), 'WHERE') === 0) {
                    return [
                        substr($uncommented, 0, $i),
                        substr($uncommented, $i + 5),
                        true,
                    ];
                }
            }

            $i++;
        }

        return [$uncommented, '', false];
    }

    /**
     * Verify whether an `UPDATE {$wpdb->options} SET ...` query mutates a critical option
     * (`siteurl`, `home`, `users_can_register`, `default_role`, `active_plugins`, `admin_email`, `*_user_roles`)
     * or omits a strict `option_name` literal predicate, without false-positiving when serialized `option_value` payloads
     * happen to mention words like `home` or `siteurl`.
     */
    /**
     * Extract literal/non-literal expressions assigned to a target column in INSERT / REPLACE tuples
     * (supporting positional column lists, explicit `SET` syntax, and `ON DUPLICATE KEY UPDATE`).
     *
     * @return array{
     *     is_select: bool,
     *     values: list<array{is_literal: bool, literal: string, raw: string}>,
     *     has_duplicate_update: bool,
     *     duplicate_update_sql: string,
     *     has_pk_column: bool
     * }
     */
    private static function inspect_insert_or_replace_column(
        string $uncommented,
        string $target_col,
        int $default_col_index,
        string $pk_col = 'option_id'
    ): array {
        $result = [
            'is_select'            => false,
            'values'               => [],
            'has_duplicate_update' => false,
            'duplicate_update_sql' => '',
            'has_pk_column'        => false,
        ];

        $len = strlen($uncommented);
        $pos = 0;

        // Advance past verb + modifiers + optional INTO + [schema.]table
        $skip_quoted_or_ident = static function (string $s, int $p, int $l): int {
            $q = $s[$p];
            $p++;
            while ($p < $l) {
                if ($s[$p] === '\\') {
                    $p = min($l, $p + 2);
                    continue;
                }
                if ($s[$p] === $q) {
                    if ($p + 1 < $l && $s[$p + 1] === $q) {
                        $p += 2;
                        continue;
                    }
                    return $p + 1;
                }
                $p++;
            }
            return $p;
        };

        $read_word = static function (string $s, int $p, int $l) use ($skip_quoted_or_ident): array {
            while ($p < $l && ctype_space($s[$p])) {
                $p++;
            }
            if ($p >= $l) {
                return ['', $p];
            }
            if ($s[$p] === '`') {
                $start = $p + 1;
                $end = $skip_quoted_or_ident($s, $p, $l);
                $ident = str_replace('``', '`', substr($s, $start, max(0, $end - $start - 1)));
                return [strtoupper($ident), $end];
            }
            if (ctype_alpha($s[$p]) || $s[$p] === '_') {
                $start = $p;
                while ($p < $l && (ctype_alnum($s[$p]) || $s[$p] === '_' || $s[$p] === '$')) {
                    $p++;
                }
                return [strtoupper(substr($s, $start, $p - $start)), $p];
            }
            return ['', $p];
        };

        // 1. Verb + modifiers + INTO + table
        [, $pos] = $read_word($uncommented, $pos, $len);
        $mods = ['LOW_PRIORITY', 'DELAYED', 'HIGH_PRIORITY', 'IGNORE', 'INTO'];
        while ($pos < $len) {
            [$w, $next_pos] = $read_word($uncommented, $pos, $len);
            if ($w !== '' && in_array($w, $mods, true)) {
                $pos = $next_pos;
                continue;
            }
            break;
        }
        // Table ref ([schema.]table)
        [, $pos] = $read_word($uncommented, $pos, $len);
        while ($pos < $len && ctype_space($uncommented[$pos])) {
            $pos++;
        }
        if ($pos < $len && $uncommented[$pos] === '.') {
            $pos++;
            [, $pos] = $read_word($uncommented, $pos, $len);
        }

        while ($pos < $len && ctype_space($uncommented[$pos])) {
            $pos++;
        }

        // Handle `INSERT INTO tbl SET col = val` syntax
        if ($pos < $len && strtoupper(substr($uncommented, $pos, 3)) === 'SET' && ($pos + 3 === $len || !ctype_alnum($uncommented[$pos + 3]))) {
            $result['has_duplicate_update'] = true;
            $result['duplicate_update_sql'] = substr($uncommented, $pos + 3);
            return $result;
        }

        // Optional column list `(col1, col2, ...)`
        $target_idx = $default_col_index;
        $col_list_found = false;
        if ($pos < $len && $uncommented[$pos] === '(') {
            $paren_start = $pos + 1;
            $depth = 1;
            $pos++;
            while ($pos < $len) {
                if ($uncommented[$pos] === '`') {
                    $pos = $skip_quoted_or_ident($uncommented, $pos, $len);
                    continue;
                }
                if ($uncommented[$pos] === '(') {
                    $depth++;
                } elseif ($uncommented[$pos] === ')') {
                    $depth--;
                    if ($depth === 0) {
                        break;
                    }
                }
                $pos++;
            }
            $col_raw = substr($uncommented, $paren_start, $pos - $paren_start);
            if ($pos < $len) {
                $pos++;
            }
            $cols = array_map(
                static fn(string $c): string => strtolower(trim(str_replace('`', '', $c))),
                explode(',', $col_raw)
            );
            $col_list_found = true;
            $idx_found = array_search(strtolower($target_col), $cols, true);
            $target_idx = $idx_found !== false ? (int) $idx_found : -1;
            $result['has_pk_column'] = in_array(strtolower($pk_col), $cols, true);
        } else {
            // Without an explicit column list, positional VALUES include column 0 (PK)
            $result['has_pk_column'] = true;
        }

        while ($pos < $len && ctype_space($uncommented[$pos])) {
            $pos++;
        }

        [$kw, $after_kw] = $read_word($uncommented, $pos, $len);
        if ($kw !== 'VALUES' && $kw !== 'VALUE') {
            $result['is_select'] = true;
            return $result;
        }
        $pos = $after_kw;

        // Extract tuples until semicolon or ON DUPLICATE KEY UPDATE
        while ($pos < $len) {
            while ($pos < $len && (ctype_space($uncommented[$pos]) || $uncommented[$pos] === ',')) {
                $pos++;
            }
            if ($pos >= $len || $uncommented[$pos] === ';') {
                break;
            }
            if ($uncommented[$pos] !== '(') {
                [$tail_kw, $after_on] = $read_word($uncommented, $pos, $len);
                if ($tail_kw === 'ON') {
                    $rest = substr($uncommented, $after_on);
                    if (preg_match('/^\s*DUPLICATE\s+KEY\s+UPDATE\s+(.+)$/is', $rest, $dup_m)) {
                        $result['has_duplicate_update'] = true;
                        $result['duplicate_update_sql'] = $dup_m[1];
                    }
                }
                break;
            }

            // Parse one tuple `(elem0, elem1, ...)`
            $pos++;
            $elems = [];
            $cur_start = $pos;
            $depth = 0;
            while ($pos < $len) {
                $c = $uncommented[$pos];
                if ($c === '\'' || $c === '"') {
                    $pos = $skip_quoted_or_ident($uncommented, $pos, $len);
                    continue;
                }
                if ($c === '`') {
                    $pos = $skip_quoted_or_ident($uncommented, $pos, $len);
                    continue;
                }
                if ($c === '(') {
                    $depth++;
                    $pos++;
                    continue;
                }
                if ($c === ')') {
                    if ($depth === 0) {
                        $elems[] = trim(substr($uncommented, $cur_start, $pos - $cur_start));
                        $pos++;
                        break;
                    }
                    $depth--;
                    $pos++;
                    continue;
                }
                if ($c === ',' && $depth === 0) {
                    $elems[] = trim(substr($uncommented, $cur_start, $pos - $cur_start));
                    $cur_start = $pos + 1;
                }
                $pos++;
            }

            if ($col_list_found && $target_idx < 0) {
                $result['values'][] = ['is_literal' => false, 'literal' => '', 'raw' => ''];
            } else {
                $eff_idx = $target_idx >= 0 ? $target_idx : $default_col_index;
                if (!isset($elems[$eff_idx])) {
                    $result['values'][] = ['is_literal' => false, 'literal' => '', 'raw' => ''];
                } else {
                    $expr = trim($elems[$eff_idx]);
                    $is_lit = preg_match('/^(\'(?:\\\\.|\'\'|[^\'\\\\])*\'|"(?:\\\\.|""|[^"\\\\])*")$/s', $expr) === 1;
                    $lit_val = $is_lit ? self::unquote_sql_literal($expr) : '';
                    $result['values'][] = ['is_literal' => $is_lit, 'literal' => $lit_val, 'raw' => $expr];
                }
            }
        }

        return $result;
    }

    /**
     * Check whether an option_name is security-critical.
     */
    private static function is_critical_option_name(string $option_name): bool {
        return preg_match('/^(?:siteurl|home|users_can_register|default_role|active_plugins|admin_email|new_admin_email|template|stylesheet|.+_user_roles|webcareproscan_.+)$/i', trim($option_name)) === 1;
    }

    /**
     * Verify whether a `{$wpdb->options}` DML query (`INSERT`, `REPLACE`, `UPDATE`, `DELETE`) mutates
     * critical configuration options or uses unsafe structural patterns.
     */
    private static function is_critical_options_table_mutation(string $uncommented, string $dml_verb = 'UPDATE', int $table_count = 1): bool {
        $verb = strtoupper($dml_verb);

        // Multi-table joins/deletes touching wp_options: allow ONLY safe WordPress expired-transient cleanup
        if ($table_count > 1 && $verb === 'DELETE') {
            $skeleton = self::normalize_sql_skeleton($uncommented, true);
            if (
                preg_match('/\b(?:UNION|SELECT|OR|CONCAT|CONCAT_WS|CHAR|UNHEX|HEX|SLEEP|BENCHMARK)\b|!=|<>/i', $skeleton)
                || preg_match('/\b0x[0-9a-f]{4,}\b/i', $uncommented)
            ) {
                return true;
            }
            foreach (self::extract_sql_string_literals($uncommented) as $lit) {
                if (self::is_critical_option_name($lit)) {
                    return true;
                }
            }
            return preg_match('/\b`?(?:[a-zA-Z0-9_]+`?\s*\.\s*`?)?option_name`?\s+LIKE\s+\'\'/i', $skeleton) !== 1;
        }

        if ($verb === 'INSERT' || $verb === 'REPLACE') {
            $parsed = self::inspect_insert_or_replace_column($uncommented, 'option_name', 1, 'option_id');
            if (!empty($parsed['is_select'])) {
                return true;
            }
            // Reject INSERT ... ON DUPLICATE KEY UPDATE keyed on explicit option_id without safe option_name literal
            foreach ($parsed['values'] as $val_info) {
                if (!$val_info['is_literal'] || self::is_critical_option_name($val_info['literal'])) {
                    return true;
                }
            }
            if (!empty($parsed['has_duplicate_update']) && trim($parsed['duplicate_update_sql']) !== '') {
                $dup_sql = $parsed['duplicate_update_sql'];
                $dup_skeleton = self::normalize_sql_skeleton($dup_sql, true);
                if (preg_match('/\b(?:SELECT|UNION|SLEEP|BENCHMARK|LOAD_FILE|0x[0-9a-f]{4,})\b/i', $dup_skeleton)) {
                    return true;
                }
                $found_set_option_name = false;
                if (preg_match('/\b`?option_name`?\s*=\s*(\'(?:\\\\.|\'\'|[^\'\\\\])*\'|"(?:\\\\.|""|[^"\\\\])*"|[^\s,;]+)/i', $dup_sql, $set_m)) {
                    $raw_assigned = trim($set_m[1]);
                    $is_q = (str_starts_with($raw_assigned, '\'') || str_starts_with($raw_assigned, '"'));
                    if (!$is_q) {
                        if (preg_match('/^VALUES\s*\(\s*`?option_name`?\s*\)$/i', $raw_assigned) !== 1) {
                            return true;
                        }
                    } elseif (self::is_critical_option_name(self::unquote_sql_literal($raw_assigned))) {
                        return true;
                    } else {
                        $found_set_option_name = true;
                    }
                }
                if (empty($parsed['values']) && !$found_set_option_name) {
                    return true;
                }
                if (!empty($parsed['has_pk_column']) && empty($parsed['values']) && !$found_set_option_name) {
                    return true;
                }
            }
            return false;
        }

        if ($verb === 'DELETE') {
            [, $where_part, $has_where] = self::split_top_level_sql_where($uncommented);
            if (!$has_where || trim($where_part) === '') {
                return true;
            }
            $where_skeleton = self::normalize_sql_skeleton($where_part, true);
            if (
                preg_match('/\b(?:REGEXP|RLIKE|UNION|SELECT|CONCAT|CONCAT_WS|CHAR|UNHEX|HEX|SLEEP|BENCHMARK|0x[0-9a-f]{4,})\b|!=|<>/i', $where_skeleton)
            ) {
                return true;
            }
            $where_literals = self::extract_sql_string_literals($where_part);
            foreach ($where_literals as $lit) {
                if (self::is_critical_option_name($lit)) {
                    return true;
                }
            }
            // Allow compound WordPress transient cache purge:
            // `DELETE FROM wp_options WHERE option_name LIKE '\_transient\_%' OR option_name LIKE '\_transient\_timeout\_%'`
            if (
                !empty($where_literals)
                && preg_match('/^\s*(?:\(\s*)*`?option_name`?\s+LIKE\s+\'\'(?:\s*\))*\s*(?:\bOR\b\s*(?:\(\s*)*`?option_name`?\s+LIKE\s+\'\'(?:\s*\))*\s*)*;?\s*$/i', $where_skeleton) === 1
            ) {
                $all_transients = true;
                foreach ($where_literals as $lit) {
                    if (preg_match('/^(?:\\\\?_transient\\\\?_|\\\\?_site_transient\\\\?_)/i', trim($lit)) !== 1) {
                        $all_transients = false;
                        break;
                    }
                }
                if ($all_transients) {
                    return false;
                }
            }
            if (preg_match('/\bOR\b/i', $where_skeleton)) {
                return true;
            }
            if (preg_match('/\b`?option_name`?\s+LIKE\s+\'\'/i', $where_skeleton) === 1) {
                foreach ($where_literals as $lit) {
                    if (preg_match('/^(?:\\\\?_transient\\\\?_|\\\\?_site_transient\\\\?_)/i', trim($lit)) === 1) {
                        return false;
                    }
                }
                return true;
            }
            $has_eq = preg_match('/\b`?option_name`?\s*=\s*\'\'/i', $where_skeleton) === 1;
            $has_in = preg_match('/\b`?option_name`?\s+IN\s*\(\s*\'\'(?:\s*,\s*\'\')*\s*\)/i', $where_skeleton) === 1;
            return !$has_eq && !$has_in;
        }

        // UPDATE handling (single or multi-table)
        [$set_part, $where_part, $has_where] = self::split_top_level_sql_where($uncommented);

        // Unconditional mass UPDATE across wp_options (no WHERE clause) is always critical
        if (!$has_where || trim($where_part) === '') {
            return true;
        }

        // Reject attempts in SET to rename option_name directly into a critical option or use an expression
        if (preg_match('/\b`?option_name`?\s*=\s*(\'(?:\\\\.|\'\'|[^\'\\\\])*\'|"(?:\\\\.|""|[^"\\\\])*"|[^\s,;]+)/i', $set_part, $set_match)) {
            $raw_assigned = trim($set_match[1]);
            $is_quoted    = (str_starts_with($raw_assigned, '\'') || str_starts_with($raw_assigned, '"'));
            if (!$is_quoted) {
                return true;
            }
            $assigned_name = trim(self::unquote_sql_literal($raw_assigned));
            if (self::is_critical_option_name($assigned_name)) {
                return true;
            }
        }

        // Inspect WHERE clause structure (masking literals) for boolean/subquery/function bypasses or hex literals
        $where_skeleton = self::normalize_sql_skeleton($where_part, true);
        if (
            preg_match('/\b(?:OR|LIKE|REGEXP|RLIKE|UNION|SELECT|CONCAT|CONCAT_WS|CHAR|UNHEX|HEX|0x[0-9a-f]{4,})\b|!=|<>/i', $where_skeleton)
        ) {
            return true;
        }

        // Require at least one explicit literal binding on option_name (= '...' or IN ('...', ...))
        // so `WHERE option_id = 1` or `WHERE 1 = 1` cannot overwrite `siteurl` / `home` blindly.
        $has_option_name_eq = preg_match('/\b`?option_name`?\s*=\s*\'\'/i', $where_skeleton) === 1;
        $has_option_name_in = preg_match('/\b`?option_name`?\s+IN\s*\(\s*\'\'(?:\s*,\s*\'\')*\s*\)/i', $where_skeleton) === 1;
        if (!$has_option_name_eq && !$has_option_name_in) {
            return true;
        }

        // Inspect all quoted literals in WHERE against critical option names
        foreach (self::extract_sql_string_literals($where_part) as $lit) {
            if (self::is_critical_option_name($lit)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Granularly authorize DML mutations targeting `{$wpdb->usermeta}` by separating:
     * 1. Privilege-bearing keys (`*_capabilities`, `*_user_level`),
     * 2. Session & authentication keys (`session_tokens`, `_application_passwords`, `application_passwords`, `webcareproscan_*`),
     * 3. Ordinary customer/profile/commerce metadata (`billing_*`, `shipping_*`, `first_name`, `wc_last_active`, etc.).
     *
     * @param string                $uncommented
     * @param string                $dml_verb
     * @param array<string, mixed>  $dml
     * @param array<int, array<string, mixed>>|null $backtrace_frames
     */
    public static function is_legitimate_usermeta_table_mutation(
        string $uncommented,
        string $dml_verb = 'UPDATE',
        array $dml = [],
        ?array $backtrace_frames = null
    ): bool {
        $verb = strtoupper($dml_verb);
        $skeleton = self::normalize_sql_skeleton($uncommented, true);

        // Always reject UNION/time/file primitives or multi-table DML on wp_usermeta
        if (
            (!empty($dml['tables']) && is_array($dml['tables']) && count($dml['tables']) > 1)
            || preg_match('/\b(?:UNION|LOAD_FILE|INTO\s+(?:OUT|DUMP)FILE|SLEEP|BENCHMARK)\b/i', $skeleton) === 1
        ) {
            return false;
        }

        $is_privesc_key = static fn(string $k): bool => preg_match('/(?:^|_)(?:capabilities|user_level)$/i', trim($k)) === 1;
        $is_auth_key    = static fn(string $k): bool => preg_match('/^(?:session_tokens|_?application_passwords|webcareproscan_.+)$/i', trim($k)) === 1;

        $meta_keys     = [];
        $target_uid    = 0;
        $written_value = null;

        if ($verb === 'INSERT' || $verb === 'REPLACE') {
            $parsed_keys = self::inspect_insert_or_replace_column($uncommented, 'meta_key', 2, 'umeta_id');
            if (!empty($parsed_keys['is_select'])) {
                return false;
            }
            if (!empty($parsed_keys['has_duplicate_update']) && trim($parsed_keys['duplicate_update_sql']) !== '') {
                $dup = $parsed_keys['duplicate_update_sql'];
                $dup_sk = self::normalize_sql_skeleton($dup, true);
                if (preg_match('/\b(?:SELECT|UNION|CONCAT|CHAR|UNHEX|HEX)\b/i', $dup_sk) === 1) {
                    return false;
                }
                if (preg_match('/\b`?user_id`?\s*=/i', $dup_sk) === 1) {
                    return false;
                }
                if (preg_match('/\b`?meta_key`?\s*=/i', $dup_sk) === 1) {
                    return false;
                }
            }
            foreach ($parsed_keys['values'] as $kv) {
                if (!$kv['is_literal'] || trim($kv['literal']) === '') {
                    return false;
                }
                $meta_keys[] = trim($kv['literal']);
            }
            if (empty($meta_keys)) {
                return false;
            }

            $parsed_uids = self::inspect_insert_or_replace_column($uncommented, 'user_id', 1, 'umeta_id');
            if (count($parsed_uids['values']) === 1 && ctype_digit(trim($parsed_uids['values'][0]['raw']))) {
                $target_uid = (int) trim($parsed_uids['values'][0]['raw']);
            }
            $parsed_vals = self::inspect_insert_or_replace_column($uncommented, 'meta_value', 3, 'umeta_id');
            if (count($parsed_vals['values']) === 1) {
                $written_value = $parsed_vals['values'][0]['is_literal']
                    ? $parsed_vals['values'][0]['literal']
                    : trim($parsed_vals['values'][0]['raw']);
            }
        } else {
            // UPDATE or DELETE must carry a strict top-level WHERE clause without SQLi operators
            [$set_part, $where_part, $has_where] = self::split_top_level_sql_where($uncommented);
            if (!$has_where || trim($where_part) === '') {
                return false;
            }

            $where_skeleton = self::normalize_sql_skeleton($where_part, true);
            if (
                preg_match('/\b(?:1\s*=\s*1|0\s*=\s*0|OR|LIKE|REGEXP|RLIKE|UNION|SELECT|CONCAT|CONCAT_WS|CHAR|UNHEX|HEX)\b|!=|<>/i', $where_skeleton)
                || preg_match('/\b0x[0-9a-f]{4,}\b/i', $where_part)
            ) {
                return false;
            }

            $set_assign_part = '';
            if ($verb === 'UPDATE') {
                $set_assign_part = preg_replace('/^.*?\bSET\s+/is', '', $set_part) ?? $set_part;
                // Disallow mutating meta_key into sensitive key or reassigning row ownership user_id
                if (preg_match('/\b`?user_id`?\s*=/i', self::normalize_sql_skeleton($set_assign_part, true))) {
                    return false;
                }
                if (preg_match('/\b`?meta_key`?\s*=\s*(\'(?:\\\\.|\'\'|[^\'\\\\])*\'|"(?:\\\\.|""|[^"\\\\])*"|[^\s,;]+)/i', $set_assign_part, $mk_set)) {
                    $raw_mk = trim($mk_set[1]);
                    if (!str_starts_with($raw_mk, '\'') && !str_starts_with($raw_mk, '"')) {
                        return false;
                    }
                    $meta_keys[] = trim(self::unquote_sql_literal($raw_mk));
                }

                $written_value = self::extract_set_column_string_literal($set_assign_part, 'meta_value');
                if ($written_value === null && preg_match('/(?:^|,)\s*`?meta_value`?\s*=\s*(\d+)\s*(?=,|$)/is', $set_assign_part, $num_m)) {
                    $written_value = $num_m[1];
                }
            }

            if (preg_match('/\b`?user_id`?\s*=\s*([1-9]\d*)\b/i', $where_part, $uid_m)) {
                $target_uid = (int) $uid_m[1];
            }

            if (preg_match('/\b`?meta_key`?\s*(?:=|IN\s*\()/i', $where_skeleton)) {
                foreach (self::extract_sql_string_literals($where_part) as $wlit) {
                    $meta_keys[] = trim($wlit);
                }
                if (empty($meta_keys)) {
                    return false;
                }
                if (
                    $verb === 'UPDATE'
                    && $meta_keys === ['_application_passwords']
                    && doing_filter('determine_current_user')
                    && self::is_verified_application_password_usage_update($set_assign_part, $where_part, $written_value, $backtrace_frames)
                ) {
                    return true;
                }
            } elseif (
                preg_match('/^\s*`?umeta_id`?\s*=\s*[1-9]\d*(?:\s+LIMIT\s+\d+)?\s*$/i', trim($where_part)) === 1
                || (
                    $verb === 'DELETE'
                    && preg_match('/^\s*`?umeta_id`?\s+IN\s*\(\s*[1-9]\d*(?:\s*,\s*[1-9]\d*)*\s*\)(?:\s+LIMIT\s+\d+)?\s*$/i', trim($where_part)) === 1
                )
            ) {
                // Core WordPress `update_metadata()` / `delete_metadata()` / `*_by_mid()` mutates existing rows by `umeta_id`.
                // Verify authentic `wp-includes/meta.php` caller frame and extract target meta_key/user_id from its arguments.
                // Note: In PHP `debug_backtrace()`, frame `$i` carries `'file' => wp-includes/meta.php` (`$wpdb->query`/`update`/`delete`)
                // while frame `$i + 1` carries the Core function (`delete_metadata`/`update_metadata_by_mid`/...) and its `args`.
                // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace -- RASP caller verification for metadata ID mutations
                $frames = $backtrace_frames ?? debug_backtrace(0, 20);
                $meta_funcs = ['update_metadata', 'delete_metadata', 'update_metadata_by_mid', 'delete_metadata_by_mid'];
                $verified_meta_frame = null;
                $wpinc_rel = defined('WPINC') ? trim((string) WPINC, '/') : 'wp-includes';
                $frame_count = count($frames);
                for ($idx = 0; $idx < $frame_count; $idx++) {
                    $fr   = $frames[$idx];
                    $fn   = (string) ($fr['function'] ?? '');
                    $file = isset($fr['file']) ? wp_normalize_path((string) $fr['file']) : '';
                    if ($file === '' || !self::matches_core_file_path($file, $wpinc_rel . '/meta.php')) {
                        continue;
                    }
                    // Synthetic direct frame match (unit tests) or direct self-recursion frame
                    if (in_array($fn, $meta_funcs, true) && ($fr['args'][0] ?? '') === 'user') {
                        $verified_meta_frame = $fr;
                        break;
                    }
                    // Real WordPress runtime stack: `wp-includes/meta.php` calls `$wpdb->query()` / `update()` / `delete()`,
                    // so its immediate parent frame `$frames[$idx + 1]` is the Core metadata API function receiving `args`.
                    if (
                        ($fr['class'] ?? '') === 'wpdb'
                        && in_array($fn, ['query', 'update', 'delete'], true)
                        && is_array($frames[$idx + 1] ?? null)
                    ) {
                        $parent    = $frames[$idx + 1];
                        $parent_fn = (string) ($parent['function'] ?? '');
                        if (in_array($parent_fn, $meta_funcs, true) && ($parent['args'][0] ?? '') === 'user') {
                            $verified_meta_frame = $parent;
                            break;
                        }
                    }
                }
                if ($verified_meta_frame === null) {
                    return false;
                }
                $verified_fn = (string) ($verified_meta_frame['function'] ?? '');
                if (in_array($verified_fn, ['update_metadata', 'delete_metadata'], true)) {
                    if (!empty($verified_meta_frame['args'][2]) && is_string($verified_meta_frame['args'][2])) {
                        $meta_keys[] = trim($verified_meta_frame['args'][2]);
                    }
                    if ($target_uid === 0 && !empty($verified_meta_frame['args'][1]) && is_numeric($verified_meta_frame['args'][1])) {
                        $target_uid = (int) $verified_meta_frame['args'][1];
                    }
                } else {
                    // `update_metadata_by_mid` / `delete_metadata_by_mid`: args[1] is umeta_id (NOT user_id), args[3] is optional meta_key.
                    $mid = (!empty($verified_meta_frame['args'][1]) && is_numeric($verified_meta_frame['args'][1]))
                        ? (int) $verified_meta_frame['args'][1]
                        : 0;
                    if (!empty($verified_meta_frame['args'][3]) && is_string($verified_meta_frame['args'][3])) {
                        $meta_keys[] = trim($verified_meta_frame['args'][3]);
                    }
                    if ($mid > 0 && function_exists('get_metadata_by_mid')) {
                        $existing_meta = get_metadata_by_mid('user', $mid);
                        if (is_object($existing_meta)) {
                            if (is_string($existing_meta->meta_key ?? null) && !empty($existing_meta->meta_key)) {
                                $meta_keys[] = trim($existing_meta->meta_key);
                            }
                            if ($target_uid === 0 && !empty($existing_meta->user_id) && is_numeric($existing_meta->user_id)) {
                                $target_uid = (int) $existing_meta->user_id;
                            }
                        }
                    }
                }
                if (empty($meta_keys)) {
                    return false;
                }
            } else {
                // Arbitrary UPDATE/DELETE without meta_key literal or verified Core meta.php umeta_id frame is prohibited
                return false;
            }
        }

        $has_sensitive_key = false;
        $needs_privesc_check = false;
        $needs_auth_check    = false;
        foreach (array_unique($meta_keys) as $mk) {
            if ($is_privesc_key($mk)) {
                $has_sensitive_key   = true;
                $needs_privesc_check = true;
            } elseif ($is_auth_key($mk)) {
                $has_sensitive_key = true;
                $needs_auth_check  = true;
            }
        }

        // Category C: Ordinary profile, customer, billing, or plugin metadata with clean SQL structure
        if (!$has_sensitive_key) {
            return true;
        }

        // Sensitive metadata requires authenticated administrator OR verified Core/WooCommerce origin with strict privilege checks
        $resolving_user = doing_filter('determine_current_user');
        $current_uid  = $resolving_user ? 0 : get_current_user_id();
        $is_logged_in = $current_uid > 0;
        if ($is_logged_in && function_exists('current_user_can') && (current_user_can('manage_options') || current_user_can('promote_users'))) {
            return true;
        }

        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace -- RASP provenance verification for sensitive usermeta
        $frames = $backtrace_frames ?? debug_backtrace(0, 25);
        $origin_frame = null;
        foreach ($frames as $index => $frame) {
            // Query Monitor forwards core's session write through its database drop-in.
            if ($meta_keys === ['session_tokens'] && self::is_forwarded_session_query($frame, $frames[$index + 1] ?? [])) {
                continue;
            }
            if (self::is_internal_db_wrapper_trace_frame($frame)) {
                continue;
            }
            $origin_frame = $frame;
            break;
        }
        if (!$origin_frame || empty($origin_frame['file'])) {
            return false;
        }

        $origin_raw  = (string) $origin_frame['file'];
        $origin_real = realpath($origin_raw);
        $origin_file = $origin_real !== false ? wp_normalize_path($origin_real) : wp_normalize_path($origin_raw);
        $wpinc_rel   = defined('WPINC') ? trim((string) WPINC, '/') : 'wp-includes';
        $is_core_origin = $origin_file !== '' && (
            self::matches_core_file_path($origin_file, $wpinc_rel . '/meta.php')
            || self::matches_core_file_path($origin_file, $wpinc_rel . '/user.php')
            || self::matches_core_file_path($origin_file, $wpinc_rel . '/class-wp-user.php')
            || self::matches_core_file_path($origin_file, $wpinc_rel . '/class-wp-user-meta-session-tokens.php')
            || self::matches_core_file_path($origin_file, $wpinc_rel . '/pluggable.php')
        );
        $is_wc_origin = self::is_verified_plugin_descendant($origin_raw, ['woocommerce'])
            && (
                str_contains($origin_file, '/woocommerce/includes/wc-user-functions.php')
                || str_contains($origin_file, '/woocommerce/includes/class-wc-form-handler.php')
                || str_contains($origin_file, '/woocommerce/includes/data-stores/class-wc-customer-data-store')
                || str_contains($origin_file, '/woocommerce/packages/')
                || str_contains($origin_file, '/woocommerce/src/StoreApi/')
            );
        $is_verified_reg_origin = self::is_verified_plugin_descendant($origin_raw, [
            'gravityformsuserregistration',
            'profile-builder',
            'wpforms-user-registration',
            'ultimate-member',
            'user-registration',
        ]);
        $is_bbpress_origin = self::is_verified_plugin_descendant($origin_raw, ['bbpress'])
            && str_contains($origin_file, '/bbpress/includes/users/capabilities.php');

        if (!$is_core_origin && !$is_wc_origin && !$is_verified_reg_origin && !$is_bbpress_origin) {
            return false;
        }

        $target_user = (!$resolving_user && $target_uid > 0 && function_exists('get_userdata')) ? get_userdata($target_uid) : null;
        $target_is_privileged = ($target_user instanceof \WP_User) && (
            (class_exists(FirewallEngine::class) && FirewallEngine::is_user_privileged($target_user))
            || $target_user->has_cap('manage_options')
            || $target_user->has_cap('administrator')
            || $target_user->has_cap('edit_users')
        );

        // Category B: Session & auth metadata
        if ($needs_auth_check) {
            if ($is_bbpress_origin) {
                return false;
            }
            foreach ($meta_keys as $mk) {
                if (preg_match('/^(?:_?application_passwords|webcareproscan_.+)$/i', $mk)) {
                    // Application passwords and WebCare internal security keys are never writable unauthenticated, cross-user, or onto privileged targets
                    if ($target_is_privileged || !$is_logged_in || $target_uid <= 0 || $target_uid !== $current_uid || !$is_core_origin) {
                        return false;
                    }
                    if (stripos($mk, 'webcareproscan_') === 0) {
                        return false;
                    }
                } elseif (strcasecmp($mk, 'session_tokens') === 0) {
                    $is_wc_reg_session_origin = (
                        $is_wc_origin
                        && str_contains($origin_file, '/woocommerce/includes/wc-user-functions.php')
                        && !$target_is_privileged
                        && $target_user instanceof \WP_User
                        && self::is_within_registration_window($target_user, 120)
                    );
                    if (!$is_core_origin && !$is_wc_reg_session_origin) {
                        return false;
                    }
                    if ($verb === 'DELETE') {
                        if ($is_logged_in && $target_uid === $current_uid) {
                            continue;
                        }
                        return false;
                    }
                    $now = time();
                    $has_strong_auth = ($target_uid > 0 && !empty(self::$verified_auth_users[$target_uid]) && ($now - (int) self::$verified_auth_users[$target_uid]) <= 120);
                    $has_auth_signal = ($is_logged_in && $target_uid === $current_uid)
                        || $has_strong_auth
                        || (!$target_is_privileged && $target_uid > 0 && !empty(self::$verified_login_users[$target_uid]) && ($now - (int) self::$verified_login_users[$target_uid]) <= 120)
                        || (!$target_is_privileged && $target_user instanceof \WP_User && self::is_within_registration_window($target_user, 120));
                    if (!$has_auth_signal) {
                        return false;
                    }
                }
            }
        }

        // Category A: Privilege-bearing metadata (`*_capabilities`, `*_user_level`)
        if ($needs_privesc_check) {
            if ($verb === 'DELETE' || $target_is_privileged) {
                return false;
            }
            if ($is_bbpress_origin && (!$is_logged_in || $target_uid <= 0 || $target_uid !== $current_uid)) {
                return false;
            }
            if (!$is_logged_in) {
                if (!($target_user instanceof \WP_User) || !self::is_within_registration_window($target_user, 120)) {
                    return false;
                }
            } elseif ($target_uid > 0 && $target_uid !== $current_uid) {
                return false;
            }

            if ($written_value === null) {
                return false;
            }

            foreach ($meta_keys as $mk) {
                if (preg_match('/(?:^|_)user_level$/i', $mk)) {
                    $lvl_str = trim((string) $written_value);
                    if (!ctype_digit($lvl_str) || (int) $lvl_str >= 2) {
                        return false;
                    }
                } elseif (preg_match('/(?:^|_)capabilities$/i', $mk)) {
                    // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_unserialize -- Safely inspects written capabilities payload with allowed_classes => false
                    $caps = @unserialize(trim($written_value), ['allowed_classes' => false]);
                    if (!is_array($caps) || empty($caps)) {
                        return false;
                    }
                    $elevated_caps = [
                        'manage_options', 'administrator', 'shop_manager', 'editor', 'edit_users',
                        'promote_users', 'delete_users', 'create_users', 'activate_plugins',
                        'edit_plugins', 'install_plugins', 'delete_plugins', 'edit_themes',
                        'install_themes', 'switch_themes', 'manage_network', 'manage_network_options',
                        'unfiltered_html', 'manage_woocommerce', 'edit_others_posts', 'publish_pages',
                    ];
                    foreach ($caps as $cap_key => $cap_granted) {
                        if (!is_string($cap_key) || !$cap_granted) {
                            continue;
                        }
                        $cap_lc = strtolower(trim($cap_key));
                        if (in_array($cap_lc, $elevated_caps, true) || (class_exists(FirewallEngine::class) && FirewallEngine::is_privileged_role($cap_lc))) {
                            return false;
                        }
                    }
                }
            }
        }

        return true;
    }

    private static function is_forwarded_session_query(array $frame, array $caller): bool {
        if (
            ($frame['class'] ?? '') !== 'wpdb' || ($frame['function'] ?? '') !== 'query'
            || ($caller['class'] ?? '') !== 'QM_DB' || ($caller['function'] ?? '') !== 'query'
            || !is_string($frame['args'][0] ?? null) || $frame['args'][0] !== ($caller['args'][0] ?? null)
            || !defined('WP_PLUGIN_DIR')
        ) {
            return false;
        }

        $wrapper = realpath(WP_PLUGIN_DIR . '/query-monitor/classes/DB.php');
        return $wrapper !== false && realpath((string) ($frame['file'] ?? '')) === $wrapper
            && self::matches_core_file_path((string) ($caller['file'] ?? ''), (defined('WPINC') ? WPINC : 'wp-includes') . '/class-wpdb.php');
    }

    /** Bind WordPress's authentication usage write to the stored credential metadata. */
    private static function is_verified_application_password_usage_update(
        string $assignment,
        string $where,
        ?string $written_value,
        ?array $frames
    ): bool {
        if (
            $written_value === null
            || preg_match('/^\s*`?meta_value`?\s*=\s*\'(?:\\\\.|\'\'|[^\'\\\\])*\'\s*$/sD', $assignment) !== 1
            || preg_match('/^\s*`?user_id`?\s*=\s*([1-9]\d*)\s+AND\s+`?meta_key`?\s*=\s*\'_application_passwords\'\s*$/iD', $where, $match) !== 1
        ) {
            return false;
        }

        $user_id = (int) $match[1];
        $core_user_file = (defined('WPINC') ? WPINC : 'wp-includes') . '/user.php';
        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace -- Verify provenance and metadata without logging arguments.
        $frames ??= debug_backtrace(0, 25);
        foreach ($frames as $frame) {
            if (
                ($frame['class'] ?? '') === \WP_Application_Passwords::class
                && ($frame['function'] ?? '') === 'record_application_password_usage'
                && ($frame['args'][0] ?? null) === $user_id
                && self::matches_core_file_path((string) ($frame['file'] ?? ''), $core_user_file)
            ) {
                return RaspPrivilegeGuard::claim_verified_password_usage($user_id, $written_value);
            }
        }

        return false;
    }

    /**
     * Allow standalone single-table/single-column existence checks against INFORMATION_SCHEMA.(TABLES|COLUMNS).
     * Reject query shapes that enumerate the schema or combine the check with other statements.
     */
    private static function is_safe_single_table_existence_check(string $skeleton, string $uncommented_sql = ''): bool {
        // Must never target privilege or global schema enumeration views
        if (preg_match('/\bINFORMATION_SCHEMA\.(?:SCHEMATA|USER_PRIVILEGES|SCHEMA_PRIVILEGES|TABLE_PRIVILEGES)\b/i', $skeleton)) {
            return false;
        }

        // Reject UNION, stacked statements, JOINs, string-aggregation, or timing/error primitives
        if (preg_match('/\b(?:UNION|JOIN|GROUP_CONCAT|CONCAT|CONCAT_WS|CHAR|HEX|UNHEX|SLEEP|BENCHMARK|PG_SLEEP|EXTRACTVALUE|UPDATEXML|LOAD_FILE|INTO)\b|;/i', $skeleton)) {
            return false;
        }

        // Reject OR/REGEX/inequality probes
        if (preg_match('/\b(?:OR|REGEXP|RLIKE)\b|!=|<>/i', $skeleton)) {
            return false;
        }

        $ast_skeleton = self::normalize_metadata_probe_ast($skeleton);

        // Reject arbitrary subqueries (any secondary SELECT outside allowed EXISTS / (SELECT DATABASE()) wrappers)
        if (preg_match_all('/\bSELECT\b/i', $ast_skeleton) !== 1) {
            return false;
        }

        // Primary FROM source must be INFORMATION_SCHEMA.TABLES or INFORMATION_SCHEMA.COLUMNS
        if (!preg_match('/^\s*SELECT\s+[a-zA-Z0-9_.*(),\s`\']+\s+FROM\s+`?INFORMATION_SCHEMA`?\s*\.\s*`?(TABLES|COLUMNS)`?(?:\s+(?:AS\s+)?`?[a-zA-Z0-9_]+`?)?\s+WHERE\b/i', $ast_skeleton, $from_match)) {
            return false;
        }

        $meta_table = strtoupper($from_match[1]);

        if ($meta_table === 'COLUMNS') {
            // Standalone AST allowlist for COLUMNS strictly requires BOTH literal TABLE_NAME = '' AND COLUMN_NAME = ''
            // (so wildcard column dumps like `SELECT column_name FROM information_schema.columns WHERE table_name = 'wp_users'` remain blocked),
            // and never permits LIKE or sensitive core tables in standalone mode.
            if (preg_match('/\bLIKE\b/i', $ast_skeleton)) {
                return false;
            }
            if (self::sql_references_sensitive_table_literal($uncommented_sql)) {
                return false;
            }
            return preg_match('/\b`?TABLE_NAME`?\s*=\s*\'\'/i', $ast_skeleton) === 1
                && preg_match('/\b`?COLUMN_NAME`?\s*=\s*\'\'/i', $ast_skeleton) === 1;
        }

        // INFORMATION_SCHEMA.TABLES: allow exact equality `TABLE_NAME = ''`
        if (!preg_match('/\bLIKE\b/i', $ast_skeleton)) {
            return preg_match('/\b`?TABLE_NAME`?\s*=\s*\'\'/i', $ast_skeleton) === 1;
        }

        // If `LIKE` is present, permit ONLY a single `TABLE_NAME LIKE '...'` whose pattern has ZERO unescaped `%` wildcards
        if ($uncommented_sql === '' || preg_match_all('/\bLIKE\b/i', $ast_skeleton) !== 1) {
            return false;
        }
        if (preg_match('/\b`?TABLE_NAME`?\s+LIKE\s+(\'(?:\\\\.|\'\'|[^\'\\\\])*\'|"(?:\\\\.|""|[^"\\\\])*")/i', $uncommented_sql, $like_match) !== 1) {
            return false;
        }
        $like_inner      = self::unquote_sql_literal($like_match[1]);
        $without_escaped = str_replace(['\\\\%', '\\%'], ['', ''], $like_inner);
        return !str_contains($without_escaped, '%');
    }

    /**
     * Runtime verification for legitimate WordPress Core / installed Plugin / Theme schema metadata queries
     * against INFORMATION_SCHEMA.(TABLES|COLUMNS) (e.g. AffiliateWP DB trait schema/column introspection).
     *
     * Enforces 5 invariants:
     * 1) No comment-splitting on `INFORMATION_SCHEMA.(TABLES|COLUMNS)` in raw SQL.
     * 2) AST-pure standalone SELECT with zero UNION/JOIN/subquery/CONCAT/GROUP_CONCAT/timing/file primitives.
     * 3) Explicit `TABLE_SCHEMA` or `TABLE_NAME` WHERE boundary and NO sensitive credential/options/order tables.
     * 4) `realpath()`-verified originator inside WP Core, installed plugins, mu-plugins, or themes (never eval/uploads/symlinks).
     * 5) Zero HTTP request-input taint correlation (no `information_schema`, SQLi markers, or queried table/column in inputs).
     *
     * @param string     $sql
     * @param array|null $backtrace_frames Optional override for deterministic unit testing.
     * @param array|null $request_inputs   Optional guest parameter map override (`['get' => ..., 'post' => ..., 'raw' => ...]`).
     */
    public static function is_verified_runtime_schema_metadata_query(string $sql, ?array $backtrace_frames = null, ?array $request_inputs = null): bool {
        $eval = self::evaluate_verified_runtime_schema_metadata_query($sql, $backtrace_frames, $request_inputs);
        return !empty($eval['allowed']);
    }

    /**
     * Evaluate runtime verification for legitimate WordPress Core / installed Plugin / Theme schema metadata queries
     * and return structured failure reason for non-sensitive diagnostic logging when rejected.
     *
     * @param string     $sql
     * @param array|null $backtrace_frames Optional override for deterministic unit testing.
     * @param array|null $request_inputs   Optional guest parameter map override (`['params' => ..., 'surfaces' => ...]`).
     * @return array{allowed: bool, reason: string}
     */
    private static function evaluate_verified_runtime_schema_metadata_query(string $sql, ?array $backtrace_frames = null, ?array $request_inputs = null): array {
        $trimmed = trim($sql);
        if ($trimmed === '') {
            return ['allowed' => false, 'reason' => 'empty_sql'];
        }

        // 1. Raw SQL must reference INFORMATION_SCHEMA.TABLES or .COLUMNS without comment-splitting obfuscation
        if (preg_match('/(?<![a-zA-Z0-9_])`?INFORMATION_SCHEMA`?\s*\.\s*`?(?:TABLES|COLUMNS)`?(?![a-zA-Z0-9_])/i', $trimmed) !== 1) {
            return ['allowed' => false, 'reason' => 'unsupported_meta_table'];
        }

        $skeleton      = self::normalize_sql_skeleton($trimmed, true);
        $uncommented   = self::normalize_sql_skeleton($trimmed, false);
        $skeleton_stmt = (string) preg_replace('/;\s*$/', '', trim($skeleton));

        // Reject privilege/schema dumps or injection/extraction primitives
        if (preg_match('/(?<![a-zA-Z0-9_])`?INFORMATION_SCHEMA`?\s*\.\s*`?(?:SCHEMATA|USER_PRIVILEGES|SCHEMA_PRIVILEGES|TABLE_PRIVILEGES)`?(?![a-zA-Z0-9_])/i', $skeleton_stmt)) {
            return ['allowed' => false, 'reason' => 'restricted_meta_table'];
        }
        if (preg_match('/\b(?:UNION|JOIN|GROUP_CONCAT|CONCAT|CONCAT_WS|CHAR|HEX|UNHEX|SLEEP|BENCHMARK|PG_SLEEP|EXTRACTVALUE|UPDATEXML|LOAD_FILE|INTO|REGEXP|RLIKE)\b|;/i', $skeleton_stmt)) {
            return ['allowed' => false, 'reason' => 'disallowed_keyword'];
        }

        $ast_skeleton = self::normalize_metadata_probe_ast($skeleton_stmt);
        if (preg_match_all('/\bSELECT\b/i', $ast_skeleton) !== 1) {
            return ['allowed' => false, 'reason' => 'nested_select'];
        }
        if (preg_match('/^\s*SELECT\s+[a-zA-Z0-9_.*(),\s`\'=><+-]+\s+FROM\s+`?INFORMATION_SCHEMA`?\s*\.\s*`?(?:TABLES|COLUMNS)`?(?:\s+(?:AS\s+)?`?[a-zA-Z0-9_]+`?)?\s+WHERE\b/i', $ast_skeleton) !== 1) {
            return ['allowed' => false, 'reason' => 'ast_pattern_mismatch'];
        }

        // 2. Must bind TABLE_SCHEMA or TABLE_NAME and must NEVER target sensitive core/commerce credential tables
        [, $where_part, $has_where] = self::split_top_level_sql_where($uncommented);
        if (!$has_where || trim($where_part) === '') {
            return ['allowed' => false, 'reason' => 'missing_where'];
        }
        $where_skeleton = self::normalize_sql_skeleton((string) preg_replace('/;\s*$/', '', trim($where_part)), true);

        // Allow strictly typed metadata OR / inequality filters (e.g. TABLE_TYPE = 'BASE TABLE' OR TABLE_TYPE = 'VIEW')
        // while blocking boolean tautologies and arbitrary OR/!=/<> injection vectors.
        $or_check = (string) preg_replace(
            '/\bOR\s+(?:[a-zA-Z0-9_`]+\.)?`?(?:TABLE_TYPE|TABLE_NAME|COLUMN_NAME|TABLE_SCHEMA|ENGINE)`?\s*(?:=|LIKE)\s*(?:\'\'|DATABASE\s*\(\s*\)|SCHEMA\s*\(\s*\))/i',
            '',
            $where_skeleton
        );
        $or_check = (string) preg_replace(
            '/\b(?:[a-zA-Z0-9_`]+\.)?`?TABLE_TYPE`?\s*(?:!=|<>)\s*\'\'/i',
            '',
            $or_check
        );
        if (
            preg_match('/\b(?:OR)\b|!=|<>/i', $or_check) === 1
            || preg_match('/\b1\s*=\s*1\b|\'\'\s*=\s*\'\'|\bTRUE\b/i', $where_skeleton) === 1
        ) {
            return ['allowed' => false, 'reason' => 'disallowed_boolean_op'];
        }

        $has_schema_scope = preg_match('/\b`?TABLE_SCHEMA`?\s*(?:=|LIKE|IN\s*\()/i', $where_skeleton) === 1
            || preg_match('/\b(?:DATABASE|SCHEMA)\s*\(\s*\)\s*=\s*`?TABLE_SCHEMA`?/i', $where_skeleton) === 1;
        $has_table_scope = preg_match('/\b`?TABLE_NAME`?\s*(?:=|LIKE|IN\s*\()\s*\'\'/i', $where_skeleton) === 1
            || preg_match('/\b`?TABLE_NAME`?\s+IN\s*\(\s*\'\'(?:\s*,\s*\'\')*\s*\)/i', $where_skeleton) === 1;
        if (!$has_schema_scope && !$has_table_scope) {
            return ['allowed' => false, 'reason' => 'missing_schema_scope'];
        }
        if (self::sql_references_sensitive_table_literal($uncommented)) {
            return ['allowed' => false, 'reason' => 'sensitive_table_target'];
        }

        // 3. Verify genuine installed WordPress Core / Plugin / MU-Plugin / Theme PHP caller via realpath()
        $caller_reason = '';
        if (!self::is_verified_wp_code_caller($backtrace_frames, $caller_reason)) {
            return ['allowed' => false, 'reason' => $caller_reason !== '' ? $caller_reason : 'caller_unverified'];
        }

        // 4. Request taint correlation: inspect guest inputs for schema/SQLi markers or injected table/column names
        $where_identifiers = [];
        if (preg_match_all('/\b`?(?:TABLE_NAME|COLUMN_NAME)`?\s*(?:=|LIKE)\s*(\'(?:\\\\.|\'\'|[^\'\\\\])*\'|"(?:\\\\.|""|[^"\\\\])*")/i', $where_part, $id_matches)) {
            foreach ($id_matches[1] as $raw_lit) {
                $val = strtolower(trim(str_replace(['\\\\%', '\\%', '\\_'], ['', '', '_'], self::unquote_sql_literal($raw_lit))));
                if (strlen($val) >= 3) {
                    $where_identifiers[] = $val;
                }
            }
        }

        $taint = self::collect_guest_request_taint($request_inputs);
        if (self::has_sqli_or_identifier_taint($taint, $where_identifiers)) {
            return ['allowed' => false, 'reason' => 'request_taint'];
        }

        return ['allowed' => true, 'reason' => ''];
    }

    /**
     * Runtime verification for legitimate WordPress plugin queries performing UNION (ALL) SELECT
     * strictly across WordPress options and plugin-owned `*_options` tables (e.g. Uncanny Automator options lookup).
     *
     * Never permits queries referencing users, usermeta, wc_orders, woocommerce_api_keys, or non-options tables.
     *
     * @param string     $sql
     * @param array|null $backtrace_frames Optional override for deterministic unit testing.
     * @param array|null $request_inputs   Optional guest parameter map override (`['params' => ..., 'surfaces' => ...]`).
     */
    public static function is_verified_plugin_options_union_query(string $sql, ?array $backtrace_frames = null, ?array $request_inputs = null): bool {
        global $wpdb;

        $trimmed = trim($sql);
        if ($trimmed === '') {
            return false;
        }

        // Require unsplit UNION [ALL|DISTINCT] SELECT and reject comments or SQLi extraction/timing primitives
        if (preg_match('/\/\*|--|\s#|^\s*#/m', $trimmed) === 1) {
            return false;
        }
        $skeleton    = self::normalize_sql_skeleton($trimmed, true);
        $uncommented = self::normalize_sql_skeleton($trimmed, false);
        $stmt        = (string) preg_replace('/;\s*$/', '', trim($skeleton));

        if (preg_match('/\bUNION\s+(?:(?:ALL|DISTINCT)\s+)?SELECT\b/i', $stmt) !== 1) {
            return false;
        }
        if (preg_match('/(?<![a-zA-Z0-9_])INFORMATION_SCHEMA(?![a-zA-Z0-9_])|\b(?:SLEEP|BENCHMARK|PG_SLEEP|EXTRACTVALUE|UPDATEXML|LOAD_FILE|INTO|CHAR|HEX|UNHEX|GROUP_CONCAT)\b|;/i', $stmt) === 1) {
            return false;
        }

        // Never permit ANY reference to users, usermeta, WooCommerce orders/keys, or non-options core tables
        $prefix       = isset($wpdb->prefix) ? (string) $wpdb->prefix : 'wp_';
        $options_tbl  = isset($wpdb->options) ? strtolower((string) $wpdb->options) : strtolower($prefix . 'options');
        $blocked_tbls = [
            isset($wpdb->users) ? preg_quote((string) $wpdb->users, '/') : preg_quote($prefix . 'users', '/'),
            isset($wpdb->usermeta) ? preg_quote((string) $wpdb->usermeta, '/') : preg_quote($prefix . 'usermeta', '/'),
            preg_quote($prefix . 'wc_orders', '/'),
            preg_quote($prefix . 'woocommerce_api_keys', '/'),
            'wp_users',
            'wp_usermeta',
            'wp_wc_orders',
            'wp_woocommerce_api_keys',
        ];
        if (preg_match('/\b(?:' . implode('|', $blocked_tbls) . ')\b/i', $stmt) === 1) {
            return false;
        }

        // Every FROM / JOIN table across every UNION branch MUST be an `options` or `<prefix>*_options` table
        $branches = preg_split('/\bUNION\s+(?:(?:ALL|DISTINCT)\s+)?/i', $stmt);
        if (!is_array($branches) || count($branches) < 2) {
            return false;
        }
        foreach ($branches as $branch) {
            $branch = trim($branch, " \t\n\r\0\x0B()");
            if ($branch === '' || stripos($branch, 'SELECT') !== 0) {
                return false;
            }
            if (preg_match_all('/\b(?:FROM|JOIN)\s+`?(?:[a-zA-Z0-9_]+\.)?([a-zA-Z0-9_]+)`?\b/i', $branch, $tbl_matches) < 1) {
                return false;
            }
            foreach ($tbl_matches[1] as $tbl_name) {
                $tbl_lower = strtolower($tbl_name);
                $is_allowed_opt_table = ($tbl_lower === $options_tbl || $tbl_lower === 'wp_options' || str_ends_with($tbl_lower, '_options'));
                if (!$is_allowed_opt_table) {
                    return false;
                }
            }
        }

        // Must originate inside a realpath-verified WordPress Core / Plugin / Theme file
        if (!self::is_verified_wp_code_caller($backtrace_frames)) {
            return false;
        }

        // Request taint correlation: inspect guest inputs for SQLi primitives or injected option-name literals
        $literal_identifiers = [];
        foreach (self::extract_sql_string_literals($uncommented) as $lit) {
            $norm = strtolower(trim($lit));
            if (strlen($norm) >= 4) {
                $literal_identifiers[] = $norm;
            }
        }
        $taint = self::collect_guest_request_taint($request_inputs);
        if (self::has_sqli_or_identifier_taint($taint, $literal_identifiers)) {
            return false;
        }

        return true;
    }

    /**
     * Verify genuine installed WordPress Core / Plugin / MU-Plugin / Theme PHP caller via realpath().
     *
     * @param array|null $backtrace_frames Optional override for deterministic unit testing.
     */
    private static function is_verified_wp_code_caller(?array $backtrace_frames = null, string &$reject_reason = ''): bool {
        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace -- Provenance verification for runtime RASP queries
        $frames       = $backtrace_frames ?? debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 25);
        $origin_frame = null;
        foreach ($frames as $frame) {
            if (self::is_internal_db_wrapper_trace_frame($frame)) {
                continue;
            }
            $origin_frame = $frame;
            break;
        }
        if (!$origin_frame || empty($origin_frame['file'])) {
            $reject_reason = 'no_origin_frame';
            return false;
        }

        $origin_raw  = (string) $origin_frame['file'];
        $origin_norm = wp_normalize_path($origin_raw);
        if (
            str_contains($origin_norm, "eval()'d code")
            || str_contains($origin_norm, '/wp-content/uploads/')
            || str_ends_with($origin_norm, '/wp-admin/admin-ajax.php')
            || str_ends_with($origin_norm, '/wp-admin/admin-post.php')
            || str_ends_with($origin_norm, '/xmlrpc.php')
            || str_ends_with($origin_norm, '/wp-cron.php')
        ) {
            $reject_reason = 'excluded_entrypoint';
            return false;
        }

        $origin_real = realpath($origin_raw);
        if ($origin_real === false) {
            $reject_reason = 'origin_realpath_failed';
            return false;
        }
        $resolved_origin = wp_normalize_path($origin_real);
        if (!str_ends_with(strtolower($resolved_origin), '.php') || str_contains($resolved_origin, '/wp-content/uploads/')) {
            $reject_reason = 'non_php_or_uploads';
            return false;
        }

        $candidate_roots = [];
        foreach (['WP_PLUGIN_DIR', 'WPMU_PLUGIN_DIR', 'WP_CONTENT_DIR'] as $constant) {
            $path = defined($constant) ? (string) constant($constant) : '';
            if ($path !== '') {
                $candidate_roots[] = $constant === 'WP_CONTENT_DIR' ? rtrim($path, '/\\') . '/themes' : $path;
            }
        }
        if (defined('ABSPATH') && ABSPATH !== '') {
            $wpinc = defined('WPINC') ? (string) WPINC : 'wp-includes';
            $candidate_roots[] = rtrim((string) ABSPATH, '/\\') . '/' . $wpinc;
            $candidate_roots[] = rtrim((string) ABSPATH, '/\\') . '/wp-admin';
        }

        foreach ($candidate_roots as $root) {
            $root_real = realpath($root);
            if ($root_real === false) {
                continue;
            }
            $root_dir = rtrim(wp_normalize_path($root_real), '/') . '/';
            if (str_starts_with($resolved_origin, $root_dir)) {
                return true;
            }
        }

        $reject_reason = 'origin_outside_roots';
        return false;
    }

    /**
     * Collect guest request strings for RASP taint correlation.
     *
     * @param array|null $request_inputs Optional test override (`['params' => ..., 'surfaces' => ...]`).
     * @return array{params: string[], surfaces: string[]}
     */
    private static function collect_guest_request_taint(?array $request_inputs = null): array {
        $param_values = [];
        $raw_surfaces = [];

        if ($request_inputs !== null) {
            self::flatten_taint_strings($request_inputs['params'] ?? $request_inputs, $param_values);
            self::flatten_taint_strings($request_inputs['surfaces'] ?? [], $raw_surfaces);
        } else {
            // phpcs:disable WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Read-only taint correlation across raw guest request inputs
            self::flatten_taint_strings($_GET, $param_values);
            self::flatten_taint_strings($_POST, $param_values);
            self::flatten_taint_strings($_COOKIE, $param_values);
            foreach (['REQUEST_URI', 'QUERY_STRING', 'PATH_INFO', 'HTTP_USER_AGENT', 'HTTP_REFERER'] as $srv_key) {
                if (isset($_SERVER[$srv_key]) && is_string($_SERVER[$srv_key]) && $_SERVER[$srv_key] !== '') {
                    $raw_surfaces[] = (string) wp_unslash($_SERVER[$srv_key]);
                }
            }
            // phpcs:enable WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        }

        return [
            'params'   => $param_values,
            'surfaces' => $raw_surfaces,
        ];
    }

    /**
     * Check whether collected guest inputs contain SQLi primitives or injected SQL identifiers.
     *
     * @param array{params: string[], surfaces: string[]} $taint
     * @param string[]                                    $sql_identifiers
     */
    private static function has_sqli_or_identifier_taint(array $taint, array $sql_identifiers = []): bool {
        $param_values = $taint['params'];
        $raw_surfaces = $taint['surfaces'];

        foreach (array_merge($param_values, $raw_surfaces) as $raw_in) {
            $decoded = $raw_in;
            for ($pass = 0; $pass < 2; $pass++) {
                $next = rawurldecode($decoded);
                if ($next === $decoded) {
                    break;
                }
                $decoded = $next;
            }
            $cleaned = (string) preg_replace('/\/\*[\s\S]*?\*\//', '', $decoded);
            if (
                stripos($cleaned, 'information_schema') !== false
                || preg_match('/\b(?:union\s+(?:all\s+|distinct\s+)?select|extractvalue|updatexml|benchmark|pg_sleep|into\s+(?:out|dump)file|load_file)\b|\bsleep\s*\(/i', $cleaned) === 1
            ) {
                return true;
            }
        }

        if (!empty($sql_identifiers)) {
            foreach ($param_values as $param_val) {
                $norm_param = strtolower(trim(str_replace(['\\\\%', '\\%', '\\_'], ['', '', '_'], rawurldecode($param_val))));
                if ($norm_param === '') {
                    continue;
                }
                foreach ($sql_identifiers as $sql_id) {
                    if ($norm_param === $sql_id || (str_contains($norm_param, $sql_id) && preg_match('/[\'"()=;]/', $param_val) === 1)) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * Build a redacted, literal-masked SQL structural shape for forensic incident logging.
     * Strips string literals (`''`) and numeric constants (`?`) so no sensitive values leak.
     */
    private static function build_safe_log_shape(string $sql): string {
        $skeleton = self::normalize_sql_skeleton(trim($sql), true);
        $masked   = (string) preg_replace('/\b\d+\b/', '?', $skeleton);
        $single   = trim((string) preg_replace('/\s+/', ' ', $masked));
        if (strlen($single) > 180) {
            return substr($single, 0, 177) . '...';
        }
        return $single;
    }

    /**
     * Collect bounded scalar strings from nested arrays for request-taint inspection.
     *
     * @param mixed    $input
     * @param string[] $out
     */
    private static function flatten_taint_strings(mixed $input, array &$out, int $depth = 0): void {
        if ($depth > 4 || count($out) >= 256) {
            return;
        }
        if (is_string($input)) {
            if ($input !== '' && strlen($input) <= 4096) {
                $out[] = $input;
            }
            return;
        }
        if (is_array($input)) {
            foreach ($input as $v) {
                self::flatten_taint_strings($v, $out, $depth + 1);
                if (count($out) >= 256) {
                    return;
                }
            }
        }
    }

    /**
     * Check if current SQL query originates from a verified security scanner (Wordfence, Solid Security, Sucuri, etc.) or Core schema maintenance.
     *
     * @param array|null $backtrace_frames Optional override for deterministic unit testing.
     * @return bool
     */
    public static function is_legitimate_security_or_core_caller(?array $backtrace_frames = null): bool {
        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace -- Provenance validation for RASP
        $frames = $backtrace_frames ?? debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 25);
        $origin_frame = null;

        // Skip internal RASP, WAF, $wpdb / drop-in subclass wrappers, and intermediate Core library helpers
        // to locate the true direct SQL originator (while stopping immediately on any non-Core frame).
        foreach ($frames as $frame) {
            if (self::is_internal_db_wrapper_trace_frame($frame)) {
                continue;
            }

            $raw_file = (string) ($frame['file'] ?? '');
            $admin_includes_raw  = defined('ABSPATH') ? (string) ABSPATH . 'wp-admin/includes' : '';
            $admin_includes_real = $admin_includes_raw !== '' ? realpath($admin_includes_raw) : false;
            $frame_real          = $raw_file !== '' ? realpath($raw_file) : false;
            if ($admin_includes_real !== false && $frame_real !== false) {
                $admin_includes_dir = rtrim(wp_normalize_path($admin_includes_real), '/') . '/';
                $resolved_frame     = wp_normalize_path($frame_real);
                if (
                    str_starts_with($resolved_frame, $admin_includes_dir)
                    && (
                        str_ends_with($resolved_frame, '/wp-admin/includes/upgrade.php')
                        || str_ends_with($resolved_frame, '/wp-admin/includes/schema.php')
                    )
                ) {
                    return true;
                }
            }

            if (self::is_verified_core_library_frame($raw_file)) {
                continue;
            }

            $origin_frame = $frame;
            break;
        }

        if (!$origin_frame || !isset($origin_frame['file'])) {
            return false;
        }

        $origin_file = wp_normalize_path((string) $origin_frame['file']);

        // Explicitly exclude generic AJAX and POST routing entry points
        if (
            str_ends_with($origin_file, '/wp-admin/admin-ajax.php')
            || str_ends_with($origin_file, '/wp-admin/admin-post.php')
        ) {
            return false;
        }

        // Anchor legitimate security plugin callers strictly to realpath-verified WP_PLUGIN_DIR descendants (fail closed)
        if (self::is_verified_plugin_descendant((string) $origin_frame['file'], [
            'wordfence',
            'better-wp-security',
            'sucuri-scanner',
            'all-in-one-wp-security-and-firewall',
        ])) {
            return true;
        }

        return false;
    }

    /**
     * Resolve WP_PLUGIN_DIR, the approved plugin directory, and the caller file via realpath().
     * Fails closed whenever any path cannot be resolved or escapes the verified plugin root (including symlinks).
     *
     * @param string   $file_path
     * @param string[] $allowed_slugs
     */
    private static function is_verified_plugin_descendant(string $file_path, array $allowed_slugs): bool {
        $plugin_dir_raw = defined('WP_PLUGIN_DIR') ? (string) WP_PLUGIN_DIR : '';
        if ($plugin_dir_raw === '') {
            return false;
        }
        $plugin_dir_real = realpath($plugin_dir_raw);
        $file_real       = realpath($file_path);
        if ($plugin_dir_real === false || $file_real === false) {
            return false;
        }
        $resolved_root   = rtrim(wp_normalize_path($plugin_dir_real), '/');
        $resolved_origin = wp_normalize_path($file_real);

        foreach ($allowed_slugs as $slug) {
            $slug_dir_real = realpath($plugin_dir_real . DIRECTORY_SEPARATOR . $slug);
            if ($slug_dir_real === false) {
                continue;
            }
            $resolved_slug_dir = rtrim(wp_normalize_path($slug_dir_real), '/');
            if (!str_starts_with($resolved_slug_dir . '/', $resolved_root . '/')) {
                continue;
            }
            if (str_starts_with($resolved_origin, $resolved_slug_dir . '/')) {
                return true;
            }
        }

        return false;
    }

    /**
     * Resolve WP_PLUGIN_DIR and a caller path via realpath() with zero lexical fallback.
     * Excludes generic AJAX/POST routers and any symlink targets outside WP_PLUGIN_DIR.
     */
    private static function is_verified_any_plugin_descendant(string $file_path): bool {
        $plugin_dir_raw = defined('WP_PLUGIN_DIR') ? (string) WP_PLUGIN_DIR : '';
        if ($plugin_dir_raw === '') {
            return false;
        }
        $plugin_dir_real = realpath($plugin_dir_raw);
        $file_real       = realpath($file_path);
        if ($plugin_dir_real === false || $file_real === false) {
            return false;
        }
        $resolved_root   = rtrim(wp_normalize_path($plugin_dir_real), '/') . '/';
        $resolved_origin = wp_normalize_path($file_real);

        if (!str_starts_with($resolved_origin, $resolved_root)) {
            return false;
        }

        return !str_ends_with($resolved_origin, '/admin-ajax.php')
            && !str_ends_with($resolved_origin, '/admin-post.php');
    }

    /**
     * Recursively inspect userdata/feed payload arguments (depth-bounded) for privileged roles or capabilities.
     */
    private static function contains_privileged_role_payload(mixed $value, int $depth = 0): bool {
        if ($depth > 5) {
            return false;
        }
        if (is_object($value)) {
            $value = get_object_vars($value);
        }
        if (!is_array($value)) {
            return false;
        }
        if (!empty($value['role']) && is_string($value['role'])) {
            if (class_exists(FirewallEngine::class) && FirewallEngine::is_privileged_role($value['role'])) {
                return true;
            }
        }
        if (!empty($value['roles']) && is_array($value['roles'])) {
            foreach ($value['roles'] as $r_item) {
                if (is_string($r_item) && class_exists(FirewallEngine::class) && FirewallEngine::is_privileged_role($r_item)) {
                    return true;
                }
            }
        }
        if (!empty($value['wp_capabilities']) && is_array($value['wp_capabilities'])) {
            foreach (array_keys(array_filter($value['wp_capabilities'])) as $cap_item) {
                if (class_exists(FirewallEngine::class) && FirewallEngine::is_privileged_role((string) $cap_item)) {
                    return true;
                }
            }
        }
        foreach ($value as $nested) {
            if ((is_array($nested) || is_object($nested)) && self::contains_privileged_role_payload($nested, $depth + 1)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Multi-factor verification for legitimate user registrations, password resets,
     * and guest checkout mutations on $wpdb->users.
     *
     * @param string     $sql
     * @param array|null $backtrace_frames Optional override for deterministic unit testing.
     * @return bool
     */
    public static function is_legitimate_users_table_mutation(string $sql, ?array $backtrace_frames = null): bool {
        // 1. Verify caller provenance: immediate caller invoking $wpdb must be Core, WooCommerce, or an explicitly verified registration plugin
        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace -- Provenance validation for RASP
        $frames = $backtrace_frames ?? debug_backtrace(0, 25);
        $origin_frame = null;

        // Skip internal RASP, WAF, $wpdb, and DB drop-in wrapper frames to locate the true SQL originator
        foreach ($frames as $frame) {
            if (self::is_internal_db_wrapper_trace_frame($frame)) {
                continue;
            }
            $origin_frame = $frame;
            break;
        }

        if (!$origin_frame || !isset($origin_frame['file'])) {
            return false;
        }

        $origin_raw  = (string) $origin_frame['file'];
        $origin_real = realpath($origin_raw);
        $origin_file = $origin_real !== false ? wp_normalize_path($origin_real) : wp_normalize_path($origin_raw);

        $is_core_origin = false;
        if ($origin_real !== false && defined('ABSPATH')) {
            $wp_includes_real = realpath((string) ABSPATH . 'wp-includes');
            if ($wp_includes_real !== false) {
                $wp_includes_dir = rtrim(wp_normalize_path($wp_includes_real), '/') . '/';
                $is_core_origin  = str_starts_with($origin_file, $wp_includes_dir)
                    && (
                        str_ends_with($origin_file, '/wp-includes/user.php')
                        || str_ends_with($origin_file, '/wp-includes/pluggable.php')
                    );
            }
        }

        $is_wc_origin = self::is_verified_plugin_descendant($origin_raw, ['woocommerce'])
            && (
                str_contains($origin_file, '/woocommerce/includes/wc-user-functions.php')
                || str_contains($origin_file, '/woocommerce/includes/class-wc-form-handler.php')
                || str_contains($origin_file, '/woocommerce/includes/data-stores/class-wc-customer-data-store')
                || str_contains($origin_file, '/woocommerce/packages/')
                || str_contains($origin_file, '/woocommerce/src/StoreApi/')
                || str_contains($origin_file, '/woocommerce/src/Internal/CustomerEmailVerification/')
            );

        $verified_registration_slugs = [
            'gravityformsuserregistration',
            'profile-builder',
            'wpforms-user-registration',
            'ultimate-member',
            'user-registration',
        ];
        $is_verified_registration_origin = self::is_verified_plugin_descendant($origin_raw, $verified_registration_slugs);

        $is_registered_plugin_origin = !$is_core_origin
            && !$is_wc_origin
            && self::is_verified_any_plugin_descendant($origin_raw);

        if (!$is_core_origin && !$is_wc_origin && !$is_registered_plugin_origin) {
            return false;
        }

        // 2. Allowed column boundaries for legitimate user creation/update
        $allowed_columns = [
            'user_login',
            'user_pass',
            'user_nicename',
            'user_email',
            'user_url',
            'user_registered',
            'user_activation_key',
            'user_status',
            'display_name',
            'id',
        ];

        // Reject any query containing subqueries, UNIONs, stacked statements, or dangerous system functions
        $skeleton = (string) preg_replace("/'(?:\\\\.|[^'\\\\])*'|\"(?:\\\\.|[^\"\\\\])*\"/", "''", $sql);
        if (preg_match('/\b(?:SELECT|UNION|BENCHMARK|SLEEP|LOAD_FILE|INTO\s+OUTFILE|INTO\s+DUMPFILE)\b|;/i', $skeleton)) {
            return false;
        }

        // 3. Inspect columns, enforce single-row tuple, and verify role/registration policy in INSERT query
        // Direct INSERT INTO $wpdb->users is strictly reserved for Core, WooCommerce, or explicitly verified registration plugins
        if (preg_match('/^\s*INSERT\s+INTO\s+`?[a-zA-Z0-9_]+`?\s*\(([^)]+)\)\s*VALUES\s*(.+)$/is', $sql, $insert_matches)) {
            if (!$is_core_origin && !$is_wc_origin && !$is_verified_registration_origin) {
                return false;
            }
            $cols = array_map(function ($c) {
                return strtolower(trim(str_replace('`', '', $c)));
            }, explode(',', $insert_matches[1]));

            foreach ($cols as $col) {
                if (!in_array($col, $allowed_columns, true)) {
                    return false;
                }
            }

            // Enforce single-row INSERT: reject multiple value tuples like `(...), (...)`
            $values_clause = trim($insert_matches[2]);
            $values_skeleton = (string) preg_replace("/'(?:\\\\.|[^'\\\\])*'|\"(?:\\\\.|[^\"\\\\])*\"/", "''", $values_clause);
            if (preg_match('/\)\s*,\s*\(/', $values_skeleton)) {
                return false;
            }
            if (!preg_match('/^\s*\([^()]+\)\s*;?\s*$/', $values_skeleton)) {
                return false;
            }

            // 3b. Pre-Insert Role & Registration Policy Verification (during unauthenticated guest sessions)
            if (!function_exists('is_user_logged_in') || !is_user_logged_in()) {
                // Verify default_role option has not been poisoned to a privileged role
                $default_role = function_exists('get_option') ? (string) get_option('default_role', 'subscriber') : 'subscriber';
                if (class_exists(FirewallEngine::class) && FirewallEngine::is_privileged_role($default_role)) {
                    return false;
                }

                // Require a recognized registration operation in the call stack and validate its arguments
                $full_frames = $frames;
                $has_recognized_registration_frame = false;
                $recognized_reg_functions = ['wp_insert_user', 'wp_create_user', 'wc_create_new_customer', 'register_new_user'];
                $recognized_reg_classes   = ['GF_User_Registration', 'GFUserRegistration', 'WPPB_Form_Builder', 'WPForms_User_Registration', 'UM\\Core\\User', 'UR_Form_Handler'];

                foreach ($full_frames as $ff) {
                    $fn    = (string) ($ff['function'] ?? '');
                    $class = (string) ($ff['class'] ?? '');

                    $is_reg_fn    = in_array($fn, $recognized_reg_functions, true);
                    $is_reg_class = $class !== '' && in_array($class, $recognized_reg_classes, true)
                        && in_array($fn, ['create_user', 'process_feed', 'register_user', 'insert_user', 'handle_registration'], true);

                    if ($is_reg_fn || $is_reg_class) {
                        $has_recognized_registration_frame = true;

                        foreach ((array) ($ff['args'] ?? []) as $arg) {
                            if (self::contains_privileged_role_payload($arg)) {
                                return false;
                            }
                        }
                    }
                }

                if (!$has_recognized_registration_frame) {
                    return false;
                }
            }

            return true;
        }

        // 4. Require an explicit, strictly bounded single-row WHERE clause on all UPDATE statements
        if (preg_match('/^\s*UPDATE\s+`?[a-zA-Z0-9_]+`?\s+SET\s+(.+?)\s+WHERE\s+(.+)$/is', $sql, $update_matches)) {
            $set_clause_raw   = $update_matches[1];
            $where_clause_raw = trim($update_matches[2]);

            // Strip trailing semicolons
            $where_clause_raw = rtrim($where_clause_raw, ';');

            // Skeleton of WHERE clause with strings stripped for syntax checks
            $where_skeleton = (string) preg_replace("/'(?:\\\\.|[^'\\\\])*'|\"(?:\\\\.|[^\"\\\\])*\"/", "''", $where_clause_raw);

            // Reject tautologies, range expansions, inequalities, comments, and multi-record predicates
            if (preg_match('/\b(?:1\s*=\s*1|0\s*=\s*0|true|null\s+is\s+null)\b|--|\/\*|\bOR\b|!=|<>|>|<|\bLIKE\b|\bNOT\b|\bIN\b|\bBETWEEN\b/i', $where_skeleton)) {
                return false;
            }

            // Single-row uniqueness constraint: ONLY `ID` / `id` (PRIMARY KEY) or `user_login` (UNIQUE constraint).
            // Reject non-unique columns like user_email and user_activation_key which lack unique schema constraints.
            if (!preg_match('/^\s*`?(ID|id|user_login)`?\s*=\s*(.+?)(?:\s+LIMIT\s+\d+)?\s*$/i', $where_clause_raw, $pred_matches)) {
                return false;
            }

            $pred_col = strtolower($pred_matches[1]);
            $pred_val = trim($pred_matches[2]);

            // Validate that the predicate target value is non-empty, strictly typed, and bounds exactly one row:
            if ($pred_col === 'id') {
                // Must be a positive integer > 0 (WordPress user IDs start at 1)
                if (!preg_match('/^[1-9]\d*$/', $pred_val)) {
                    return false;
                }
            } elseif ($pred_col === 'user_login') {
                // Must be a non-empty string literal or prepared statement placeholder (%s or ?)
                if ($pred_val === '%s' || $pred_val === '?') {
                    // Valid prepared statement placeholder
                } elseif (preg_match('/^\'((?:\\\\.|[^\'\\\\])+)\'$/s', $pred_val, $login_match)) {
                    if (trim(stripslashes($login_match[1])) === '') {
                        return false;
                    }
                } elseif (preg_match('/^"((?:\\\\.|[^"\\\\])+)"$/s', $pred_val, $login_match)) {
                    if (trim(stripslashes($login_match[1])) === '') {
                        return false;
                    }
                } else {
                    return false;
                }
            } else {
                return false;
            }

            // Inspect columns in SET clause
            $set_skeleton = (string) preg_replace("/'(?:\\\\.|[^'\\\\])*'|\"(?:\\\\.|[^\"\\\\])*\"/", "''", $set_clause_raw);
            if (preg_match_all('/`?([a-zA-Z0-9_]+)`?\s*=/i', $set_skeleton, $col_matches)) {
                $mutated_cols = [];
                foreach ($col_matches[1] as $col) {
                    $col_clean = strtolower($col);
                    if (!in_array($col_clean, $allowed_columns, true)) {
                        return false;
                    }
                    $mutated_cols[] = $col_clean;
                }
                $mutated_cols = array_values(array_unique($mutated_cols));

                // Third-party registration/LMS plugins (e.g. Gravity Forms User Registration, LearnDash, MemberPress)
                // may ONLY update non-credential profile/status columns on a single positive integer ID of a freshly registered non-privileged user.
                if ($is_registered_plugin_origin) {
                    if ($pred_col !== 'id') {
                        return false;
                    }
                    $safe_plugin_registration_cols = ['user_status', 'display_name', 'user_nicename', 'user_url'];
                    foreach ($mutated_cols as $m_col) {
                        if (!in_array($m_col, $safe_plugin_registration_cols, true)) {
                            return false;
                        }
                    }
                    $target_user = function_exists('get_userdata') ? get_userdata((int) $pred_val) : null;
                    if (!($target_user instanceof \WP_User)) {
                        return false;
                    }
                    if (
                        (class_exists(FirewallEngine::class) && FirewallEngine::is_user_privileged($target_user))
                        || $target_user->has_cap('manage_options')
                        || $target_user->has_cap('administrator')
                        || $target_user->has_cap('edit_users')
                    ) {
                        return false;
                    }
                    return self::is_within_registration_window($target_user, 120);
                }

                // 5. Target User Boundary & Cryptographic Auth Lifecycle Verification
                // Enforced unconditionally for BOTH unauthenticated visitors AND logged-in non-administrators
                // (Subscribers / WooCommerce Customers must NEVER gain an implicit bypass to mutate credentials or other accounts).
                $is_logged_in = function_exists('is_user_logged_in') && is_user_logged_in();
                $current_uid  = ($is_logged_in && function_exists('get_current_user_id')) ? (int) get_current_user_id() : 0;
                $can_edit_users = $is_logged_in && function_exists('current_user_can') && current_user_can('edit_users');

                // Authorized administrators with edit_users capability (when directly evaluated) are explicitly permitted
                if ($can_edit_users) {
                    return true;
                }

                $target_user = null;
                if ($pred_col === 'id') {
                    $target_id = (int) $pred_val;
                    if (function_exists('get_userdata')) {
                        $target_user = get_userdata($target_id);
                    }
                } elseif ($pred_col === 'user_login') {
                    $login_val = stripslashes(trim($pred_val, "'\""));
                    if (function_exists('get_user_by')) {
                        $target_user = get_user_by('login', $login_val);
                    }
                }

                // Target user must exist and be an authentic WP_User instance
                if (!($target_user instanceof \WP_User)) {
                    return false;
                }

                $target_uid = (int) $target_user->ID;

                // Logged-in non-admin cross-user boundary: a Subscriber/Customer can NEVER mutate another user's row
                if ($is_logged_in && $target_uid !== $current_uid) {
                    return false;
                }

                // 5A. Password-Reset Key Issuance (get_password_reset_key / retrieve_password):
                // Permitted when called from get_password_reset_key / retrieve_password, mutating user_activation_key
                // to a non-empty token, and NOT altering user_pass (written user_pass must match existing user_pass).
                if ($is_core_origin && in_array('user_activation_key', $mutated_cols, true)) {
                    $has_reset_key_generator = false;
                    foreach ($frames as $fr) {
                        $fn = (string) ($fr['function'] ?? '');
                        if ($fn === 'get_password_reset_key' || $fn === 'retrieve_password') {
                            $has_reset_key_generator = true;
                            break;
                        }
                    }
                    // Ensure SET user_activation_key is writing a non-empty token (not clearing it without reset verification)
                    $writes_non_empty_key = !preg_match('/`?user_activation_key`?\s*=\s*(?:\'\'|""|\'\s*\'|"\s*")/i', $set_clause_raw);

                    // If user_pass is in the query, verify it is identical to existing user_pass (never altered)
                    $pass_not_altered = true;
                    if (in_array('user_pass', $mutated_cols, true)) {
                        if (preg_match('/`?user_pass`?\s*=\s*([\'"])(.+?)\1/i', $set_clause_raw, $pass_m)) {
                            $pass_not_altered = hash_equals((string) $target_user->user_pass, $pass_m[2]);
                        } else {
                            $pass_not_altered = false;
                        }
                    }

                    if ($has_reset_key_generator && $writes_non_empty_key && $pass_not_altered) {
                        return true;
                    }
                }

                // 5A-bis. Post-login or verified customer email-verification activation-key clearing:
                // Core wp_signon(), WC_Form_Handler::process_login(), and WooCommerce CustomerEmailVerification
                // clear user_activation_key = '' on a single verified user ID.
                if (
                    ($is_core_origin || $is_wc_origin)
                    && $pred_col === 'id'
                    && $mutated_cols === ['user_activation_key']
                    && preg_match('/^\s*`?user_activation_key`?\s*=\s*(?:\'\'|"")\s*$/i', trim($set_clause_raw))
                    && (
                        self::is_verified_signon_activation_clear_authorized($target_uid, $frames)
                        || self::is_verified_wc_email_verification_clear_authorized($target_user, $frames)
                    )
                ) {
                    return true;
                }

                // 5B. Password Rehash, Verified Password Reset, or Logged-In Verified Self-Password Change:
                // Note: Core wp_update_user() / WC_Customer_Data_Store::update() merge existing user_pass and
                // user_activation_key fields into SET even during non-credential profile updates (e.g. checkout).
                // Only treat user_pass / user_activation_key as credential mutations if at least one column is actually modified.
                $alters_credential_cols = false;
                if ($mutated_cols === ['user_pass'] || $mutated_cols === ['user_activation_key']) {
                    // Standalone credential-only UPDATE (SET user_pass = ... or SET user_activation_key = ...)
                    // is ALWAYS treated as a credential mutation — never as a wp_insert_user() profile update.
                    $alters_credential_cols = true;
                } else {
                    if (in_array('user_pass', $mutated_cols, true)) {
                        $written_pass  = self::extract_set_column_string_literal($set_clause_raw, 'user_pass');
                        $existing_pass = isset($target_user->user_pass) ? (string) $target_user->user_pass : '';
                        $is_wc_empty_pass_noop = (
                            $written_pass === ''
                            && $is_logged_in
                            && $target_uid === $current_uid
                            && $is_wc_origin
                            && !(
                                (class_exists(FirewallEngine::class) && FirewallEngine::is_user_privileged($target_user))
                                || $target_user->has_cap('manage_options')
                                || $target_user->has_cap('administrator')
                                || $target_user->has_cap('edit_users')
                            )
                        );
                        if (!$is_wc_empty_pass_noop && ($written_pass === null || $existing_pass === '' || !hash_equals($existing_pass, $written_pass))) {
                            $alters_credential_cols = true;
                        }
                    }
                    if (!$alters_credential_cols && in_array('user_activation_key', $mutated_cols, true)) {
                        $written_key  = self::extract_set_column_string_literal($set_clause_raw, 'user_activation_key');
                        $existing_key = isset($target_user->user_activation_key) ? (string) $target_user->user_activation_key : null;
                        $is_safe_self_clear = (
                            $written_key === ''
                            && $is_logged_in
                            && $target_uid === $current_uid
                            && ($is_core_origin || $is_wc_origin)
                        );
                        if (!$is_safe_self_clear && ($written_key === null || $existing_key === null || !hash_equals($existing_key, $written_key))) {
                            $alters_credential_cols = true;
                        }
                    }
                }

                if ($alters_credential_cols) {
                    if ($is_core_origin && self::is_verified_password_mutation_authorized($target_user)) {
                        return true;
                    }

                    // Logged-in user changing their OWN user_pass (not another user's and not user_activation_key)
                    // ONLY after a verified authentication transition (Core wp_check_password, 2FA, WebAuthn, or opted-in SSO — NEVER cookie issuance alone).
                    $activation_key_unchanged = !in_array('user_activation_key', $mutated_cols, true);
                    if (!$activation_key_unchanged) {
                        $written_key  = self::extract_set_column_string_literal($set_clause_raw, 'user_activation_key');
                        $existing_key = isset($target_user->user_activation_key) ? (string) $target_user->user_activation_key : null;
                        $activation_key_unchanged = ($written_key !== null && $existing_key !== null && hash_equals($existing_key, $written_key));
                    }

                    if (
                        $is_logged_in
                        && $target_uid === $current_uid
                        && ($is_core_origin || $is_wc_origin)
                        && $activation_key_unchanged
                        && !empty(self::$verified_auth_users[$current_uid])
                        && (time() - (int) self::$verified_auth_users[$current_uid]) <= 120
                    ) {
                        return true;
                    }

                    return false;
                }

                // 5C. All other wp_users UPDATE mutations (e.g. display_name / user_email / user_nicename / user_url):
                // Never allow mutations on privileged/administrative accounts from non-admin paths
                if (
                    (class_exists(FirewallEngine::class) && FirewallEngine::is_user_privileged($target_user))
                    || $target_user->has_cap('manage_options')
                    || $target_user->has_cap('administrator')
                    || $target_user->has_cap('edit_users')
                ) {
                    return false;
                }

                // Logged-in customer/subscriber updating their OWN non-credential profile via Core origin (e.g. My Account -> Display Name)
                if ($is_logged_in && $target_uid === $current_uid && ($is_core_origin || $is_wc_origin)) {
                    return true;
                }

                // Unauthenticated visitors may only update non-privileged rows within the 120s registration window
                if (!self::is_within_registration_window($target_user, 120)) {
                    return false;
                }

                return true;
            }
        }

        return false;
    }

    /**
     * Cryptographically verify that an unauthenticated `user_pass` mutation on `$target_user`
     * is authorized by either:
     * 1. A verified login password check (`wp_check_password`) matching `$target_user->ID` and `$target_user->user_pass`, OR
     * 2. A verified password-reset key check (`check_password_reset_key` / `validate_password_reset`) where
     *    `$target_user->user_activation_key` is non-empty and matches the request's reset token.
     *
     * Rejects unverified direct calls to `reset_password($user, $pass)` or `wp_set_password($pass, $uid)`
     * from vulnerable guest plugin handlers.
     */
    private static function is_verified_password_mutation_authorized(\WP_User $target_user): bool {
        $uid = (int) $target_user->ID;
        if ($uid <= 0) {
            return false;
        }

        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace -- RASP call-stack verification with arguments
        $full_frames              = debug_backtrace(0, 20);
        $candidate_key_from_frame = '';
        $in_wp_check_password     = false;
        $in_reset_password        = false;

        foreach ($full_frames as $fr) {
            $fn   = (string) $fr['function'];
            $file = isset($fr['file']) ? wp_normalize_path((string) $fr['file']) : '';

            // Reject if any third-party plugin (outside WooCommerce) directly called wp_set_password()
            if ($fn === 'wp_set_password' && $file !== '' && str_contains($file, '/wp-content/plugins/') && !str_contains($file, '/plugins/woocommerce/')) {
                return false;
            }

            if ($fn === 'wp_check_password') {
                $arg_uid = isset($fr['args'][2]) && is_numeric($fr['args'][2]) ? (int) $fr['args'][2] : 0;
                if ($arg_uid === 0 || $arg_uid === $uid) {
                    $in_wp_check_password = true;
                }
            } elseif ($fn === 'wp_authenticate_username_password' || $fn === 'wp_authenticate_email_password') {
                $raw_login = $fr['args'][1] ?? '';
                if ($raw_login instanceof \SensitiveParameterValue) {
                    $raw_login = $raw_login->getValue();
                }
                $arg_login = is_string($raw_login) ? trim($raw_login) : '';
                if (
                    $arg_login === ''
                    || strcasecmp($arg_login, $target_user->user_login) === 0
                    || strcasecmp($arg_login, $target_user->user_email) === 0
                ) {
                    $in_wp_check_password = true;
                }
            }

            if ($fn === 'reset_password') {
                $arg_user = $fr['args'][0] ?? null;
                if ($arg_user instanceof \WP_User && (int) $arg_user->ID === $uid) {
                    $in_reset_password = true;
                }
            }

            if ($fn === 'check_password_reset_key') {
                $arg_login = isset($fr['args'][1]) && is_string($fr['args'][1]) ? trim($fr['args'][1]) : '';
                if ($arg_login === $target_user->user_login) {
                    $in_reset_password = true;
                    $raw_key = $fr['args'][0] ?? '';
                    if ($raw_key instanceof \SensitiveParameterValue) {
                        $raw_key = $raw_key->getValue();
                    }
                    if (is_string($raw_key) && $raw_key !== '') {
                        $candidate_key_from_frame = trim($raw_key);
                    }
                }
            }
        }

        // Path 1: Legitimate password reset completion inside reset_password() or check_password_reset_key()
        if ($in_reset_password) {
            $existing_key = isset($target_user->user_activation_key) ? trim((string) $target_user->user_activation_key) : '';
            if ($existing_key === '' || !str_contains($existing_key, ':')) {
                return false;
            }

            [$key_time_str, $hash_part] = explode(':', $existing_key, 2);
            if (!ctype_digit($key_time_str) || (int) $key_time_str <= 0 || $hash_part === '') {
                return false;
            }

            $key_ts = (int) $key_time_str;
            if ($key_ts > (time() + 5)) {
                return false;
            }

            // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound
            $expiration_duration = function_exists('apply_filters') ? (int) apply_filters('password_reset_expiration', 86400) : 86400;
            if ((time() - $key_ts) > $expiration_duration) {
                return false;
            }

            if (!empty(self::$verified_reset_users[$uid])) {
                $reset_rec  = self::$verified_reset_users[$uid];
                $saved_key  = $reset_rec['activation_key'];
                $saved_time = $reset_rec['timestamp'];

                if (
                    $saved_key !== ''
                    && $saved_time > 0
                    && (time() - $saved_time) <= 120
                    && hash_equals($saved_key, $existing_key)
                ) {
                    unset(self::$verified_reset_users[$uid]);
                    return true;
                }
            }

            $candidate_key = $candidate_key_from_frame;
            // phpcs:disable WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing
            if ($candidate_key === '' && !empty($_REQUEST['key']) && is_string($_REQUEST['key'])) {
                $candidate_key = sanitize_text_field(wp_unslash($_REQUEST['key']));
            } elseif ($candidate_key === '' && !empty($_REQUEST['rp_key']) && is_string($_REQUEST['rp_key'])) {
                $candidate_key = sanitize_text_field(wp_unslash($_REQUEST['rp_key']));
            } elseif ($candidate_key === '' && !empty($_POST['reset_key']) && is_string($_POST['reset_key'])) {
                $candidate_key = sanitize_text_field(wp_unslash($_POST['reset_key']));
            } elseif ($candidate_key === '' && !empty($_COOKIE)) {
                foreach ($_COOKIE as $ck_name => $ck_val) {
                    if (is_string($ck_name) && str_starts_with($ck_name, 'wp-resetpass-') && is_string($ck_val)) {
                        $parts = explode(':', sanitize_text_field(wp_unslash($ck_val)), 2);
                        if (count($parts) === 2 && rawurldecode($parts[0]) === $target_user->user_login) {
                            $candidate_key = trim($parts[1]);
                            break;
                        }
                    }
                }
            }
            // phpcs:enable WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing

            if ($candidate_key !== '' && preg_match('/^[a-zA-Z0-9]{16,64}$/', $candidate_key)) {
                if (function_exists('wp_verify_fast_hash') && wp_verify_fast_hash($candidate_key, $hash_part)) {
                    unset(self::$verified_reset_users[$uid]);
                    return true;
                }
            }

            return false;
        }

        // Path 2: Legitimate login password rehash inside authentic WordPress 7.0 Core authentication stack
        if ($in_wp_check_password) {
            $canonical_user      = defined('ABSPATH') && defined('WPINC') ? wp_normalize_path(ABSPATH . WPINC . '/user.php') : '';
            $canonical_pluggable = defined('ABSPATH') && defined('WPINC') ? wp_normalize_path(ABSPATH . WPINC . '/pluggable.php') : '';
            $has_direct_rehash_stack = false;

            for ($i = 0; $i < count($full_frames); $i++) {
                $fn = $full_frames[$i]['function'];
                if ($fn === 'wp_set_password') {
                    $arg_uid     = isset($full_frames[$i]['args'][1]) ? (int) $full_frames[$i]['args'][1] : 0;
                    $caller_fn   = $full_frames[$i + 1]['function'] ?? '';
                    $caller_file = isset($full_frames[$i]['file']) ? wp_normalize_path((string) $full_frames[$i]['file']) : '';

                    $is_core_auth_caller = (
                        (($caller_fn === 'wp_authenticate_username_password' || $caller_fn === 'wp_authenticate_email_password')
                            && $canonical_user !== '' && $caller_file === $canonical_user)
                        || ($caller_fn === 'wp_check_password'
                            && $canonical_pluggable !== '' && $caller_file === $canonical_pluggable)
                    );

                    if ($arg_uid === $uid && $is_core_auth_caller) {
                        $has_direct_rehash_stack = true;
                    }
                    break;
                }
            }

            if (!$has_direct_rehash_stack) {
                return false;
            }

            $current_hash = (string) $target_user->user_pass;
            $needs_rehash = (strlen($current_hash) <= 32)
                || (function_exists('wp_password_needs_rehash') && wp_password_needs_rehash($current_hash, $uid));

            if (!$needs_rehash) {
                return false;
            }

            unset(self::$verified_password_users[$uid]);
            return true;
        }

        return false;
    }

    /**
     * Authorize clearing user_activation_key = '' exclusively when executed inside canonical
     * WordPress Core wp_signon() after an in-request password or auth-cookie verification.
     *
     * @param int   $uid
     * @param array $frames
     * @return bool
     */
    private static function is_verified_signon_activation_clear_authorized(int $uid, array $frames): bool {
        if ($uid <= 0) {
            return false;
        }

        $wpinc_rel   = defined('WPINC') ? trim((string) WPINC, '/') : 'wp-includes';
        $has_core_fn = false;
        foreach ($frames as $fr) {
            $fn    = (string) ($fr['function'] ?? '');
            $class = (string) ($fr['class'] ?? '');
            $file  = isset($fr['file']) ? wp_normalize_path((string) $fr['file']) : '';
            if (
                ($fn === 'wp_signon' || $fn === 'reset_password')
                && self::matches_core_file_path($file, $wpinc_rel . '/user.php')
            ) {
                $has_core_fn = true;
                break;
            }
            if (
                $fn === 'process_login'
                && (
                    $class === 'WC_Form_Handler'
                    || (
                        str_ends_with($file, '/woocommerce/includes/class-wc-form-handler.php')
                        && self::is_verified_plugin_descendant($file, ['woocommerce'])
                    )
                )
            ) {
                $has_core_fn = true;
                break;
            }
        }

        if (!$has_core_fn) {
            return false;
        }

        $now = time();
        if (!empty(self::$verified_login_users[$uid]) && ($now - (int) self::$verified_login_users[$uid]) <= 120) {
            return true;
        }
        if (!empty(self::$verified_password_users[$uid]['timestamp']) && ($now - (int) self::$verified_password_users[$uid]['timestamp']) <= 120) {
            return true;
        }
        if (!empty(self::$verified_reset_users[$uid]['timestamp']) && ($now - (int) self::$verified_reset_users[$uid]['timestamp']) <= 120) {
            return true;
        }

        return false;
    }

    /**
     * Extract a single quoted string literal assigned to `$column` in a SQL `SET` clause.
     * Fails closed (`null`) if the column is assigned via an expression, placeholder, NULL, or duplicate assignment.
     */
    private static function extract_set_column_string_literal(string $set_clause_raw, string $column): ?string {
        $pattern = '/(?:^|,)\s*`?' . preg_quote($column, '/') . '`?\s*=\s*([\'"])((?:\\\\.|(?!\1).)*)\1\s*(?=,|$)/is';
        if (preg_match_all($pattern, $set_clause_raw, $matches, PREG_SET_ORDER) !== 1) {
            return null;
        }

        return stripslashes($matches[0][2]);
    }

    /**
     * Authorize clearing `user_activation_key = ''` when executed inside WooCommerce's canonical
     * `CustomerEmailVerification\VerificationController` for a non-privileged customer account.
     *
     * Requires:
     * 1. Target user is strictly non-privileged (never Administrator / Shop Manager / Editor).
     * 2. Call stack originates from verified WooCommerce `CustomerEmailVerification\VerificationController.php`.
     * 3. Cryptographic proof that authentication or key verification actually succeeded for `$uid`:
     *    - Either a verified Core password / 2FA / WebAuthn / opted-in SSO transition succeeded in this request (`$verified_auth_users[$uid]` — NEVER bare `wp_set_auth_cookie()`),
     *    - OR the supplied `wc_verify_email_key` cryptographically matches `$target_user->user_activation_key`
     *      (never trusting URL query-parameter presence alone).
     *
     * @param \WP_User $target_user
     * @param array    $frames
     * @return bool
     */
    private static function is_verified_wc_email_verification_clear_authorized(\WP_User $target_user, array $frames): bool {
        $uid = (int) $target_user->ID;
        if ($uid <= 0) {
            return false;
        }

        if (
            (class_exists(FirewallEngine::class) && FirewallEngine::is_user_privileged($target_user))
            || $target_user->has_cap('manage_options')
            || $target_user->has_cap('administrator')
            || $target_user->has_cap('edit_users')
        ) {
            return false;
        }

        $has_wc_verification_controller = false;
        foreach ($frames as $fr) {
            $class = ltrim((string) ($fr['class'] ?? ''), '\\');
            $file  = isset($fr['file']) ? wp_normalize_path((string) $fr['file']) : '';

            if (
                $file !== ''
                && str_ends_with($file, '/woocommerce/src/Internal/CustomerEmailVerification/VerificationController.php')
                && self::is_verified_plugin_descendant($file, ['woocommerce'])
            ) {
                $has_wc_verification_controller = true;
                break;
            }
            if ($class === 'Automattic\\WooCommerce\\Internal\\CustomerEmailVerification\\VerificationController' && $file !== '' && self::is_verified_plugin_descendant($file, ['woocommerce'])) {
                $has_wc_verification_controller = true;
                break;
            }
        }

        if (!$has_wc_verification_controller) {
            return false;
        }

        // Primary proof: Verified Core password / 2FA / WebAuthn / opted-in SSO authentication in this request
        // (Bare wp_set_auth_cookie() without password/cryptographic verification is NOT sufficient).
        $now = time();
        if (
            (!empty(self::$verified_auth_users[$uid]) && ($now - (int) self::$verified_auth_users[$uid]) <= 120)
            || (!empty(self::$verified_password_users[$uid]['timestamp']) && ($now - (int) self::$verified_password_users[$uid]['timestamp']) <= 120)
        ) {
            return true;
        }

        // Secondary proof: Cryptographically verify `wc_verify_email_key` + `wc_verify_email_user` against stored `user_activation_key`
        $existing_key = trim((string) ($target_user->user_activation_key ?? ''));
        if ($existing_key === '') {
            return false;
        }

        // phpcs:disable WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing -- RASP cryptographic verification of WooCommerce email verification key
        $req_uid = isset($_REQUEST['wc_verify_email_user']) && is_scalar($_REQUEST['wc_verify_email_user'])
            ? (int) sanitize_text_field(wp_unslash((string) $_REQUEST['wc_verify_email_user']))
            : 0;
        $verify_token = isset($_REQUEST['wc_verify_email_key']) && is_string($_REQUEST['wc_verify_email_key'])
            ? trim(sanitize_text_field(wp_unslash($_REQUEST['wc_verify_email_key'])))
            : '';
        // phpcs:enable WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing

        if (($req_uid > 0 && $req_uid !== $uid) || !preg_match('/^[a-zA-Z0-9]{16,64}$/', $verify_token)) {
            return false;
        }

        $hash_part = $existing_key;
        if (str_contains($existing_key, ':')) {
            [$key_time_str, $parsed_hash] = explode(':', $existing_key, 2);
            if (!ctype_digit($key_time_str) || (int) $key_time_str <= 0 || $parsed_hash === '') {
                return false;
            }
            if ((int) $key_time_str > ($now + 5) || ($now - (int) $key_time_str) > (7 * 86400)) {
                return false;
            }
            $hash_part = $parsed_hash;
        }

        if (function_exists('wp_verify_fast_hash') && str_starts_with($hash_part, '$generic$')) {
            return wp_verify_fast_hash($verify_token, $hash_part);
        }

        if (class_exists('\\PasswordHash') && str_starts_with($hash_part, '$P$')) {
            $hasher = new \PasswordHash(8, true);
            return (bool) $hasher->CheckPassword($verify_token, $hash_part);
        }

        return false;
    }

    /**
     * Verify whether a target user was authentically registered within the allowed registration window.
     * Delegates directly to the canonical FirewallEngine::is_within_registration_window helper.
     * Fails closed if FirewallEngine is unavailable.
     *
     * @param \WP_User $user
     * @param int      $max_age_seconds Default 120 seconds
     * @return bool
     */
    public static function is_within_registration_window(\WP_User $user, int $max_age_seconds = 120): bool {
        if (class_exists(FirewallEngine::class)) {
            return FirewallEngine::is_within_registration_window($user, $max_age_seconds);
        }

        // Fail-closed if core FirewallEngine is unavailable
        return false;
    }

    /**
     * Resolve effective SQL RASP operating mode ('disabled' | 'learning' | 'enabled')
     * honoring both global WAF master controls and SQL RASP toggle.
     */
    public static function resolve_effective_rasp_mode(): string {
        return self::mode_for_settings(self::read_query_settings());
    }

    private static function read_query_settings(): array {
        return class_exists('\\WebCareProScanner\\System\\SettingsManager')
            ? self::run_internal_query(
                static fn(): array => \WebCareProScanner\System\SettingsManager::get_settings()
            )
            : [];
    }

    private static function mode_for_settings(array $settings): string {

        if (
            (array_key_exists('waf_enabled', $settings) && empty($settings['waf_enabled']))
            || (($settings['waf_mode'] ?? 'enabled') === 'disabled')
            || (array_key_exists('waf_nextgen_sql_rasp_enabled', $settings) && empty($settings['waf_nextgen_sql_rasp_enabled']))
        ) {
            return 'disabled';
        }

        if (($settings['waf_mode'] ?? 'enabled') === 'learning') {
            return 'learning';
        }

        return 'enabled';
    }

    /**
     * Allow legitimate non-critical WordPress Core option writes (e.g., cron / post-save cache options)
     * initiated by authenticated editorial/store roles (`edit_posts`) strictly through canonical
     * `wp-includes/option.php`, while keeping Subscribers/Customers and all critical privilege options
     * (`siteurl`, `home`, `active_plugins`, `users_can_register`, `default_role`, `*_user_roles`, `webcareproscan_*`)
     * strictly protected.
     *
     * @param string                                 $uncommented
     * @param array<int, array<string, mixed>>|null  $backtrace_frames
     */
    public static function is_verified_authenticated_editor_core_option_write(string $uncommented, ?array $backtrace_frames = null): bool {
        if (
            !function_exists('is_user_logged_in')
            || !is_user_logged_in()
            || !function_exists('current_user_can')
            || (!current_user_can('edit_posts') && !current_user_can('manage_woocommerce'))
        ) {
            return false;
        }

        $skeleton = self::normalize_sql_skeleton($uncommented, true);
        if (preg_match('/\b(?:UNION|SELECT|SLEEP|BENCHMARK|LOAD_FILE|INTO\s+(?:OUT|DUMP)FILE|0x[0-9a-f]{4,})\b/i', $skeleton) === 1) {
            return false;
        }

        foreach (self::extract_sql_string_literals($uncommented) as $lit) {
            if (self::is_critical_option_name($lit)) {
                return false;
            }
        }

        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace -- Provenance validation verifying canonical wp-includes/option.php caller
        $frames    = $backtrace_frames ?? debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 20);
        $wpinc_rel = defined('WPINC') ? trim((string) WPINC, '/') : 'wp-includes';
        foreach ($frames as $frame) {
            $raw_file = (string) ($frame['file'] ?? '');
            if ($raw_file !== '' && self::matches_core_file_path($raw_file, $wpinc_rel . '/option.php')) {
                return true;
            }
            if (self::is_internal_db_wrapper_trace_frame($frame)) {
                continue;
            }
            if ($raw_file === '') {
                continue;
            }
            return false;
        }

        return false;
    }

    /**
     * Allow verified installed-plugin transient/cache cleanup queries on `{$wpdb->options}`
     * triggered during authenticated editorial/shop-manager workflows (e.g., Yoast SEO
     * `WPSEO_Sitemaps_Cache_Validator::cleanup_database()` during Editor draft save/delete),
     * while strictly blocking unauthenticated guests, Subscribers/Customers, critical options,
     * and any truthy or injection-tainted predicates.
     *
     * @param string                                 $uncommented
     * @param string                                 $dml_verb
     * @param array<int, array<string, mixed>>|null  $backtrace_frames
     */
    public static function is_verified_authenticated_editorial_plugin_option_cleanup(
        string $uncommented,
        string $dml_verb = 'DELETE',
        ?array $backtrace_frames = null
    ): bool {
        if (
            strtoupper($dml_verb) !== 'DELETE'
            || !function_exists('is_user_logged_in')
            || !is_user_logged_in()
            || !function_exists('current_user_can')
            || (!current_user_can('edit_posts') && !current_user_can('manage_woocommerce'))
        ) {
            return false;
        }

        $skeleton = self::normalize_sql_skeleton($uncommented, true);
        if (preg_match('/\b(?:UNION|SELECT|SLEEP|BENCHMARK|LOAD_FILE|INTO\s+(?:OUT|DUMP)FILE|0x[0-9a-f]{4,})\b/i', $skeleton) === 1) {
            return false;
        }

        [, $where_part, $has_where] = self::split_top_level_sql_where($uncommented);
        if (!$has_where || trim($where_part) === '') {
            return false;
        }

        $where_literals = self::extract_sql_string_literals($where_part);
        if (empty($where_literals)) {
            return false;
        }

        foreach ($where_literals as $lit) {
            if (self::is_critical_option_name($lit)) {
                return false;
            }
        }

        $where_skeleton = self::normalize_sql_skeleton($where_part, true);
        // Handle Yoast SEO `WPSEO_Sitemaps_Cache_Validator::cleanup_database()` prepared literal transient clauses:
        // `WHERE 'option_name LIKE \'\\_transient\\_yst\\_sm\\_%\'' OR 'option_name LIKE \'\\_transient\\_timeout\\_yst\\_sm\\_%\''`
        $is_quoted_transient_or = preg_match('/^\s*\'\'(?:\s+\bOR\b\s+\'\')*\s*;?\s*$/i', $where_skeleton) === 1;
        if (!$is_quoted_transient_or) {
            return false;
        }

        foreach ($where_literals as $lit) {
            if (preg_match('/^option_name\s+LIKE\s+\\\\?\'(?:\\\\?_transient\\\\?_|\\\\?_site_transient\\\\?_)/i', trim($lit)) !== 1) {
                return false;
            }
        }

        return self::is_verified_wp_code_caller($backtrace_frames);
    }

    /**
     * WordPress `query` filter callback aborting dangerous guest plugin SQL queries before MySQL executes them.
     *
     * @param string $query
     * @return string
     */
    public static function inspect_guest_sql_query(string $query): string {
        if (self::$in_guard || self::$internal_query_depth > 0) {
            return $query;
        }

        self::$in_guard = true;
        try {
            // One filtered policy per query. Never carry an allowlist decision to the next query.
            $policy = self::read_query_settings();
            $rasp_mode = self::mode_for_settings($policy);
            if ($rasp_mode === 'disabled') {
                return $query;
            }

            $whitelist = $policy['waf_whitelisted_ips'] ?? '';
            if (!self::guest_surface(is_string($whitelist) ? $whitelist : '')) {
                return $query;
            }

            $anomaly = self::detect_sql_anomaly($query);
            if ($anomaly === null) {
                return $query;
            }

            $meta_reject_reason = '';
            if ($anomaly === 'INFORMATION_SCHEMA_PROBE') {
                $meta_eval = self::evaluate_verified_runtime_schema_metadata_query($query);
                if (!empty($meta_eval['allowed'])) {
                    return $query;
                }
                $meta_reject_reason = (string) $meta_eval['reason'];
            } elseif (
                $anomaly === 'UNION_SELECT_CREDENTIAL_TABLE'
                && self::is_verified_plugin_options_union_query($query)
            ) {
                return $query;
            }

            $caller    = self::resolve_culprit_caller();
            $ip        = class_exists(FirewallEngine::class) ? FirewallEngine::get_client_ip() : '127.0.0.1';
            $uri       = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '';
            $log_shape = self::build_safe_log_shape($query);
            $payload   = "Caller: {$caller} URI: {$uri}"
                . ($meta_reject_reason !== '' ? " Gate: {$meta_reject_reason}" : '')
                . ($log_shape !== '' ? " Shape: {$log_shape}" : '');

            $rule_id     = 'WAF-SQL-RASP-' . $anomaly;
            $is_learning = ($rasp_mode === 'learning');
            $reason      = $is_learning
                ? sprintf('Runtime SQL RASP observed anomalous query (%s) in Learning Mode originating from %s', $anomaly, $caller)
                : sprintf('Runtime SQL RASP aborted anomalous guest query (%s) originating from %s', $anomaly, $caller);

            self::record_event($ip, $anomaly, $caller, $uri, $is_learning ? 'monitored' : 'blocked');

            if (class_exists(FirewallEngine::class)) {
                FirewallEngine::log_incident([
                    'id'          => $rule_id,
                    'name'        => 'Runtime SQL Query AST RASP Guard',
                    'category'    => 'Next-Gen SQL RASP Defense',
                    'description' => $reason,
                    'match_type'  => 'SQL AST Anomaly',
                    'match_value' => $anomaly,
                    'payload'     => $payload,
                ], $is_learning ? 'monitored' : 'blocked');

                if ($is_learning) {
                    return $query;
                }

                $settings = class_exists('\\WebCareProScanner\\System\\SettingsManager')
                    ? \WebCareProScanner\System\SettingsManager::get_settings()
                    : [];
                $is_unverified_cf = class_exists('\\WebCareProScanner\\Firewall\\Core\\ClientIpResolver')
                    && \WebCareProScanner\Firewall\Core\ClientIpResolver::is_unverified_cloudflare_peer($ip);
                if (!empty($settings['waf_nextgen_sql_rasp_auto_ban']) && !$is_unverified_cf && !FirewallEngine::is_server_origin_or_loopback($ip)) {
                    $confirmed_anomalies = [
                        'TIME_BLIND_SQL_FUNCTION',
                        'STACKED_QUERY_ATTEMPT',
                        'FILE_IO_SQLI_PRIMITIVE',
                        'UNION_SELECT_CREDENTIAL_TABLE',
                        'ERROR_BASED_SQLI_PRIMITIVE',
                    ];
                    $is_confirmed_exploit = in_array($anomaly, $confirmed_anomalies, true);
                    $req_method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper(sanitize_key(wp_unslash($_SERVER['REQUEST_METHOD']))) : 'GET';
                    $hit_count = class_exists('\\WebCareProScanner\\Firewall\\AdaptiveRateLimiter')
                        ? (int) (\WebCareProScanner\Firewall\AdaptiveRateLimiter::increment_counter_atomic('sql_rasp_hits', $ip, 300, 1) ?? 1)
                        : 1;

                    // Prevent single storefront GET plugin query anomalies from banning new shoppers immediately
                    if ($is_confirmed_exploit || $req_method !== 'GET' || $hit_count >= 2) {
                        FirewallEngine::add_blocked_ip(
                            $ip,
                            $reason,
                            86400,
                            $rule_id,
                            'Runtime SQL RASP Guard',
                            'Next-Gen SQL RASP Defense',
                            null,
                            null,
                            true,
                            $is_confirmed_exploit
                        );
                    }
                }
            } elseif ($is_learning) {
                return $query;
            }
        } finally {
            self::$in_guard = false;
        }

        // Safely neutralize execution in MySQL without risking table corruption
        return 'SELECT NULL WHERE 1=0';
    }

    /**
     * Resolve first plugin/theme/mu-plugin frame from debug_backtrace for attribution.
     */
    private static function resolve_culprit_caller(): string {
        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace -- Security forensics attribution to pinpoint vulnerable plugin file on blocked SQLi query
        $frames = debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 25);
        $roots = [
            'plugins' => WP_PLUGIN_DIR,
            'mu-plugins' => WPMU_PLUGIN_DIR,
            'themes' => get_theme_root(),
        ];
        $fallback_frame = null;
        foreach ($frames as $frame) {
            $file = isset($frame['file']) ? wp_normalize_path((string) $frame['file']) : '';
            if ($file === '' || str_starts_with($file, wp_normalize_path(WEBCAREPROSCAN_PATH))) {
                continue;
            }
            foreach ($roots as $label => $root) {
                $relative = \WebCareProScanner\Filesystem\PathValidator::get_relative_path($file, $root);
                if ($relative !== '') {
                    return $label . '/' . $relative . ':' . (int) ($frame['line'] ?? 0);
                }
            }
            if ($fallback_frame === null && !self::is_internal_db_wrapper_trace_frame($frame)) {
                $fallback_frame = $frame;
            }
        }
        if ($fallback_frame !== null && !empty($fallback_frame['file'])) {
            $norm = wp_normalize_path((string) $fallback_frame['file']);
            $relative = \WebCareProScanner\Filesystem\PathValidator::get_relative_path($norm, ABSPATH);
            return ($relative !== '' ? $relative : basename($norm)) . ':' . (int) ($fallback_frame['line'] ?? 0);
        }
        return 'wp-content/unknown';
    }

    /**
     * Resolve active GuardedRingBuffer shard path for zero-SQL RASP telemetry storage.
     */
    public static function get_events_file_path(): string {
        if (class_exists(\WebCareProScanner\Vault\GuardedRingBuffer::class)) {
            return \WebCareProScanner\Vault\GuardedRingBuffer::getActiveShardPath('rasp', 4);
        }
        return '';
    }

    /**
     * Read bounded RASP telemetry history from GuardedRingBuffer shards (newest first).
     *
     * @return list<array<string, mixed>>
     */
    public static function get_recorded_events(): array {
        if (class_exists(\WebCareProScanner\Vault\GuardedRingBuffer::class)) {
            return \WebCareProScanner\Vault\GuardedRingBuffer::readRecent('rasp', 50);
        }
        return [];
    }

    /**
     * Append RASP telemetry event into 4-shard __halt_compiler() GuardedRingBuffer
     * (O(1) append, 2 MB rotation cap, zero wp_options SQL writes inside query filter).
     */
    private static function record_event(string $ip, string $anomaly, string $caller, string $uri, string $action = 'blocked'): void {
        if (!class_exists(\WebCareProScanner\Vault\GuardedRingBuffer::class)) {
            return;
        }

        \WebCareProScanner\Vault\GuardedRingBuffer::append('rasp', [
            'timestamp' => time(),
            'ip'        => sanitize_text_field($ip),
            'anomaly'   => sanitize_key($anomaly),
            'action'    => $action === 'monitored' ? 'monitored' : 'blocked',
            'caller'    => sanitize_text_field($caller),
            'uri'       => sanitize_text_field(substr($uri, 0, 160)),
        ], 4);
    }
}
