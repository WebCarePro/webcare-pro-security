<?php
declare(strict_types=1);

namespace WebCareProScanner\Core;

use WebCareProScanner\System\SettingsManager;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * RuntimeConfigCache
 *
 * Cached, secret-free JSON configuration snapshot (`runtime-config.json`)
 * stored in the private vault directory (`0600`). Keeps the routing flags
 * separate from the full settings. The compiled file excludes credentials and private keys.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class RuntimeConfigCache {

    public const string FILENAME = 'runtime-config.json';
    private const int SCHEMA_VERSION = 1;
    // The compiler emits a flat, fixed-size set of flags and timestamps.
    private const int MAX_SNAPSHOT_BYTES = 4096;
    private const array SNAPSHOT_FLAGS = [
        'waf_enabled', 'velocity_shield_enabled', 'form_spam_enabled',
        'egress_firewall_enabled', 'ghost_trap_enabled', 'prompt_guard_enabled',
        'script_monitor_enabled', 'security_headers_enabled',
    ];

    /**
     * Fixed settings used on public reads and form submissions. Keep large rule sets,
     * inventories, visitor state and credentials out of this batch.
     */
    private const array PUBLIC_OPTIONS = [
        'webcareproscan_activity_log_settings',
        'webcareproscan_honeytoken_settings',
        'webcareproscan_manifest_hmac',
        'webcareproscan_containment_active',
        'webcareproscan_egress_settings',
        'webcareproscan_ghost_trap_settings',
        'webcareproscan_cf_cidr_cache',
        'webcareproscan_trusted_proxies',
        'webcareproscan_behavioral_vault_folder',
        'webcareproscan_rate_limiter_settings',
        'webcareproscan_caf_lock_dormant_surface',
        'webcareproscan_learning_settings',
        'webcareproscan_canary_admin_planted',
        'webcareproscan_canary_db_planted',
    ];

    /**
     * Called after recovery and platform checks, before vault resolution.
     * These private options stay in the local WordPress option cache only.
     * Never include them in the compiled snapshot or the unbounded fallback.
     */
    public static function prime_boot_options(): void {
        global $wpdb;

        try {
            $method = isset($_SERVER['REQUEST_METHOD']) && is_string($_SERVER['REQUEST_METHOD'])
                ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'])) : '';
            if (!in_array($method, ['GET', 'HEAD', 'POST'], true)
                || (defined('WP_CLI') && WP_CLI) || (defined('DOING_CRON') && DOING_CRON)
                || is_admin() || wp_installing() || wp_using_ext_object_cache()
                || empty($wpdb->options) || !empty($wpdb->last_error)
                || MemoryGuard::get_remaining_budget_bytes(0.60) < 4 * 1024 * 1024
                || !$wpdb->has_cap('identifier_placeholders')) {
                return;
            }

            self::prime_bounded_options([
                'webcareproscan_vault_dir_token',
                'webcareproscan_storage_vault_token',
                'webcareproscan_settings',
                'webcareproscan_caf_stack_snapshot',
                // These fixed keys are read during settings hydration or request evaluation.
                // Keep the sealed keyring in the request-local option cache only.
                'webcareproscan_vault_keyring',
                'webcareproscan_vault_keyring_active',
                'webcareproscan_whitelisted_ips_meta',
                'webcareproscan_hp_salt',
            ]);
        } catch (\Throwable) {
            // A database drop-in can be unavailable this early. Keep ordinary reads.
        }
    }

    /**
     * Batch uncached reads only in WordPress's request-local object cache.
     * Consumers still use get_option() with normal filters and invalidation.
     */
    public static function prime_public_options(string $method): void {
        global $wpdb;

        if (!in_array($method, ['GET', 'HEAD', 'POST'], true)
            || ($method === 'POST' && (is_admin() || (defined('WP_CLI') && WP_CLI) || (defined('DOING_CRON') && DOING_CRON)))
            || wp_using_ext_object_cache()
            || wp_installing()
            || !empty($wpdb->last_error)
            || MemoryGuard::get_remaining_budget_bytes(0.60) < 2 * 1024 * 1024) {
            return;
        }

        // These policy options are read before the IP-specific batch. Use the
        // size-limited path only when the database supports escaped identifiers.
        try {
            $can_batch = !empty($wpdb->options) && $wpdb->has_cap('identifier_placeholders');
        } catch (\Throwable) {
            // An unavailable database drop-in must not prevent normal option reads.
            return;
        }
        if ($can_batch) {
            if (MemoryGuard::get_remaining_budget_bytes(0.60) >= 4 * 1024 * 1024) {
                self::prime_bounded_options([
                    ...self::PUBLIC_OPTIONS,
                    'webcareproscan_distributed_shield_settings',
                    'webcareproscan_prompt_guard_settings',
                    'webcareproscan_disable_application_passwords',
                    'webcareproscan_attack_surface_settings',
                ]);
            }
            return;
        }

        try {
            wp_prime_option_caches(self::PUBLIC_OPTIONS);
            if (empty($wpdb->last_error)) {
                return;
            }
        } catch (\Throwable) {
            // Optional priming must never prevent the ordinary policy reads below.
        }

        // A failed bulk SELECT can leave every requested key marked absent.
        // Let WordPress retry these options individually, preserving other misses.
        $missing = wp_cache_get('notoptions', 'options');
        if (is_array($missing)) {
            wp_cache_set('notoptions', array_diff_key($missing, array_flip(self::PUBLIC_OPTIONS)), 'options');
        }
    }

    /**
     * Prime the request's firewall reads only after client resolution. Unlike the
     * fixed flags, some rule options can be large. Leave values above 64 KiB
     * to their normal readers. No per-client data enters a persistent cache.
     */
    public static function prime_firewall_options(string $method, string $ip): void {
        global $wpdb;
        if (!in_array($method, ['GET', 'HEAD', 'POST'], true) || is_admin()
            || (defined('WP_CLI') && WP_CLI) || (defined('DOING_CRON') && DOING_CRON)
            || wp_using_ext_object_cache() || wp_installing() || empty($wpdb->options)
            || !empty($wpdb->last_error) || !filter_var($ip, FILTER_VALIDATE_IP)
            || MemoryGuard::get_remaining_budget_bytes(0.60) < 4 * 1024 * 1024) {
            return;
        }

        $digest = md5($ip);
        $keys = [
            'webcareproscan_custom_waf_rules',
            'webcareproscan_virtual_patches',
            'webcareproscan_synthesized_virtual_patches',
            'webcareproscan_pow_enforced_ips',
            'webcareproscan_custom_crawlers',
            'webcareproscan_learning_route_profiles',
            'webcareproscan_atomic_upgrade_lock',
        ];
        // On submissions batch only fixed policy. Resolve visitor state at its
        // normal point of use, including after changes made by earlier hooks.
        if ($method === 'POST') {
            $keys[] = 'webcareproscan_distributed_shield_settings';
            $keys[] = 'webcareproscan_prompt_guard_settings';
        }
        foreach ($method === 'POST' ? [] : [
            'webcareproscan_temp_allow_' . $digest,
            'webcareproscan_404_lock_' . $digest,
            'webcareproscan_tscore_' . substr($digest, 0, 16),
        ] as $key) {
            $keys[] = '_transient_timeout_' . $key;
            $keys[] = '_transient_' . $key;
        }

        self::prime_bounded_options($keys);
    }

    /** @param list<string> $keys */
    private static function prime_bounded_options(array $keys): void {
        global $wpdb;

        try {
            $autoloaded = wp_load_alloptions();
            $cached = wp_cache_get_multiple($keys, 'options');
            $missing = wp_cache_get('notoptions', 'options');
            $wanted = [];
            foreach ($keys as $key) {
                if (!isset($autoloaded[$key]) && !isset($missing[$key]) && ($cached[$key] ?? false) === false) {
                    $wanted[$key] = true;
                }
            }
            if (count($wanted) < 2) {
                return;
            }
            // A LEFT JOIN returns one empty row even when no option exists. A
            // failed or short-circuited query must never populate notoptions.
            // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- One size-limited read for uncached options only.
            $rows = \WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::run_internal_query(
                static fn() => $wpdb->get_results(
                    $wpdb->prepare(
                        sprintf(
                            'SELECT o.option_name, CASE WHEN OCTET_LENGTH(o.option_value) <= 65536 THEN o.option_value ELSE NULL END AS option_value
                             FROM (SELECT 1) AS request_lookup LEFT JOIN %%i AS o ON o.option_name IN (%s)',
                            implode(', ', array_fill(0, count($wanted), '%s'))
                        ),
                        array_merge([$wpdb->options], array_keys($wanted))
                    )
                )
            );
            // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            if (!is_array($rows) || !$rows || !empty($wpdb->last_error) || wp_using_ext_object_cache()) {
                return;
            }
            if (count($rows) === 1 && (array) $rows[0] === ['option_name' => null, 'option_value' => null]) {
                $rows = [];
            }
            $values = [];
            foreach ($rows as $row) {
                if (!isset($row->option_name) || !isset($wanted[$row->option_name]) || !property_exists($row, 'option_value')) {
                    return;
                }
                unset($wanted[$row->option_name]);
                // NULL means the option exists but exceeds the size limit.
                if ($row->option_value === null) {
                    continue;
                }
                if (!is_string($row->option_value)) {
                    return;
                }
                $values[$row->option_name] = $row->option_value;
            }
            // Validate the entire response before changing the request cache.
            foreach ($values as $name => $value) {
                wp_cache_add($name, $value, 'options');
            }
            if ($wanted) {
                $missing = wp_cache_get('notoptions', 'options');
                wp_cache_set('notoptions', $wanted + (is_array($missing) ? $missing : []), 'options');
            }
        } catch (\Throwable) {
            // Normal option and transient readers still run on every cache miss.
        }
    }

    /**
     * Optional override file path for deterministic unit tests.
     */
    public static ?string $custom_cache_path = null;

    /**
     * Per-request static cache so repeated calls within one PHP lifecycle are O(1).
     *
     * @var array<string, mixed>|null
     */
    private static ?array $memoized = null;

    /**
     * Reset per-request memoization (for unit tests or right after compile).
     */
    public static function reset_cache(): void {
        self::$memoized = null;
    }

    /**
     * Resolve the absolute path to `runtime-config.json` inside the private WAF storage root.
     */
    public static function get_cache_path(): string {
        if (self::$custom_cache_path !== null && self::$custom_cache_path !== '') {
            return self::$custom_cache_path;
        }

        if (class_exists(\WebCareProScanner\Vault\VaultLocator::class)) {
            $vault_root = \WebCareProScanner\Vault\VaultLocator::resolveRoot();
            if ($vault_root !== '') {
                return rtrim(str_replace('\\', '/', $vault_root), '/') . '/' . self::FILENAME;
            }
        }

        $root = PrivacyGate::resolve_storage_root();
        if ($root === '') {
            return '';
        }

        return rtrim(str_replace('\\', '/', $root), '/') . '/' . self::FILENAME;
    }

    /**
     * Register WordPress option-change hooks that automatically recompile the OPcache snapshot.
     */
    public static function register_invalidation_hooks(): void {
        if (!function_exists('add_action')) {
            return;
        }

        $watched_options = [
            'webcareproscan_settings',
            'webcareproscan_distributed_shield_settings',
            'webcareproscan_egress_settings',
            'webcareproscan_ghost_trap_settings',
            'webcareproscan_prompt_guard_settings',
            'webcareproscan_waf_rescue_paused_until',
        ];

        $recompile = static function (): void {
            self::compile();
        };

        foreach ($watched_options as $opt) {
            add_action('update_option_' . $opt, $recompile, 25, 0);
            add_action('add_option_' . $opt, $recompile, 25, 0);
            add_action('delete_option_' . $opt, $recompile, 25, 0);
        }
    }

    /**
     * Load the cached runtime config snapshot for the current request.
     * Returns null when unavailable (e.g., before first compile or in unconfigured test mode).
     *
     * @return array<string, mixed>|null
     */
    public static function load_for_request(): ?array {
        if (self::$memoized !== null) {
            return self::$memoized;
        }

        if (
            defined('WEBCAREPROSCAN_TESTING') && WEBCAREPROSCAN_TESTING
            && (self::$custom_cache_path === null || self::$custom_cache_path === '')
        ) {
            return null;
        }

        $path = self::get_cache_path();
        if ($path === '' || !is_file($path) || !is_readable($path)) {
            return null;
        }

        // Read one extra byte so an oversized file cannot masquerade as a valid prefix.
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Bounded local runtime snapshot.
        $raw = @file_get_contents($path, false, null, 0, self::MAX_SNAPSHOT_BYTES + 1);
        if (!is_string($raw) || $raw === '' || strlen($raw) > self::MAX_SNAPSHOT_BYTES) {
            return null;
        }

        $data = json_decode($raw, true, 3);
        if (!is_array($data) || ($data['version'] ?? null) !== self::SCHEMA_VERSION
            || count($data) !== count(self::SNAPSHOT_FLAGS) + 5
            || !is_int($data['compiled_at'] ?? null)
            || !is_int($data['waf_learning_until'] ?? null)
            || !is_int($data['safe_mode_paused_until'] ?? null)
            || !in_array($data['waf_mode'] ?? null, ['enabled', 'disabled', 'learning'], true)
        ) {
            return null;
        }
        foreach (self::SNAPSHOT_FLAGS as $flag) {
            if (!is_bool($data[$flag] ?? null)) {
                return null;
            }
        }

        self::$memoized = $data['waf_mode'] === 'learning'
            ? SettingsManager::apply_learning_deadline($data)
            : $data;
        return self::$memoized;
    }

    /**
     * Compile the current secret-free public runtime routing flags into `runtime-config.json`.
     */
    public static function compile(): bool {
        $path = self::get_cache_path();
        if ($path === '') {
            return false;
        }

        $dir = dirname($path);
        if (!is_dir($dir)) {
            if (function_exists('wp_mkdir_p')) {
                wp_mkdir_p($dir);
            } else {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir
                @mkdir($dir, 0750, true);
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($dir, 0750);
        }
        if (!is_dir($dir) || !wp_is_writable($dir)) {
            return false;
        }

        $settings = class_exists(SettingsManager::class) ? SettingsManager::get_settings() : [];

        $velocity_opt = function_exists('get_option') ? get_option('webcareproscan_distributed_shield_settings', []) : [];
        $egress_opt   = function_exists('get_option') ? get_option('webcareproscan_egress_settings', []) : [];
        $ghost_opt    = function_exists('get_option') ? get_option('webcareproscan_ghost_trap_settings', []) : [];
        $prompt_opt   = function_exists('get_option') ? get_option('webcareproscan_prompt_guard_settings', []) : [];
        $paused_until = function_exists('get_option') ? (int) get_option('webcareproscan_waf_rescue_paused_until', 0) : 0;

        $snapshot = [
            'version'                  => self::SCHEMA_VERSION,
            'compiled_at'              => time(),
            'waf_enabled'              => !empty($settings['waf_enabled']),
            'waf_learning_until'       => (int) ($settings['waf_learning_until'] ?? 0),
            'waf_mode'                 => in_array((string) ($settings['waf_mode'] ?? 'enabled'), ['enabled', 'learning', 'disabled'], true)
                ? (string) ($settings['waf_mode'] ?? 'enabled')
                : 'enabled',
            'velocity_shield_enabled'  => is_array($velocity_opt) && array_key_exists('enabled', $velocity_opt) ? !empty($velocity_opt['enabled']) : true,
            'form_spam_enabled'        => !array_key_exists('form_spam_protection_enabled', $settings) || !empty($settings['form_spam_protection_enabled']),
            'egress_firewall_enabled'  => is_array($egress_opt) && array_key_exists('enabled', $egress_opt) ? !empty($egress_opt['enabled']) : true,
            'ghost_trap_enabled'       => is_array($ghost_opt) && array_key_exists('enabled', $ghost_opt) ? !empty($ghost_opt['enabled']) : true,
            'prompt_guard_enabled'     => is_array($prompt_opt) && array_key_exists('enabled', $prompt_opt) ? !empty($prompt_opt['enabled']) : true,
            'script_monitor_enabled'   => !array_key_exists('script_inventory_monitor_enabled', $settings) || !empty($settings['script_inventory_monitor_enabled']),
            'security_headers_enabled' => !array_key_exists('security_headers_enabled', $settings) || !empty($settings['security_headers_enabled']),
            'safe_mode_paused_until'   => max(0, $paused_until),
        ];

        $json_body = wp_json_encode($snapshot);
        if (!is_string($json_body) || strlen($json_body) > self::MAX_SNAPSHOT_BYTES) {
            return false;
        }

        $tmp = $dir . '/.runtime-config-' . bin2hex(random_bytes(6)) . '.tmp';
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
        $written = @file_put_contents($tmp, $json_body, LOCK_EX);
        if (!is_int($written) || $written !== strlen($json_body)) {
            if (is_file($tmp)) {
                if (function_exists('wp_delete_file')) {
                    wp_delete_file($tmp);
                } else {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
                    @unlink($tmp);
                }
            }
            return false;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($tmp, 0600);

        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename
        if (!@rename($tmp, $path)) {
            $copied = @copy($tmp, $path);
            if (function_exists('wp_delete_file')) {
                wp_delete_file($tmp);
            } else {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
                @unlink($tmp);
            }
            if (!$copied) {
                return false;
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($path, 0600);
        }

        self::$memoized = $snapshot;
        return true;
    }

    /**
     * Delete the compiled snapshot (used on uninstall/reset).
     */
    public static function purge(): void {
        self::$memoized = null;
        $path = self::get_cache_path();
        if ($path !== '' && is_file($path)) {
            if (function_exists('wp_delete_file')) {
                wp_delete_file($path);
            } else {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
                @unlink($path);
            }
        }
    }
}
