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

    /**
     * Fixed settings used on ordinary public reads. Keep large rule sets,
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
     * Batch uncached reads only in WordPress's request-local object cache.
     * Consumers still use get_option() with normal filters and invalidation.
     */
    public static function prime_public_options(string $method): void {
        global $wpdb;

        if (!in_array($method, ['GET', 'HEAD'], true)
            || wp_using_ext_object_cache()
            || wp_installing()
            || !empty($wpdb->last_error)
            || MemoryGuard::get_remaining_budget_bytes(0.60) < 2 * 1024 * 1024) {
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

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
        $raw = @file_get_contents($path);
        if (!is_string($raw) || $raw === '' || !json_validate($raw)) {
            return null;
        }

        $data = json_decode($raw, true);
        if (!is_array($data) || (int) ($data['version'] ?? 0) !== self::SCHEMA_VERSION) {
            return null;
        }

        self::$memoized = ($data['waf_mode'] ?? '') === 'learning'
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
        if (!is_string($json_body) || $json_body === '') {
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
