<?php
/**
 * Plugin Name:       WebCare Pro Security & Firewall
 * Description:       Advanced security & malware scanner with core file integrity checks, heuristic threat analysis, and modern React dashboard.
 * Version:           0.0.1
 * Requires at least: 7.0
 * Requires PHP:      8.3
 * Author:            Mir Alamin
 * Author URI:        https://webcarepro.dev
 * License:           GPL v2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       webcare-pro-security
 * Domain Path:       /languages
 */
declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit; // Exit if accessed directly.
}

// -------------------------------------------------------------------------
// Deactivation Hook (Registered before runtime compatibility gate so the
// plugin can always be deactivated even if hosting PHP/WordPress is downgraded)
// -------------------------------------------------------------------------
register_deactivation_hook(__FILE__, static function (): void {
    // Notify via NotificationDispatcher before cleaning up crons (defensively caught so broken mailer plugins cannot block deactivation)
    if (class_exists('\\WebCareProScanner\\Notifications\\NotificationDispatcher')) {
        try {
            $user = wp_get_current_user();
            \WebCareProScanner\Notifications\NotificationDispatcher::trigger('plugin_deactivate_attempt', [
                'severity' => 'high',
                'message'  => sprintf(
                    /* translators: %s: WordPress user login name */
                    __('WebCare Pro Security & Firewall was deactivated by user "%s".', 'webcare-pro-security'),
                    $user->user_login ?: 'system/cron'
                ),
                'details'  => [
                    'user_login' => $user->user_login ?: 'unknown',
                    'user_email' => $user->user_email ?: 'unknown',
                    'ip_address' => !empty($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '127.0.0.1',
                ],
            ]);
        } catch (\Throwable $e) {
            // Silently swallow or log to error_log to ensure plugin deactivation is NEVER blocked
            // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
            error_log('WebCare Pro deactivation notice failed: ' . $e->getMessage());
        }
    }

    if (class_exists('\\WebCareProScanner\\System\\Cron\\CronRegistry')) {
        foreach (\WebCareProScanner\System\Cron\CronRegistry::get_all_hook_names() as $wcps_cron_hook) {
            wp_clear_scheduled_hook($wcps_cron_hook);
        }
    } else {
        wp_clear_scheduled_hook('webcareproscan_scheduled_scan_cron');
        wp_clear_scheduled_hook('webcareproscan_scheduled_scan_event');
        wp_clear_scheduled_hook('webcareproscan_threat_intel_cron_sync');
        wp_clear_scheduled_hook('webcareproscan_backup_step_worker');
        wp_clear_scheduled_hook('webcareproscan_redirect_canary_event');
        wp_clear_scheduled_hook('webcareproscan_custom_rules_ast_step');
        wp_clear_scheduled_hook('webcareproscan_weekly_digest_event');
        wp_clear_scheduled_hook('webcareproscan_waf_log_retention_prune');
        wp_clear_scheduled_hook('webcareproscan_domain_reputation_daily_check');
        wp_clear_scheduled_hook('webcareproscan_reinfection_hourly_check');
        wp_clear_scheduled_hook('webcareproscan_self_defense_watchdog_event');
        wp_clear_scheduled_hook('webcareproscan_custom_rules_autopilot_cron');
        wp_clear_scheduled_hook('webcareproscan_auto_rearm_waf');
        wp_clear_scheduled_hook('webcare_cloudflare_ip_sync_cron');
        wp_clear_scheduled_hook('webcare_cf_auto_sync_edge_cron');
        wp_clear_scheduled_hook('webcareproscan_scan_vault_temp_prune');
        wp_clear_scheduled_hook('webcareproscan_dispatch_webhook_queue');
        wp_clear_scheduled_hook('webcareproscan_apply_free_offload');
    }

    // Clean up Micro-WAF preloads and server security rules on deactivation to prevent site breakage
    if (PHP_VERSION_ID >= 80300) {
        if (!class_exists('\\WebCareProScanner\\Firewall\\MicroWafCompiler')) {
            foreach ([
                __DIR__ . '/includes/System/SettingsManager.php',
                __DIR__ . '/includes/System/AuditLogger.php',
                __DIR__ . '/includes/Security/SecretVault.php',
                __DIR__ . '/includes/Firewall/MicroWafCompiler.php',
            ] as $dep) {
                if (is_file($dep)) {
                    require_once $dep;
                }
            }
        }
        if (!class_exists('\\WebCareProScanner\\Firewall\\ServerSecurityEngine')) {
            $server_engine_file = __DIR__ . '/includes/Firewall/ServerSecurityEngine.php';
            if (is_file($server_engine_file)) {
                require_once $server_engine_file;
            }
        }
    }

    $micro_cleaned = false;
    if (class_exists('\\WebCareProScanner\\Firewall\\MicroWafCompiler')) {
        try {
            \WebCareProScanner\Firewall\MicroWafCompiler::uninstall_preload();
            $micro_cleaned = true;
        } catch (\Throwable $e) {
            // Fall through to zero-dependency cleanup
        }
    }

    $server_cleaned = false;
    if (class_exists('\\WebCareProScanner\\Firewall\\ServerSecurityEngine')) {
        try {
            \WebCareProScanner\Firewall\ServerSecurityEngine::remove_rules();
            $server_cleaned = true;
        } catch (\Throwable $e) {
            // Fall through to zero-dependency cleanup
        }
    }

    // Zero-dependency fallback cleanup (runs on downgraded PHP or if class loading failed)
    if ((!$micro_cleaned || !$server_cleaned) && defined('ABSPATH')) {
        $root_dir = rtrim(str_replace('\\', '/', ABSPATH), '/') . '/';
        $htaccess = $root_dir . '.htaccess';
        $raw_chained_file = function_exists('get_option') ? trim((string) get_option('webcareproscan_micro_waf_chained_file', '')) : '';
        $chained_real = ($raw_chained_file !== '' && is_file($raw_chained_file)) ? realpath($raw_chained_file) : false;
        $chained_file = is_string($chained_real) ? str_replace('\\', '/', $chained_real) : '';
        $has_valid_chained = (
            $chained_file !== ''
            && str_ends_with(strtolower($chained_file), '.php')
            && preg_match('/[\r\n\'";\x00-\x1F\x7F]/', $chained_file) !== 1
        );

        $candidate_preload_paths = [];
        if (defined('WEBCARE_WAF_STORAGE_DIR')) {
            $candidate_preload_paths[] = rtrim(str_replace('\\', '/', (string) WEBCARE_WAF_STORAGE_DIR), '/') . '/micro-waf-compiled.php';
        }
        if (defined('WP_CONTENT_DIR')) {
            $candidate_preload_paths[] = rtrim(str_replace('\\', '/', (string) WP_CONTENT_DIR), '/') . '/webcare-waf/micro-waf-compiled.php';
        }

        // Neutralize compiled preload file on disk before removing directives
        foreach (array_unique($candidate_preload_paths) as $preload_path) {
            if (is_file($preload_path) && wp_is_writable($preload_path)) {
                // phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected, WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
                @file_put_contents($preload_path, "<?php // WebCare Pro Micro-WAF deactivated.\n");
            }
        }

        if (is_file($htaccess) && is_readable($htaccess)) {
            $ht_content = (string) @file_get_contents($htaccess);
            $ht_updated = $ht_content;
            $ht_updated = (string) preg_replace('/#\s*BEGIN\s+WebCare\s+Pro\b.*?#\s*END\s+WebCare\s+Pro[^\r\n]*\s*/is', '', $ht_updated);
            $ht_updated = (string) preg_replace('/#\s*BEGIN\s+WEBCARE_SECURITY_SERVER_RULES.*?#\s*END\s+WEBCARE_SECURITY_SERVER_RULES\s*/is', '', $ht_updated);
            $ht_updated = (string) preg_replace('/###\s*BEGIN\s+WEBCARE_MICRO_WAF.*?###\s*END\s+WEBCARE_MICRO_WAF\s*/is', '', $ht_updated);
            if ($ht_updated !== $ht_content) {
                if (!wp_is_writable($htaccess)) {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
                    @chmod($htaccess, 0644);
                }
                if (wp_is_writable($htaccess)) {
                    // phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected, WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
                    @file_put_contents($htaccess, $ht_updated);
                }
            }
        }

        $exact_preload_regex = '/^\s*(?:php_value\s+)?auto_prepend_file\s*[=\s][^\r\n]*(?:webcare-micro-waf-preload\.php|micro-waf-compiled\.php)[^\r\n]*(?:\r?\n)?/mi';
        foreach ([$root_dir . '.user.ini', $root_dir . 'php.ini'] as $ini_file) {
            if (!is_file($ini_file) || !is_readable($ini_file)) {
                continue;
            }
            $ini_content = (string) @file_get_contents($ini_file);
            if (preg_match_all('/^\s*auto_prepend_file\s*=\s*[\'"]?([^\r\n\'"]+)/mi', $ini_content, $pm)) {
                foreach ($pm[1] as $matched_path) {
                    $matched_norm = str_replace('\\', '/', trim($matched_path));
                    if (
                        (str_ends_with($matched_norm, 'webcare-micro-waf-preload.php') || str_ends_with($matched_norm, 'micro-waf-compiled.php'))
                        && is_file($matched_norm)
                        && wp_is_writable($matched_norm)
                    ) {
                        // phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected, WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
                        @file_put_contents($matched_norm, "<?php // WebCare Pro Micro-WAF deactivated.\n");
                    }
                }
            }
            $ini_updated = (string) preg_replace('/###\s*BEGIN\s+WEBCARE_MICRO_WAF.*?###\s*END\s+WEBCARE_MICRO_WAF\s*/is', '', $ini_content);
            $ini_updated = (string) preg_replace($exact_preload_regex, '', $ini_updated);
            if ($has_valid_chained && str_ends_with(strtolower($ini_file), '.user.ini') && !str_contains($ini_updated, 'auto_prepend_file')) {
                $ini_updated = trim($ini_updated) . "\nauto_prepend_file = '{$chained_file}'\n";
            }
            if ($ini_updated !== $ini_content) {
                if (!wp_is_writable($ini_file)) {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
                    @chmod($ini_file, 0644);
                }
                if (wp_is_writable($ini_file)) {
                    // phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected, WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
                    @file_put_contents($ini_file, $ini_updated);
                }
            }
        }
    }
});

// -------------------------------------------------------------------------
// Strict Modern Platform & OS Floor (Fail-Closed):
// WordPress 7.0+ | PHP 8.3+ (64-bit) | 64-bit Linux | OpenSSL 3.0+ | ext-sodium
// -------------------------------------------------------------------------
$webcareproscan_wp_version = $GLOBALS['wp_version'] ?? '';
$webcareproscan_cli_test_bypass = (defined('WEBCARE_TESTING') && WEBCARE_TESTING && PHP_SAPI === 'cli');
$webcareproscan_env_failures = [];
if (PHP_VERSION_ID < 80300) {
    $webcareproscan_env_failures[] = 'PHP 8.3+ is required.';
}
if (empty($webcareproscan_wp_version) || version_compare($webcareproscan_wp_version, '7.0', '<')) {
    $webcareproscan_env_failures[] = 'WordPress 7.0+ is required.';
}
if (PHP_INT_SIZE !== 8) {
    $webcareproscan_env_failures[] = '64-bit PHP is required.';
}
if (!$webcareproscan_cli_test_bypass && PHP_OS_FAMILY !== 'Linux') {
    $webcareproscan_env_failures[] = '64-bit Linux server OS is required.';
}
if (!defined('OPENSSL_VERSION_NUMBER') || OPENSSL_VERSION_NUMBER < 0x30000000) {
    $webcareproscan_env_failures[] = 'OpenSSL 3.0+ is required.';
}
if (!$webcareproscan_cli_test_bypass && (!extension_loaded('sodium') || !function_exists('sodium_crypto_sign_verify_detached'))) {
    $webcareproscan_env_failures[] = 'PHP ext-sodium is required.';
}

if (!empty($webcareproscan_env_failures)) {
    $webcareproscan_env_detail = implode(' ', $webcareproscan_env_failures);
    register_activation_hook(__FILE__, static function ($network_wide = false) use ($webcareproscan_env_detail): void {
        if (function_exists('deactivate_plugins')) {
            deactivate_plugins(plugin_basename(__FILE__), true, (bool) $network_wide);
        }
        $msg = (function_exists('did_action') && did_action('init'))
            ? sprintf(
                /* translators: %s: Unmet platform requirements */
                esc_html__('WebCare Pro Security & Firewall cannot be activated on this server. %s', 'webcare-pro-security'),
                $webcareproscan_env_detail
            )
            : 'WebCare Pro Security & Firewall cannot be activated on this server. ' . $webcareproscan_env_detail;
        if (function_exists('wp_die')) {
            wp_die(esc_html($msg), '', ['back_link' => true]);
        }
    });
    add_action('admin_notices', static function () use ($webcareproscan_env_detail): void {
        $msg = (function_exists('did_action') && did_action('init'))
            ? sprintf(
                /* translators: %s: Unmet platform requirements */
                esc_html__('WebCare Pro Security & Firewall requires WordPress 7.0+, PHP 8.3+ (64-bit), 64-bit Linux, OpenSSL 3.0+, and ext-sodium. %s', 'webcare-pro-security'),
                $webcareproscan_env_detail
            )
            : 'WebCare Pro Security & Firewall requires WordPress 7.0+, PHP 8.3+ (64-bit), 64-bit Linux, OpenSSL 3.0+, and ext-sodium. ' . $webcareproscan_env_detail;
        echo '<div class="notice notice-error"><p>' . esc_html($msg) . '</p></div>';
    });
    return;
}

// -------------------------------------------------------------------------
// Single-Site Only Enforcement (Fail-Closed on WordPress Multisite)
// -------------------------------------------------------------------------
if (function_exists('is_multisite') && is_multisite()) {
    register_activation_hook(__FILE__, static function ($network_wide = false): void {
        if (function_exists('deactivate_plugins')) {
            deactivate_plugins(plugin_basename(__FILE__), true, (bool) $network_wide);
        }
        $msg = (function_exists('did_action') && did_action('init'))
            ? esc_html__('WebCare Pro Security & Firewall is designed for single-site WordPress installations and does not support WordPress Multisite.', 'webcare-pro-security')
            : 'WebCare Pro Security & Firewall is designed for single-site WordPress installations and does not support WordPress Multisite.';
        if (function_exists('wp_die')) {
            wp_die(esc_html($msg), '', ['back_link' => true]);
        }
    });

    $webcareproscan_multisite_notice = static function (): void {
        if (!function_exists('current_user_can') || (!current_user_can('manage_network_plugins') && !current_user_can('manage_options'))) {
            return;
        }
        $msg = (function_exists('did_action') && did_action('init'))
            ? esc_html__('WebCare Pro Security & Firewall is single-site only and has paused execution on WordPress Multisite.', 'webcare-pro-security')
            : 'WebCare Pro Security & Firewall is single-site only and has paused execution on WordPress Multisite.';
        echo '<div class="notice notice-error"><p>' . esc_html($msg) . '</p></div>';
    };

    add_action('admin_notices', $webcareproscan_multisite_notice);
    add_action('network_admin_notices', $webcareproscan_multisite_notice);
    return;
}

define('WEBCAREPROSCAN_VERSION', '0.0.1');
define('WEBCAREPROSCAN_FILE', __FILE__);
define('WEBCAREPROSCAN_PATH', plugin_dir_path(__FILE__));
define('WEBCAREPROSCAN_URL', plugin_dir_url(__FILE__));
if (!defined('WEBCAREPROSCAN_ECOSYSTEM_PUBKEY')) {
    define('WEBCAREPROSCAN_ECOSYSTEM_PUBKEY', 'c78efd053cfdafd5429599a73d170e301b26a4b00b9fc53daffa0e4f8880822b');
}

// Custom Autoloader for WebCareProScanner
spl_autoload_register(function ($class) {
    if (strncmp('WebCareProScanner\\', $class, 18) !== 0) {
        return;
    }

    $base_dir = rtrim(wp_normalize_path(WEBCAREPROSCAN_PATH), '/') . '/includes/';
    $relative_class = substr($class, 18);
    $rel_path = str_replace('\\', '/', $relative_class);
    $file = $base_dir . $rel_path . '.php';

    if (file_exists($file)) {
        require_once $file;
        return;
    }

    // Fallback 1: lowercase directory name (e.g. includes/cloudflare/CloudflareService.php)
    $dir = dirname($rel_path);
    $base = basename($rel_path);
    if ($dir !== '.' && $dir !== '') {
        $lower_dir_file = $base_dir . strtolower($dir) . '/' . $base . '.php';
        if (file_exists($lower_dir_file)) {
            require_once $lower_dir_file;
            return;
        }
    }

    // Fallback 2: completely lowercase path
    $all_lower_file = $base_dir . strtolower($rel_path) . '.php';
    if (file_exists($all_lower_file)) {
        require_once $all_lower_file;
        return;
    }
});

// Activation hook
register_activation_hook(__FILE__, function ($network_wide = false) {
    if ((function_exists('is_multisite') && is_multisite()) || $network_wide) {
        if (function_exists('deactivate_plugins')) {
            deactivate_plugins(plugin_basename(__FILE__), true, (bool) $network_wide);
        }
        $msg = (function_exists('did_action') && did_action('init'))
            ? esc_html__('WebCare Pro Security & Firewall is designed for single-site WordPress installations and does not support WordPress Multisite.', 'webcare-pro-security')
            : 'WebCare Pro Security & Firewall is designed for single-site WordPress installations and does not support WordPress Multisite.';
        wp_die(esc_html($msg), '', ['back_link' => true]);
    }

    // 1. Run Pre-Flight Environment & Cryptographic Requirements Gate
    \WebCareProScanner\System\SystemReadinessChecker::run_activation_check();

    // 2. Initialize Zero-MySQL Private Vault & Compiled Stack Manifest
    try {
        \WebCareProScanner\Vault\VaultLocator::ensureInitialized();
    } catch (\RuntimeException $error) {
        // The plugin can activate. Its private-data features stay paused until storage is available.
        return;
    }
    \WebCareProScanner\Vault\SqliteVault::ensureInitialized();
    \WebCareProScanner\Core\CompiledStackManifest::compile();

    // 4. Archive Clean .htaccess Baseline into Vault
    if (class_exists('\\WebCareProScanner\\Firewall\\HtaccessVaultManager')) {
        \WebCareProScanner\Firewall\HtaccessVaultManager::snapshot_current_if_clean('plugin_activation');
    }

    // 5. Only a single interactive activation has a browser waiting for onboarding.
    if (!(defined('WP_CLI') && WP_CLI) && is_admin() && !wp_doing_ajax()
        && !(defined('DOING_CRON') && DOING_CRON) && !(defined('REST_REQUEST') && REST_REQUEST)
        && !get_option('webcareproscan_wizard_completed', false)) {
        add_option('webcareproscan_activation_redirect_wizard', true);
    }
});

// =========================================================================
// CRASHGUARD ZERO-DOWNTIME CIRCUIT BREAKER BOOTSTRAP
// =========================================================================
// Protects WordPress from internal crashes, White Screens of Death (WSOD),
// or fatal execution aborts. If any unhandled exception strikes inside the
// plugin, CrashGuard intercepts it, isolates execution in Safe Mode, and
// ensures the client website remains 100% online without interruption.
// =========================================================================

\WebCareProScanner\System\CrashGuard::register_protection();

\WebCareProScanner\System\CrashGuard::run_guarded(function () {
    // Initialize the plugin early via PluginKernel so WAF inspection hooks into plugins_loaded priority 0
    \WebCareProScanner\Kernel\PluginKernel::boot();
});

