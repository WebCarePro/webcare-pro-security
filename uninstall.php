<?php
/**
 * Fired when the plugin is deleted via the WordPress Admin Plugins screen.
 *
 * @package WebCare_Pro_Security
 */

if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

if (!defined('WEBCAREPROSCAN_VERSION')) {
    define('WEBCAREPROSCAN_VERSION', '0.0.1');
}
if (!defined('WEBCAREPROSCAN_FILE')) {
    define('WEBCAREPROSCAN_FILE', dirname(__FILE__) . '/webcare-pro-security.php');
}
if (!defined('WEBCAREPROSCAN_PATH')) {
    define('WEBCAREPROSCAN_PATH', dirname(__FILE__) . '/');
}

// Register autoloader for WebCareProScanner namespace during uninstallation
spl_autoload_register(function ($class) {
    $prefix = 'WebCareProScanner\\';
    $base_dir = dirname(__FILE__) . '/includes/';

    $len = strlen($prefix);
    if (strncmp($prefix, $class, $len) !== 0) {
        return;
    }

    $relative_class = substr($class, $len);
    $rel_path = str_replace('\\', '/', $relative_class);
    $file = $base_dir . $rel_path . '.php';

    if (file_exists($file)) {
        require_once $file;
        return;
    }

    $dir = dirname($rel_path);
    $base = basename($rel_path);
    if ($dir !== '.' && $dir !== '') {
        $lower_dir_file = $base_dir . strtolower($dir) . '/' . $base . '.php';
        if (file_exists($lower_dir_file)) {
            require_once $lower_dir_file;
            return;
        }
    }

    $all_lower_file = $base_dir . strtolower($rel_path) . '.php';
    if (file_exists($all_lower_file)) {
        require_once $all_lower_file;
        return;
    }
});

// Dispatch plugin uninstallation security event notification before purging configuration
$webcareproscan_dispatcher_file = dirname(__FILE__) . '/includes/Notifications/NotificationDispatcher.php';
$webcareproscan_settings_mgr_file = dirname(__FILE__) . '/includes/System/SettingsManager.php';
if (file_exists($webcareproscan_dispatcher_file) && file_exists($webcareproscan_settings_mgr_file)) {
    require_once $webcareproscan_settings_mgr_file;
    require_once $webcareproscan_dispatcher_file;
    if (class_exists('\\WebCareProScanner\\Notifications\\NotificationDispatcher')) {
        try {
            \WebCareProScanner\Notifications\NotificationDispatcher::trigger('plugin_uninstall', [
                'severity' => 'high',
                'message'  => __('WebCare Pro Security & Firewall is being uninstalled and deleted from WordPress plugins manager.', 'webcare-pro-security'),
                'details'  => [
                    'Event'        => 'Plugin Uninstallation',
                    'Triggered By' => function_exists('wp_get_current_user') && wp_get_current_user()->exists() ? wp_get_current_user()->user_login : 'admin',
                    'Timestamp'    => current_time('mysql'),
                ],
            ]);
        } catch (\Throwable $e) {
            // Fail safely during uninstall without blocking deletion
        }
    }
}

// Always clean up Micro-WAF preloads and server security rules regardless of delete_data_on_uninstall
$webcareproscan_preload_uninstall = [];
$webcareproscan_microwaf_file     = dirname(__FILE__) . '/includes/Firewall/MicroWafCompiler.php';
if (file_exists($webcareproscan_microwaf_file)) {
    require_once $webcareproscan_microwaf_file;
    if (class_exists('\\WebCareProScanner\\Firewall\\MicroWafCompiler')) {
        try {
            $webcareproscan_preload_uninstall = \WebCareProScanner\Firewall\MicroWafCompiler::uninstall_preload();
        } catch (\Throwable $e) {
            // Fail safely
        }
    }
}
$webcareproscan_server_sec_file = dirname(__FILE__) . '/includes/Firewall/ServerSecurityEngine.php';
if (file_exists($webcareproscan_server_sec_file)) {
    require_once $webcareproscan_server_sec_file;
    if (class_exists('\\WebCareProScanner\\Firewall\\ServerSecurityEngine')) {
        try {
            \WebCareProScanner\Firewall\ServerSecurityEngine::remove_rules();
        } catch (\Throwable $e) {
            // Fail safely
        }
    }
}

// Clean up database canaries and ghost admin users before options deletion
$webcareproscan_honeytoken_file = dirname(__FILE__) . '/includes/Firewall/HoneyTokenEngine.php';
if (file_exists($webcareproscan_honeytoken_file)) {
    require_once $webcareproscan_honeytoken_file;
    if (class_exists('\\WebCareProScanner\\Firewall\\HoneyTokenEngine') && method_exists('\\WebCareProScanner\\Firewall\\HoneyTokenEngine', 'purge_canaries')) {
        try {
            \WebCareProScanner\Firewall\HoneyTokenEngine::purge_canaries();
        } catch (\Throwable $e) {
            // Fail safely
        }
    }
}

// Unconditionally purge ghost admin canary, canary tokens, and plugin cron hooks so deleted plugin leaves zero scheduled jobs
global $wpdb;
if (isset($wpdb) && $wpdb instanceof \wpdb) {
    $webcareproscan_users_table   = !empty($wpdb->users) ? $wpdb->users : ($wpdb->prefix . 'users');
    $webcareproscan_options_table = !empty($wpdb->options) ? $wpdb->options : ($wpdb->prefix . 'options');
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
    $wpdb->query($wpdb->prepare('DELETE FROM %i WHERE user_login = %s', $webcareproscan_users_table, 'webcare_canary_admin'));
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
    $wpdb->query($wpdb->prepare('DELETE FROM %i WHERE option_name LIKE %s AND option_name LIKE %s', $webcareproscan_options_table, '%canary%', '%webcare%'));
}

$webcareproscan_clear_crons = static function (): void {
    $cron_hooks = [
        'webcareproscan_scheduled_scan_cron',
        'webcareproscan_scheduled_scan_event',
        'webcareproscan_weekly_digest_event',
        'webcareproscan_redirect_canary_event',
        'webcareproscan_custom_rules_ast_step',
        'webcareproscan_backup_step_worker',
        'webcareproscan_threat_intel_cron_sync',
        'webcareproscan_self_defense_watchdog_event',
        'webcareproscan_waf_log_retention_prune',
        'webcareproscan_domain_reputation_daily_check',
        'webcareproscan_reinfection_hourly_check',
        'webcareproscan_custom_rules_autopilot_cron',
        'webcareproscan_auto_rearm_waf',
        'webcareproscan_ephemeral_admin_expire',
        'webcareproscan_scan_vault_temp_prune',
        'webcare_cloudflare_ip_sync_cron',
        'webcare_cf_auto_sync_edge_cron',
    ];
    foreach ($cron_hooks as $hook) {
        if (function_exists('wp_clear_scheduled_hook')) {
            wp_clear_scheduled_hook($hook);
        }
    }
    if (function_exists('_get_cron_array') && function_exists('wp_clear_scheduled_hook')) {
        $all_crons = _get_cron_array();
        if (is_array($all_crons)) {
            foreach ($all_crons as $cron_hooks_map) {
                if (!is_array($cron_hooks_map)) {
                    continue;
                }
                foreach (array_keys($cron_hooks_map) as $hook_name) {
                    if (is_string($hook_name) && (str_starts_with($hook_name, 'webcareproscan_') || str_starts_with($hook_name, 'webcare_'))) {
                        wp_clear_scheduled_hook($hook_name);
                    }
                }
            }
        }
    }
};
$webcareproscan_clear_crons();

if (function_exists('wp_cache_delete')) {
    wp_cache_delete('webcareproscan_settings', 'options');
    wp_cache_delete('webcareproscan_micro_waf_status', 'options');
    wp_cache_delete('alloptions', 'options');
}

$webcareproscan_settings = get_option('webcareproscan_settings', []);
$webcareproscan_waf_status_before_purge = get_option('webcareproscan_micro_waf_status', []);
$webcareproscan_delete_data = false; // Default to false (KEEP ALL DATA) unless explicitly opted-in under Data & Purge

if (is_array($webcareproscan_settings) && array_key_exists('delete_data_on_uninstall', $webcareproscan_settings)) {
    $webcareproscan_delete_data = (bool) $webcareproscan_settings['delete_data_on_uninstall'];
}

if ($webcareproscan_delete_data) {
    global $wpdb;

    $webcareproscan_drop_tables    = !isset($webcareproscan_settings['uninstall_drop_tables']) || !empty($webcareproscan_settings['uninstall_drop_tables']);
    $webcareproscan_delete_options = !isset($webcareproscan_settings['uninstall_delete_options']) || !empty($webcareproscan_settings['uninstall_delete_options']);
    $webcareproscan_delete_crons   = !isset($webcareproscan_settings['uninstall_delete_crons']) || !empty($webcareproscan_settings['uninstall_delete_crons']);
    $webcareproscan_delete_uploads = !isset($webcareproscan_settings['uninstall_delete_uploads']) || !empty($webcareproscan_settings['uninstall_delete_uploads']);

    // Helper closure to drop custom tables and delete all WebCare options for a given prefix/blog
    $webcareproscan_clean_blog_tables_and_options = static function ($prefix) use ($wpdb, $webcareproscan_drop_tables, $webcareproscan_delete_options) {
        // 1. Drop all custom plugin tables
        if ($webcareproscan_drop_tables) {
            $webcareproscan_tables = [
                $prefix . 'webcareproscan_scans',
                $prefix . 'webcareproscan_scan_issues',
                $prefix . 'webcareproscan_scan_files',
                $prefix . 'webcareproscan_quarantine',
                $prefix . 'webcareproscan_firewall_logs',
                $prefix . 'webcareproscan_login_history',
                $prefix . 'webcareproscan_cron_logs',
            ];

            foreach ($webcareproscan_tables as $webcareproscan_table) {
                // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
                $wpdb->query("DROP TABLE IF EXISTS `{$webcareproscan_table}`");
            }

            // Drop any dynamic tables created under this prefix
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            $dynamic_tables = $wpdb->get_col($wpdb->prepare("SHOW TABLES LIKE %s", $wpdb->esc_like($prefix . 'webcareproscan_') . '%'));
            if (!empty($dynamic_tables)) {
                foreach ($dynamic_tables as $dyn_table) {
                    // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
                    $wpdb->query("DROP TABLE IF EXISTS `{$dyn_table}`");
                }
            }
        }

        // 2. Delete all plugin options, CAF settings, Cloudflare edge states, canaries, and transients
        if ($webcareproscan_delete_options) {
            $options_table = $prefix . 'options';
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            $wpdb->query(
                $wpdb->prepare(
                    'DELETE FROM %i WHERE option_name LIKE %s OR option_name LIKE %s',
                    $options_table,
                    '%webcare%',
                    '%wcpscan_%'
                )
            );
        }
    };

    // Clean active blog
    if (isset($wpdb) && $wpdb instanceof \wpdb) {
        $webcareproscan_clean_blog_tables_and_options($wpdb->prefix);
    }

    // Multisite cleanup: iterate all blogs and clean their respective tables and options
    if (is_multisite() && isset($wpdb) && $wpdb instanceof \wpdb) {
        $webcareproscan_sitemeta_table = !empty($wpdb->sitemeta) ? $wpdb->sitemeta : ($wpdb->base_prefix . 'sitemeta');
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $wpdb->query($wpdb->prepare('DELETE FROM %i WHERE meta_key LIKE %s OR meta_key LIKE %s', $webcareproscan_sitemeta_table, '%webcare%', '%wcpscan_%'));

        $webcareproscan_blogs_table = !empty($wpdb->blogs) ? $wpdb->blogs : ($wpdb->base_prefix . 'blogs');
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $webcareproscan_blogs = $wpdb->get_col($wpdb->prepare('SELECT blog_id FROM %i', $webcareproscan_blogs_table));
        if (!empty($webcareproscan_blogs)) {
            $webcareproscan_current_blog_id = (int) get_current_blog_id();
            foreach ($webcareproscan_blogs as $webcareproscan_b_id) {
                if ((int) $webcareproscan_b_id === $webcareproscan_current_blog_id) {
                    continue;
                }
                switch_to_blog((int) $webcareproscan_b_id);
                $webcareproscan_clean_blog_tables_and_options($wpdb->prefix);
                restore_current_blog();
            }
        }
    }

    // 3. Purge plugin user meta (2FA tokens, backup codes, trusted devices, session meta)
    if (isset($wpdb) && $wpdb instanceof \wpdb) {
        $webcareproscan_usermeta_table = !empty($wpdb->usermeta) ? $wpdb->usermeta : ($wpdb->prefix . 'usermeta');
        $webcareproscan_users_table    = !empty($wpdb->users) ? $wpdb->users : ($wpdb->prefix . 'users');
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $wpdb->query($wpdb->prepare('DELETE FROM %i WHERE meta_key LIKE %s', $webcareproscan_usermeta_table, '%webcare%'));

        // 4. Purge Ghost Admin canary user and any canary tripwire accounts
        if (function_exists('get_user_by')) {
            $webcare_canary_user = get_user_by('login', 'webcare_canary_admin');
            if ($webcare_canary_user instanceof \WP_User) {
                if (!function_exists('wp_delete_user')) {
                    require_once ABSPATH . 'wp-admin/includes/user.php';
                }
                if (function_exists('wp_delete_user')) {
                    wp_delete_user($webcare_canary_user->ID);
                }
            }
        }
        // Fail-safe direct delete for canary user from wp_users
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $wpdb->query($wpdb->prepare('DELETE FROM %i WHERE user_login = %s', $webcareproscan_users_table, 'webcare_canary_admin'));
    }

    // 5. Clear scheduled cron jobs
    if ($webcareproscan_delete_crons) {
        $webcareproscan_clear_crons();
    }

    // 6. Remove all plugin-created files in uploads and isolated webcare-waf storage across single-site and multisite
    if ($webcareproscan_delete_uploads) {
        $webcareproscan_purge_dir = static function (string $target_dir, array $preserve_filenames = []): void {
            if ($target_dir === '' || !is_dir($target_dir)) {
                return;
            }
            if (empty($preserve_filenames)) {
                global $wp_filesystem;
                if (!$wp_filesystem) {
                    require_once ABSPATH . 'wp-admin/includes/file.php';
                    WP_Filesystem();
                }
                $deleted = false;
                if ($wp_filesystem && is_object($wp_filesystem) && method_exists($wp_filesystem, 'delete')) {
                    try {
                        $deleted = (bool) $wp_filesystem->delete($target_dir, true);
                    } catch (\Throwable $e) {
                        $deleted = false;
                    }
                }
                if ($deleted || !is_dir($target_dir)) {
                    return;
                }
            }

            $items = @scandir($target_dir);
            if (is_array($items)) {
                foreach ($items as $item) {
                    if ($item === '.' || $item === '..' || in_array($item, $preserve_filenames, true)) {
                        continue;
                    }
                    $path = $target_dir . DIRECTORY_SEPARATOR . $item;
                    if (is_dir($path)) {
                        $del_recursive = static function (string $dir) use (&$del_recursive): void {
                            if (!is_dir($dir)) {
                                return;
                            }
                            $children = @scandir($dir);
                            if (is_array($children)) {
                                foreach ($children as $child) {
                                    if ($child === '.' || $child === '..') {
                                        continue;
                                    }
                                    $cpath = $dir . DIRECTORY_SEPARATOR . $child;
                                    if (is_dir($cpath)) {
                                        $del_recursive($cpath);
                                    } else {
                                        wp_delete_file($cpath);
                                    }
                                }
                            }
                            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Fallback directory purge during plugin uninstallation.
                            @rmdir($dir);
                        };
                        $del_recursive($path);
                    } else {
                        wp_delete_file($path);
                    }
                }
            }

            if (empty($preserve_filenames)) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Final directory purge during plugin uninstallation.
                @rmdir($target_dir);
            }
        };

        $webcareproscan_purge_upload_subdirs = static function (string $base_dir) use ($webcareproscan_purge_dir): void {
            $clean_base = untrailingslashit($base_dir);
            foreach (['webcare-pro-security', 'webcare-vault', 'webcare-pro-quarantine', 'webcare-quarantine'] as $sub) {
                $webcareproscan_purge_dir($clean_base . '/' . $sub);
            }
            $probe_file = $clean_base . '/webcare_server_enforcement_test.php';
            if (file_exists($probe_file)) {
                wp_delete_file($probe_file);
            }
        };

        $webcareproscan_upload_dir = wp_upload_dir();
        if (!empty($webcareproscan_upload_dir['basedir'])) {
            $webcareproscan_purge_upload_subdirs((string) $webcareproscan_upload_dir['basedir']);
        }

        if (is_multisite() && !empty($webcareproscan_blogs) && is_array($webcareproscan_blogs)) {
            $webcareproscan_cur_blog = (int) get_current_blog_id();
            foreach ($webcareproscan_blogs as $webcareproscan_b_id) {
                if ((int) $webcareproscan_b_id === $webcareproscan_cur_blog) {
                    continue;
                }
                switch_to_blog((int) $webcareproscan_b_id);
                $webcareproscan_sub_upload = wp_upload_dir();
                if (!empty($webcareproscan_sub_upload['basedir'])) {
                    $webcareproscan_purge_upload_subdirs((string) $webcareproscan_sub_upload['basedir']);
                }
                restore_current_blog();
            }
        }

        // Preserve ONLY the neutralized no-op micro-waf-compiled.php stub (and hardened directory guard)
        // whenever auto_prepend_file may still be cached via .user.ini TTL or set in Nginx/PHP-FPM server config.
        $webcareproscan_active_prepend = (string) ini_get('auto_prepend_file');
        $webcareproscan_server_sw      = isset($_SERVER['SERVER_SOFTWARE']) ? strtolower(sanitize_text_field(wp_unslash((string) $_SERVER['SERVER_SOFTWARE']))) : '';
        $webcareproscan_compiled_name  = class_exists('\\WebCareProScanner\\Firewall\\MicroWafCompiler')
            ? \WebCareProScanner\Firewall\MicroWafCompiler::COMPILED_FILE_NAME
            : 'micro-waf-compiled.php';
        $webcareproscan_compiled_path  = class_exists('\\WebCareProScanner\\Firewall\\MicroWafCompiler')
            ? \WebCareProScanner\Firewall\MicroWafCompiler::get_compiled_file_path()
            : '';

        $webcareproscan_has_grace_stub = (
            $webcareproscan_compiled_path !== ''
            && class_exists('\\WebCareProScanner\\Firewall\\MicroWafCompiler')
            && method_exists('\\WebCareProScanner\\Firewall\\MicroWafCompiler', 'has_active_prepend_grace')
            && \WebCareProScanner\Firewall\MicroWafCompiler::has_active_prepend_grace($webcareproscan_compiled_path)
        );
        $webcareproscan_runtime_observed = is_array($webcareproscan_waf_status_before_purge) && !empty($webcareproscan_waf_status_before_purge['runtime_observed']);

        $webcareproscan_keep_prepend_stub = (
            str_contains($webcareproscan_active_prepend, $webcareproscan_compiled_name)
            || !empty($webcareproscan_preload_uninstall['was_configured'])
            || !empty($webcareproscan_preload_uninstall['runtime_still_active'])
            || !empty($webcareproscan_preload_uninstall['user_ini_cleaned'])
            || !empty($webcareproscan_preload_uninstall['has_prepend_grace'])
            || $webcareproscan_has_grace_stub
            || $webcareproscan_runtime_observed
        );

        $webcareproscan_waf_dirs = [];
        $webcareproscan_content_dir = defined('WP_CONTENT_DIR') ? WP_CONTENT_DIR : ABSPATH . 'wp-content';
        $webcareproscan_waf_dirs[] = rtrim((string) $webcareproscan_content_dir, '/\\') . '/webcare-waf';
        $webcareproscan_abspath_clean = defined('ABSPATH') ? rtrim(str_replace('\\', '/', (string) ABSPATH), '/') : '';
        $webcareproscan_parent_dir    = $webcareproscan_abspath_clean !== '' ? str_replace('\\', '/', dirname($webcareproscan_abspath_clean)) : '';
        if ($webcareproscan_parent_dir !== '' && $webcareproscan_parent_dir !== '.' && $webcareproscan_parent_dir !== '/') {
            $webcareproscan_waf_dirs[] = rtrim($webcareproscan_parent_dir, '/') . '/webcare-waf';
        }
        if (defined('WEBCARE_WAF_STORAGE_DIR') && is_string(WEBCARE_WAF_STORAGE_DIR) && WEBCARE_WAF_STORAGE_DIR !== '') {
            $webcareproscan_waf_dirs[] = untrailingslashit(WEBCARE_WAF_STORAGE_DIR);
        }

        foreach (array_values(array_unique($webcareproscan_waf_dirs)) as $webcareproscan_waf_dir) {
            if (!is_dir($webcareproscan_waf_dir)) {
                continue;
            }
            $webcareproscan_preserve_files = [];
            if ($webcareproscan_keep_prepend_stub && file_exists($webcareproscan_waf_dir . '/' . $webcareproscan_compiled_name)) {
                $webcareproscan_preserve_files = [$webcareproscan_compiled_name, '.htaccess', 'index.php'];
            }
            $webcareproscan_purge_dir($webcareproscan_waf_dir, $webcareproscan_preserve_files);
        }
    }

    if (function_exists('wp_cache_flush')) {
        wp_cache_flush();
    }
}
