<?php
namespace WebCareProScanner\Admin;

if (!defined('ABSPATH')) {
    exit;
}

class AdminMenu {
    public static function register() {
        add_action('admin_menu', [__CLASS__, 'add_menu_page']);
        add_action('wp_dashboard_setup', ['\WebCareProScanner\Admin\DashboardWidget', 'register']);
        add_action('admin_enqueue_scripts', [__CLASS__, 'enqueue_assets']);
        add_filter('plugin_action_links_' . plugin_basename(WEBCAREPROSCAN_FILE), [__CLASS__, 'add_plugin_action_links']);
        add_action('admin_enqueue_scripts', [__CLASS__, 'enqueue_brand_styles']);
        add_action('admin_notices', [__CLASS__, 'render_user_recovery_notice']);
        add_action('admin_notices', [__CLASS__, 'render_manifest_staleness_notice']);
        add_action('admin_init', [__CLASS__, 'handle_user_recovery_action']);
        add_action('admin_post_webcareproscan_recompile_manifests', [__CLASS__, 'handle_recompile_manifests_action']);
        add_action('admin_init', [__CLASS__, 'handle_wizard_activation_redirect']);
        add_action('admin_init', [__CLASS__, 'ensure_admin_screen_title']);
        add_action('current_screen', [__CLASS__, 'ensure_admin_screen_title']);
        add_action('admin_footer', [__CLASS__, 'render_plugins_uninstall_modal']);
        add_action('wp_ajax_webcareproscan_set_uninstall_purge', [__CLASS__, 'ajax_set_uninstall_purge']);
        add_action('wp_ajax_webcareproscan_dismiss_quarantined_notice', [__CLASS__, 'ajax_dismiss_quarantined_notice']);
        add_filter('script_loader_tag', [__CLASS__, 'add_charset_to_scripts'], 10, 2);
    }

    /**
     * Ensure WebCare scripts are parsed explicitly with UTF-8 character encoding across all browsers and locales.
     *
     * @param string $tag The <script> tag for the enqueued script.
     * @param string $handle The script's registered handle.
     * @return string
     */
    public static function add_charset_to_scripts($tag, $handle) {
        if (in_array($handle, ['webcare-pro-app', 'webcare-global-script', 'webcare-popover-dialogs'], true) && strpos($tag, 'charset=') === false) {
            $tag = str_replace('<script ', '<script charset="UTF-8" ', $tag);
        }
        return $tag;
    }

    /**
     * Get the menu icon as an inline base64-encoded SVG data URI with fallback to URL.
     * Prevents broken image icons if static asset requests are delayed, misconfigured, or blocked.
     *
     * @return string
     */
    public static function get_menu_icon(): string {
        $png_icon = plugin_dir_path(WEBCAREPROSCAN_FILE) . 'assets/logo-96x96.png';
        if (!file_exists($png_icon)) {
            $png_icon = plugin_dir_path(WEBCAREPROSCAN_FILE) . 'assets/logo.png';
        }
        if (file_exists($png_icon)) {
            $png_content = @file_get_contents($png_icon);
            if ($png_content !== false && !empty($png_content)) {
                $png_data_uri = 'data:image/png;base64,' . base64_encode($png_content);
                $svg_wrapper = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96" width="20" height="20">'
                    . '<image href="' . $png_data_uri . '" width="96" height="96"/>'
                    . '</svg>';
                return 'data:image/svg+xml;base64,' . base64_encode($svg_wrapper);
            }
        }
        $icon_file = plugin_dir_path(WEBCAREPROSCAN_FILE) . 'assets/icon.svg';
        if (file_exists($icon_file)) {
            $svg_content = @file_get_contents($icon_file);
            if ($svg_content !== false && !empty($svg_content)) {
                return 'data:image/svg+xml;base64,' . base64_encode($svg_content);
            }
        }
        return 'dashicons-shield';
    }

    public static function add_menu_page() {
        $menu_icon = self::get_menu_icon();

        // Register Primary Top-Level Menu
        add_menu_page(
            __('WebCare Pro Security & Firewall', 'webcare-pro-security'),
            __('WebCare Pro', 'webcare-pro-security'),
            'manage_options',
            'webcare-pro-security',
            [__CLASS__, 'render_app_container'],
            $menu_icon,
            80
        );

        // Canonical Pillar Menu Pages (7 visible submenus under WebCare Pro + 1 hidden setup)
        $pillars = RouteRegistry::get_pillars();
        foreach ($pillars as $pillar) {
            $is_hidden = !empty($pillar['hidden']);
            $parent = $is_hidden ? null : 'webcare-pro-security';

            add_submenu_page(
                $parent,
                $pillar['page_title'],
                $pillar['menu_title'],
                'manage_options',
                $pillar['id'],
                [__CLASS__, 'render_app_container']
            );
        }

        // Register legacy / alias hidden slug 'webcare-pro-wizard' redirecting or mapping to 'webcare-pro-setup'
        add_submenu_page(
            null,
            __('Protection Quickstart Setup Studio', 'webcare-pro-security'),
            __('Quick Setup', 'webcare-pro-security'),
            'manage_options',
            'webcare-pro-wizard',
            [__CLASS__, 'render_app_container']
        );
    }

    /**
     * Ensure global $title is a valid string for all WebCare admin screens before WordPress core admin-header.php runs.
     * Prevents PHP 8.4 deprecation: strip_tags(): Passing null to parameter #1 ($string) is deprecated.
     */
    public static function ensure_admin_screen_title(): void {
        global $title;
        if (empty($title)) {
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended
            $page = isset($_GET['page']) ? sanitize_key(wp_unslash($_GET['page'])) : '';
            $pillar = RouteRegistry::get_pillar($page);

            if ($pillar !== null && !empty($pillar['page_title'])) {
                $title = $pillar['page_title'];
            } elseif (strpos($page, 'webcare-') !== false || $page === 'webcare-pro-security') {
                $title = __('WebCare Pro Security & Firewall', 'webcare-pro-security');
            }
        }
    }

    public static function render_app_container() {
        echo '<div class="wrap"><div id="webcare-scanner-root" class="webcare-scanner-root"></div></div>';
    }

    public static function enqueue_assets($hook) {
        // Collect all valid hook names dynamically from RouteRegistry
        $valid_hooks = ['toplevel_page_webcare-pro-security'];
        foreach (RouteRegistry::get_pillars() as $pillar) {
            $valid_hooks[] = 'webcare-pro-security_page_' . $pillar['id'];
        }

        // Also check query param fallback
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        $current_page = isset($_GET['page']) ? sanitize_key(wp_unslash($_GET['page'])) : '';
        $is_webcare_page = in_array($hook, $valid_hooks, true) || strpos($current_page, 'webcare-pro-') === 0;

        if (!$is_webcare_page) {
            return;
        }

        // Enqueue universal in-page popover dialog system for alerts & near-button confirmations
        $popover_js_url = WEBCAREPROSCAN_URL . 'assets/js/webcare-popover-dialogs.js';
        $popover_js_path = WEBCAREPROSCAN_PATH . 'assets/js/webcare-popover-dialogs.js';
        if (file_exists($popover_js_path)) {
            wp_enqueue_script('webcare-popover-dialogs', $popover_js_url, [], WEBCAREPROSCAN_VERSION, false);
        }

        $active_tab = 'dashboard';
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        $tab_param = isset($_GET['tab']) ? sanitize_key(wp_unslash($_GET['tab'])) : '';

        // Resolve active cluster tab: check dedicated page slug first, then fallback to tab parameter
        if ($current_page === 'webcare-pro-auth') $active_tab = 'auth';
        elseif ($current_page === 'webcare-pro-logs') $active_tab = 'logs';
        elseif ($current_page === 'webcare-pro-tools') $active_tab = 'targeted';
        elseif ($current_page === 'webcare-pro-vulnerabilities') $active_tab = 'vulnerabilities';
        elseif ($current_page === 'webcare-pro-fim') $active_tab = 'fim';
        elseif ($current_page === 'webcare-pro-quarantine') $active_tab = 'quarantine';
        elseif ($current_page === 'webcare-pro-backup') $active_tab = 'backup';
        elseif ($current_page === 'webcare-pro-server') $active_tab = 'server';
        elseif ($current_page === 'webcare-pro-forensics') $active_tab = 'forensics';
        elseif ($current_page === 'webcare-pro-vault') {
            $forensics_subtabs = ['persistence', 'watchdog', 'baseline', 'files', 'attack_chain', 'correlation', 'whitelist', 'transactions', 'self_defense'];
            if ($tab_param === 'server') {
                $active_tab = 'server';
            } elseif ($tab_param === 'forensics' || in_array($tab_param, $forensics_subtabs, true)) {
                $active_tab = 'forensics';
            } elseif ($tab_param === 'quarantine') {
                $active_tab = 'quarantine';
            } elseif ($tab_param === 'backup' || $tab_param === 'database') {
                $active_tab = 'backup';
            } else {
                $active_tab = 'vault';
            }
        }
        elseif ($current_page === 'webcare-pro-waf-logs') $active_tab = 'waf_logs';
        elseif (in_array($current_page, ['webcare-pro-firewall', 'webcare-pro-vpatch', 'webcare-pro-caf'], true)) $active_tab = 'firewall';
        elseif ($current_page === 'webcare-pro-notifications') $active_tab = 'notifications';
        elseif ($current_page === 'webcare-pro-activity-logs') $active_tab = 'activity_logs';
        elseif ($current_page === 'webcare-pro-cron-manager') $active_tab = 'cron_manager';
        elseif ($current_page === 'webcare-pro-settings') $active_tab = 'settings';
        elseif ($current_page === 'webcare-pro-about') $active_tab = 'about';
        elseif ($current_page === 'webcare-pro-wizard') $active_tab = 'wizard';
        elseif ($current_page === 'webcare-pro-custom-rules' || $current_page === 'webcare-pro-modular-waf') $active_tab = 'custom_rules';
        elseif ($current_page === 'webcare-pro-scan') $active_tab = 'scan';
        // Tab parameter fallback for main portal / sub-tab navigation
        elseif ($tab_param === 'logs' || $tab_param === 'scans') $active_tab = 'logs';
        elseif ($tab_param === 'targeted') $active_tab = 'targeted';
        elseif ($tab_param === 'vulnerabilities' || $tab_param === 'risks') $active_tab = 'vulnerabilities';
        elseif ($tab_param === 'fim' || $tab_param === 'file-integrity' || $tab_param === 'file-changes') $active_tab = 'fim';
        elseif ($tab_param === 'quarantine') $active_tab = 'quarantine';
        elseif ($tab_param === 'backup' || $tab_param === 'database') $active_tab = 'backup';
        elseif ($tab_param === 'server') $active_tab = 'server';
        elseif ($tab_param === 'forensics' || $tab_param === 'diagnostics') $active_tab = 'forensics';
        elseif ($tab_param === 'vault') $active_tab = 'vault';
        elseif ($tab_param === 'waf_logs' || $tab_param === 'bans-allow-lists' || $tab_param === 'cloudflare-waf-logs') $active_tab = 'waf_logs';
        elseif (in_array($tab_param, ['firewall', 'waf-rules', 'rules', 'protection', 'vpatch', 'virtual-patches', 'caf', 'adaptive', 'bots', 'intel', 'threat-intel', 'threat_intel', 'drill', 'attack-test'], true)) $active_tab = 'firewall';
        elseif ($tab_param === 'auth' || $tab_param === '2fa') $active_tab = 'auth';
        elseif ($tab_param === 'notifications') $active_tab = 'notifications';
        elseif ($tab_param === 'activity_logs') $active_tab = 'activity_logs';
        elseif ($tab_param === 'cron_manager') $active_tab = 'cron_manager';
        elseif ($tab_param === 'settings' || $tab_param === 'doctor' || $tab_param === 'lockdown') $active_tab = 'settings';
        elseif ($tab_param === 'about') $active_tab = 'about';
        elseif ($tab_param === 'wizard') $active_tab = 'wizard';
        elseif (in_array($tab_param, ['custom-waf-rules', 'custom_waf_rules', 'custom_rules', 'custom-rules', 'rule-builder', 'modular_waf'], true)) $active_tab = 'custom_rules';
        elseif ($tab_param === 'scan' || $tab_param === 'malware') $active_tab = 'scan';

        $global_css_file = WEBCAREPROSCAN_PATH . 'build/global.css';
        $global_js_file  = WEBCAREPROSCAN_PATH . 'build/global.js';
        $global_css_ver  = file_exists($global_css_file) ? (string) filemtime($global_css_file) : WEBCAREPROSCAN_VERSION;
        $global_js_ver   = file_exists($global_js_file) ? (string) filemtime($global_js_file) : WEBCAREPROSCAN_VERSION;

        // 0. Enqueue shared Webpack runtime & splitChunks in strict load order
        $shared_handles   = [];
        $shared_style_deps = ['wp-components'];

        $runtime_js = WEBCAREPROSCAN_PATH . 'build/runtime.js';
        if (file_exists($runtime_js)) {
            $rt_asset = WEBCAREPROSCAN_PATH . 'build/runtime.asset.php';
            $rt_meta  = file_exists($rt_asset) ? (include $rt_asset) : [];
            $rt_deps  = is_array($rt_meta['dependencies'] ?? null) ? $rt_meta['dependencies'] : [];
            $rt_ver   = (string) ($rt_meta['version'] ?? filemtime($runtime_js));
            wp_enqueue_script('webcare-runtime', WEBCAREPROSCAN_URL . 'build/runtime.js', $rt_deps, $rt_ver, true);
            $shared_handles[] = 'webcare-runtime';
        }

        $vendor_js = WEBCAREPROSCAN_PATH . 'build/webcare-vendor.js';
        if (file_exists($vendor_js)) {
            $v_asset = WEBCAREPROSCAN_PATH . 'build/webcare-vendor.asset.php';
            $v_meta  = file_exists($v_asset) ? (include $v_asset) : [];
            $v_deps  = array_values(array_unique(array_merge($shared_handles, is_array($v_meta['dependencies'] ?? null) ? $v_meta['dependencies'] : [])));
            $v_ver   = (string) ($v_meta['version'] ?? filemtime($vendor_js));
            wp_enqueue_script('webcare-vendor', WEBCAREPROSCAN_URL . 'build/webcare-vendor.js', $v_deps, $v_ver, true);
            $shared_handles[] = 'webcare-vendor';
        }

        $common_js = WEBCAREPROSCAN_PATH . 'build/webcare-common.js';
        if (file_exists($common_js)) {
            $c_asset = WEBCAREPROSCAN_PATH . 'build/webcare-common.asset.php';
            $c_meta  = file_exists($c_asset) ? (include $c_asset) : [];
            $c_deps  = array_values(array_unique(array_merge($shared_handles, is_array($c_meta['dependencies'] ?? null) ? $c_meta['dependencies'] : [])));
            $c_ver   = (string) ($c_meta['version'] ?? filemtime($common_js));
            wp_enqueue_script('webcare-common', WEBCAREPROSCAN_URL . 'build/webcare-common.js', $c_deps, $c_ver, true);
            $shared_handles[] = 'webcare-common';
        }

        $common_css = WEBCAREPROSCAN_PATH . 'build/webcare-common.css';
        if (file_exists($common_css)) {
            wp_enqueue_style('webcare-common-style', WEBCAREPROSCAN_URL . 'build/webcare-common.css', $shared_style_deps, (string) filemtime($common_css));
            $shared_style_deps[] = 'webcare-common-style';
        }

        // 1. Enqueue Global Core Shell Assets (Design tokens, CSS variables & typography)
        if (file_exists($global_css_file)) {
            wp_enqueue_style('webcare-global-style', WEBCAREPROSCAN_URL . 'build/global.css', $shared_style_deps, $global_css_ver);
        }
        if (file_exists($global_js_file)) {
            $g_asset = WEBCAREPROSCAN_PATH . 'build/global.asset.php';
            $g_meta  = file_exists($g_asset) ? (include $g_asset) : [];
            $g_deps  = array_values(array_unique(array_merge($shared_handles, ['wp-element'], is_array($g_meta['dependencies'] ?? null) ? $g_meta['dependencies'] : [])));
            $g_ver   = (string) ($g_meta['version'] ?? $global_js_ver);
            wp_enqueue_script('webcare-global-script', WEBCAREPROSCAN_URL . 'build/global.js', $g_deps, $g_ver, true);
        }

        // 2. Select decoupled per-page bundle (ensures individual page updates never break other pages)
        $resolved_bundle = RouteRegistry::resolve_bundle($current_page, $tab_param);
        $page_bundle = 'index';
        if ($resolved_bundle !== 'index' && file_exists(WEBCAREPROSCAN_PATH . "build/{$resolved_bundle}.js")) {
            $page_bundle = $resolved_bundle;
        }

        $js_rel = "build/{$page_bundle}.js";
        $css_rel = file_exists(WEBCAREPROSCAN_PATH . "build/{$page_bundle}.css") ? "build/{$page_bundle}.css" : '';
        $asset_file = WEBCAREPROSCAN_PATH . "build/{$page_bundle}.asset.php";

        $deps = ['wp-element', 'wp-components', 'wp-api-fetch', 'wp-i18n'];
        $bundle_file = WEBCAREPROSCAN_PATH . $js_rel;
        $version = file_exists($bundle_file) ? (string) filemtime($bundle_file) : WEBCAREPROSCAN_VERSION;

        if (file_exists($asset_file)) {
            $asset = include $asset_file;
            $deps = $asset['dependencies'] ?? $deps;
            $version = $asset['version'] ?? $version;
        }
        $deps = array_values(array_unique(array_merge($shared_handles, $deps)));

        $js_url = WEBCAREPROSCAN_URL . $js_rel;
        $css_url = WEBCAREPROSCAN_URL . $css_rel;
        $target_bundle_path = WEBCAREPROSCAN_PATH . $js_rel;

        if (file_exists($target_bundle_path)) {
            $server_info = [];
            try {
                $server_info = \WebCareProScanner\System\ServerInfo::get_info(false);
            } catch (\Throwable $e) {
                $server_info = [
                    'php' => ['version' => PHP_VERSION],
                    'wordpress' => ['version' => $GLOBALS['wp_version'] ?? ''],
                ];
            }

            $wp_tz = function_exists('wp_timezone') ? wp_timezone() : new \DateTimeZone(get_option('timezone_string') ?: 'UTC');
            $wp_tz_offset = $wp_tz->getOffset(new \DateTime('now', new \DateTimeZone('UTC')));

            // Fetch active administrators for reassignment selection
            $admin_users_raw = get_users([
                'role'    => 'administrator',
                'orderby' => 'display_name',
                'order'   => 'ASC',
                'fields'  => ['ID', 'user_login', 'display_name', 'user_email'],
            ]);
            $admin_users_list = [];
            foreach ($admin_users_raw as $admin_obj) {
                $admin_users_list[] = [
                    'id'           => (int) $admin_obj->ID,
                    'user_login'   => $admin_obj->user_login,
                    'display_name' => $admin_obj->display_name ?: $admin_obj->user_login,
                    'user_email'   => $admin_obj->user_email,
                ];
            }

            wp_enqueue_script('webcare-pro-app', $js_url, $deps, $version, true);
            wp_localize_script('webcare-pro-app', 'webcareScannerSettings', [
                'root'            => esc_url_raw(rest_url('webcare-pro-security/v1')),
                'nonce'           => wp_create_nonce('wp_rest'),
                'siteUrl'         => get_site_url(),
                'siteName'        => wp_specialchars_decode(get_bloginfo('name'), ENT_QUOTES),
                'initialTab'      => $active_tab,
                'version'         => WEBCAREPROSCAN_VERSION,
                'currentUserId'   => get_current_user_id(),
                'adminUsers'      => $admin_users_list,
                'serverInfo'      => $server_info,
                'timezoneString'  => wp_timezone_string(),
                'timezoneOffset'  => $wp_tz_offset, // in seconds from UTC
                'gmtOffset'       => (float) get_option('gmt_offset', 0),
                'siteTime'           => current_time('mysql'),
                'isTemporarySupport' => false,
                'assetsUrl'          => esc_url_raw(WEBCAREPROSCAN_URL . 'assets/'),
                'logoPngUrl'         => esc_url_raw(WEBCAREPROSCAN_URL . 'assets/logo.png'),
                'logo3dUrl'          => esc_url_raw(WEBCAREPROSCAN_URL . 'assets/webcare-original-logo-3d.jpg'),
                'emblem3dUrl'        => esc_url_raw(WEBCAREPROSCAN_URL . 'assets/logo.png'),
            ]);
        }

        if (!empty($css_rel) && file_exists(WEBCAREPROSCAN_PATH . $css_rel)) {
            $css_ver = (string) filemtime(WEBCAREPROSCAN_PATH . $css_rel);
            wp_enqueue_style('webcare-pro-style', $css_url, ['webcare-global-style'], $css_ver);
        }
    }

    /**
     * Add "Settings" action link beside "Deactivate" on wp-admin/plugins.php
     *
     * @param array $actions
     * @return array
     */
    public static function add_plugin_action_links(array $actions): array {
        $settings_url  = admin_url('admin.php?page=webcare-pro-settings');
        $wizard_url    = admin_url('admin.php?page=webcare-pro-setup');
        $docs_url      = 'https://webcarepro.dev/blog/docs/security';

        $settings_link = '<a href="' . esc_url($settings_url) . '">' . esc_html__('Settings', 'webcare-pro-security') . '</a>';
        $wizard_link   = '<a href="' . esc_url($wizard_url) . '">' . esc_html__('Setup Wizard', 'webcare-pro-security') . '</a>';
        $docs_link     = '<a href="' . esc_url($docs_url) . '" target="_blank" rel="noopener noreferrer">' . esc_html__('Docs', 'webcare-pro-security') . '</a>';

        $new_actions = [];
        $placed = false;

        foreach ($actions as $key => $action) {
            $new_actions[$key] = $action;
            if ($key === 'deactivate' || $key === 'activate') {
                $new_actions['settings']     = $settings_link;
                $new_actions['setup_wizard'] = $wizard_link;
                $new_actions['docs']         = $docs_link;
                $placed = true;
            }
        }

        if (!$placed) {
            $new_actions['settings']     = $settings_link;
            $new_actions['setup_wizard'] = $wizard_link;
            $new_actions['docs']         = $docs_link;
        }

        return $new_actions;
    }

    /**
     * Enqueue custom admin CSS for official branding logo in sidebar and plugins page
     */
    public static function enqueue_brand_styles(): void {
        $logo_url = self::get_menu_icon();
        $custom_css = "
            /* WebCare Pro Security - Sidebar Menu Icon */
            #adminmenu #toplevel_page_webcare-pro-security .wp-menu-image img {
                width: 20px !important;
                height: 20px !important;
                padding: 6px 0 0 !important;
                object-fit: contain !important;
                border-radius: 4px !important;
                transition: transform 0.15s ease-in-out !important;
            }
            #adminmenu #toplevel_page_webcare-pro-security .wp-menu-image.svg {
                background-repeat: no-repeat;
                background-position: center;
                background-size: 20px 20px;
                opacity: 0.88;
                transition: transform 0.15s ease-in-out, opacity 0.15s ease-in-out;
            }
            #adminmenu #toplevel_page_webcare-pro-security:hover .wp-menu-image img,
            #adminmenu #toplevel_page_webcare-pro-security.wp-has-current-submenu .wp-menu-image img,
            #adminmenu #toplevel_page_webcare-pro-security:hover .wp-menu-image.svg,
            #adminmenu #toplevel_page_webcare-pro-security.wp-has-current-submenu .wp-menu-image.svg {
                opacity: 1;
                transform: scale(1.1);
            }
            /* WebCare Pro Security - Plugins List Page Brand Logo */
            .plugins tr[data-plugin*=\"webcare-pro-security.php\"] .plugin-title strong::before {
                content: \"\";
                display: inline-block;
                vertical-align: -4px;
                width: 20px;
                height: 20px;
                margin-right: 8px;
                background: url(\"" . esc_attr($logo_url) . "\") no-repeat center center;
                background-size: contain;
                border-radius: 4px;
            }
        ";

        wp_register_style('webcare-admin-brand', false, [], defined('WEBCAREPROSCAN_VERSION') ? WEBCAREPROSCAN_VERSION : '1.0.0');
        wp_enqueue_style('webcare-admin-brand');
        wp_add_inline_style('webcare-admin-brand', $custom_css);
    }

    /**
     * Render admin notice when CompiledStackManifest is degraded or Preload Micro-WAF is stale.
     */
    public static function render_manifest_staleness_notice() {
        if (!current_user_can('manage_options')) {
            return;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- UI status feedback query flag after verified POST redirect
        if (!empty($_GET['webcareproscan_manifests_recompiled'])) {
            echo '<div class="notice notice-success is-dismissible"><p><strong>'
                . esc_html__('WebCare Pro Security:', 'webcare-pro-security')
                . '</strong> '
                . esc_html__('Firewall Stack Manifest and Preload Micro-WAF were recompiled cleanly.', 'webcare-pro-security')
                . '</p></div>';
            return;
        }

        $manifest_degraded = get_option('webcareproscan_manifest_degraded', false);
        $preload_stale     = get_option('webcareproscan_preload_stale', false);
        $has_manifest_err  = !empty($manifest_degraded) && is_array($manifest_degraded);
        $has_preload_err   = !empty($preload_stale) && is_array($preload_stale);

        if (!$has_manifest_err && !$has_preload_err) {
            return;
        }

        $reasons = [];
        if ($has_manifest_err) {
            $reasons[] = sprintf(
                /* translators: %s: Stack manifest compile error reason */
                __('Stack Manifest degraded: %s', 'webcare-pro-security'),
                (string) ($manifest_degraded['reason'] ?? __('Compilation failed.', 'webcare-pro-security'))
            );
        }
        if ($has_preload_err) {
            $reasons[] = sprintf(
                /* translators: %s: Preload Micro-WAF staleness reason */
                __('Preload Micro-WAF stale: %s', 'webcare-pro-security'),
                (string) ($preload_stale['reason'] ?? __('Out of sync with settings.', 'webcare-pro-security'))
            );
        }

        $action_url = admin_url('admin-post.php');
        echo '<div class="notice notice-warning"><div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;padding:8px 0;">';
        echo '<div><strong>' . esc_html__('WebCare Pro Security:', 'webcare-pro-security') . '</strong> ' . esc_html(implode(' | ', $reasons)) . '</div>';
        echo '<form method="post" action="' . esc_url($action_url) . '" style="margin:0;">';
        echo '<input type="hidden" name="action" value="webcareproscan_recompile_manifests" />';
        if (function_exists('wp_nonce_field')) {
            wp_nonce_field('webcareproscan_recompile_manifests_nonce');
        } else {
            $nonce_val = function_exists('wp_create_nonce') ? wp_create_nonce('webcareproscan_recompile_manifests_nonce') : '';
            echo '<input type="hidden" name="_wpnonce" value="' . esc_attr($nonce_val) . '" />';
        }
        echo '<button type="submit" class="button button-primary">' . esc_html__('Recompile Manifest & Micro-WAF', 'webcare-pro-security') . '</button>';
        echo '</form></div></div>';
    }

    /**
     * Handle 1-click admin POST recompile of Stack Manifest and Preload Micro-WAF.
     */
    public static function handle_recompile_manifests_action() {
        if (!current_user_can('manage_options')) {
            wp_die(esc_html__('Unauthorized access.', 'webcare-pro-security'), 403);
        }
        check_admin_referer('webcareproscan_recompile_manifests_nonce');

        if (class_exists('\\WebCareProScanner\\Core\\CompiledStackManifest')) {
            \WebCareProScanner\Core\CompiledStackManifest::compile();
        }
        if (class_exists('\\WebCareProScanner\\Firewall\\MicroWafCompiler')) {
            $compiled_path = \WebCareProScanner\Firewall\MicroWafCompiler::get_compiled_file_path();
            if (!\WebCareProScanner\Firewall\MicroWafCompiler::is_noop_stub($compiled_path)) {
                \WebCareProScanner\Firewall\MicroWafCompiler::compile();
            } else {
                delete_option('webcareproscan_preload_stale');
            }
        }

        $redirect = add_query_arg(
            'webcareproscan_manifests_recompiled',
            '1',
            admin_url('admin.php?page=webcare-pro-security')
        );
        wp_safe_redirect($redirect);
        exit;
    }

    /**
     * Render an emergency 1-click restore notice across wp-admin (including users.php)
     * if any backed-up administrator accounts are missing from the WordPress database.
     */
    public static function render_user_recovery_notice() {
        if (!current_user_can('manage_options')) {
            return;
        }

        // Show confirmation notice if redirected after restoration
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        if (!empty($_GET['webcareproscan_restored'])) {
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended
            $count = (int) sanitize_text_field(wp_unslash($_GET['webcareproscan_restored']));
            echo '<div class="notice notice-success is-dismissible" style="padding: 12px 18px; border-left: 4px solid #16a34a; background: #f0fdf4;">';
            echo '<p style="margin: 0; font-size: 13px; color: #14532d;">';
            echo '<strong>' . esc_html__('WebCare Pro Security:', 'webcare-pro-security') . '</strong> ';
            /* translators: %d: count of restored administrator accounts */
            echo esc_html(sprintf(__('Successfully restored %d administrator account(s) to the WordPress database with full original capabilities and passwords.', 'webcare-pro-security'), $count));
            echo '</p></div>';
            return;
        }

        $mgr = new \WebCareProScanner\WordPress\UserRemediationManager();
        $missing_users = $mgr->get_missing_user_backups();

        if (empty($missing_users)) {
            return;
        }

        $nonce = wp_create_nonce('webcareproscan_restore_users_action');
        $restore_url = add_query_arg([
            'webcareproscan_action' => 'restore_all_users',
            '_wpnonce'       => $nonce,
        ], admin_url('users.php'));

        $dismiss_url = add_query_arg([
            'webcareproscan_action' => 'dismiss_all_users',
            '_wpnonce'       => $nonce,
        ], admin_url('users.php'));

        $names = array_map(fn($u) => '<code style="background: #e2e8f0; font-weight: 700;">' . esc_html($u['user_login']) . '</code>', $missing_users);
        $names_str = implode(', ', $names);

        $ajax_dismiss_nonce = wp_create_nonce('webcareproscan_dismiss_quarantined_notice_nonce');

        echo '<div id="webcare-quarantined-users-notice" class="notice notice-warning is-dismissible" data-nonce="' . esc_attr($ajax_dismiss_nonce) . '" style="padding: 14px 18px; border-left: 4px solid #22c55e; background: #f0fdf4; box-shadow: 0 1px 3px rgba(0,0,0,0.05);">';
        echo '<div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 10px;">';
        echo '<div style="font-size: 13px; color: #14532d;">';
        echo '<strong>' . esc_html__('WebCare Pro Security:', 'webcare-pro-security') . '</strong> ';
        echo wp_kses(
            sprintf(
                /* translators: %1$d: count, %2$s: usernames */
                esc_html__('Found %1$d quarantined administrator account(s) (%2$s) available in safety backups.', 'webcare-pro-security'),
                count($missing_users),
                $names_str
            ),
            ['code' => ['style' => []]]
        );
        echo '</div>';
        echo '<div style="display: flex; align-items: center; gap: 8px;">';
        echo '<a href="' . esc_url($restore_url) . '" class="button button-primary" style="background: #16a34a; border-color: #15803d; font-weight: 700; padding: 2px 14px; box-shadow: 0 2px 4px rgba(22,163,74,0.2);">';
        echo esc_html__('1-Click Restore All Admin Accounts', 'webcare-pro-security');
        echo '</a>';
        echo '<a href="' . esc_url($dismiss_url) . '" class="button" style="color: #475569; font-weight: 600; padding: 2px 12px;" title="' . esc_attr__('Acknowledge intentional removal and permanently silence this alert', 'webcare-pro-security') . '">';
        echo esc_html__('Dismiss Notice', 'webcare-pro-security');
        echo '</a>';
        echo '</div>';
        echo '</div>';
        echo '</div>';

        // AJAX script to permanently persist dismissal when clicking native WP notice "X" close button
        $notice_dismiss_js = '
        (function() {
            var notice = document.getElementById("webcare-quarantined-users-notice");
            if (!notice) return;
            notice.addEventListener("click", function(e) {
                var btn = e.target.closest(".notice-dismiss");
                if (!btn) return;
                var nonce = notice.getAttribute("data-nonce");
                if (!nonce || typeof ajaxurl === "undefined") return;

                var data = new URLSearchParams();
                data.append("action", "webcareproscan_dismiss_quarantined_notice");
                data.append("nonce", nonce);

                fetch(ajaxurl, {
                    method: "POST",
                    body: data,
                    headers: { "Content-Type": "application/x-www-form-urlencoded" }
                }).catch(function() {});
            });
        })();
        ';
        wp_register_script('webcare-quarantined-notice-js', false, ['common'], defined('WEBCAREPROSCAN_VERSION') ? WEBCAREPROSCAN_VERSION : '1.0.0', true);
        wp_enqueue_script('webcare-quarantined-notice-js');
        wp_add_inline_script('webcare-quarantined-notice-js', $notice_dismiss_js);
    }

    /**
     * Process 1-click restore or dismiss request initiated from the WordPress admin notice.
     */
    public static function handle_user_recovery_action() {
        if (!current_user_can('manage_options')) {
            return;
        }

        if (isset($_GET['webcareproscan_action']) && $_GET['webcareproscan_action'] === 'restore_all_users') {
            check_admin_referer('webcareproscan_restore_users_action');

            $mgr = new \WebCareProScanner\WordPress\UserRemediationManager();
            $res = $mgr->restore_all_user_backups();
            $count = count($res['restored'] ?? []);

            wp_safe_redirect(add_query_arg(['webcareproscan_restored' => $count], admin_url('users.php')));
            exit;
        }

        if (isset($_GET['webcareproscan_action']) && $_GET['webcareproscan_action'] === 'dismiss_all_users') {
            check_admin_referer('webcareproscan_restore_users_action');

            $mgr = new \WebCareProScanner\WordPress\UserRemediationManager();
            $mgr->dismiss_all_missing_backups();

            $redirect_url = remove_query_arg(['webcareproscan_action', '_wpnonce']);
            wp_safe_redirect($redirect_url);
            exit;
        }
    }

    /**
     * Handle first-time plugin activation redirect to the Onboarding & Protection Quickstart Wizard.
     */
    public static function handle_wizard_activation_redirect() {
        if (!current_user_can('manage_options')) {
            return;
        }

        if (get_option('webcareproscan_activation_redirect_wizard', false)) {
            delete_option('webcareproscan_activation_redirect_wizard');

            if (is_network_admin() || wp_doing_ajax() || (defined('REST_REQUEST') && REST_REQUEST)) {
                return;
            }

            // phpcs:ignore WordPress.Security.NonceVerification.Recommended
            $page = isset($_GET['page']) ? sanitize_key(wp_unslash($_GET['page'])) : '';
            if ($page !== 'webcare-pro-setup' && $page !== 'webcare-pro-wizard') {
                wp_safe_redirect(admin_url('admin.php?page=webcare-pro-setup'));
                exit;
            }
        }
    }

    /**
     * Handle AJAX persistent dismissal when clicking native notice close button.
     */
    public static function ajax_dismiss_quarantined_notice() {
        check_ajax_referer('webcareproscan_dismiss_quarantined_notice_nonce', 'nonce');

        if (!current_user_can('manage_options')) {
            wp_send_json_error(['message' => __('Unauthorized permission.', 'webcare-pro-security')], 403);
        }

        $mgr = new \WebCareProScanner\WordPress\UserRemediationManager();
        $dismissed = $mgr->dismiss_all_missing_backups();

        wp_send_json_success(['dismissed_count' => $dismissed]);
    }

    /**
     * Handle AJAX update for uninstall purge preference when user confirms in modal.
     */
    public static function ajax_set_uninstall_purge() {
        check_ajax_referer('webcareproscan_uninstall_prompt_nonce', 'nonce');

        if (!current_user_can('delete_plugins')) {
            wp_send_json_error(['message' => __('Unauthorized permission.', 'webcare-pro-security')], 403);
        }

        $purge = !empty($_POST['purge']);
        $settings = \WebCareProScanner\System\SettingsManager::get_settings();
        $settings['delete_data_on_uninstall'] = $purge;
        \WebCareProScanner\System\SettingsManager::save_settings($settings);

        wp_send_json_success(['purge' => $purge]);
    }

    /**
     * Render the interactive modal on wp-admin/plugins.php when deleting WebCare Pro Security.
     * Reminds administrators about quarantined malware, firewall rules, and scan logs,
     * defaulting to KEEP ALL DATA.
     */
    public static function render_plugins_uninstall_modal() {
        $screen = function_exists('get_current_screen') ? get_current_screen() : null;
        if (!$screen || $screen->id !== 'plugins' || !current_user_can('delete_plugins')) {
            return;
        }

        $nonce = wp_create_nonce('webcareproscan_uninstall_prompt_nonce');
        $settings = \WebCareProScanner\System\SettingsManager::get_settings();
        $is_purge_checked = !empty($settings['delete_data_on_uninstall']);
        ?>
        <!-- WebCare Pro Security Uninstall Confirmation Modal -->
        <div id="webcare-uninstall-modal-overlay" style="display: none; position: fixed; top: 0; left: 0; width: 100%; height: 100%; background: rgba(15, 23, 42, 0.6); z-index: 100050; backdrop-filter: blur(3px); align-items: center; justify-content: center;">
            <div id="webcare-uninstall-modal" style="background: #ffffff; border-radius: 12px; width: 100%; max-width: 520px; box-shadow: 0 20px 25px -5px rgba(0, 0, 0, 0.25), 0 8px 10px -6px rgba(0, 0, 0, 0.2); overflow: hidden; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen-Sans, Ubuntu, Cantarell, sans-serif; border: 1px solid #e2e8f0; animation: webcareFadeIn 0.2s ease-out;">
                
                <!-- Header -->
                <div style="padding: 20px 24px; background: #f8fafc; border-bottom: 1px solid #e2e8f0; display: flex; align-items: center; gap: 12px;">
                    <div style="width: 38px; height: 38px; border-radius: 8px; background: #fee2e2; color: #dc2626; display: flex; align-items: center; justify-content: center; flex-shrink: 0;">
                        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                            <line x1="12" y1="8" x2="12" y2="12"/>
                            <line x1="12" y1="16" x2="12.01" y2="16"/>
                        </svg>
                    </div>
                    <div>
                        <h3 style="margin: 0; font-size: 16px; font-weight: 800; color: #0f172a; line-height: 1.3;">
                            <?php echo esc_html__('Uninstalling WebCare Pro Security & Firewall', 'webcare-pro-security'); ?>
                        </h3>
                        <p style="margin: 2px 0 0 0; font-size: 12px; color: #64748b;">
                            <?php echo esc_html__('Please choose your data retention preference before deletion.', 'webcare-pro-security'); ?>
                        </p>
                    </div>
                </div>

                <!-- Body Content -->
                <div style="padding: 22px 24px; color: #334155; font-size: 13.5px; line-height: 1.55;">
                    <p style="margin: 0 0 16px 0;">
                        <?php echo esc_html__('You are deleting WebCare Pro Security & Firewall. If you reinstall the plugin later, keeping your data ensures your quarantined files and configurations remain intact.', 'webcare-pro-security'); ?>
                    </p>

                    <!-- Option 1: Retain Data (Recommended Default) -->
                    <label style="display: flex; align-items: flex-start; gap: 12px; padding: 12px 14px; border-radius: 8px; border: 2px solid #10b981; background: #f0fdf4; cursor: pointer; margin-bottom: 12px;">
                        <input type="radio" name="webcareproscan_uninstall_choice" value="retain" <?php checked(!$is_purge_checked); ?> style="margin-top: 3px; accent-color: #059669;">
                        <div>
                            <div style="font-weight: 700; color: #065f46; font-size: 13.5px; display: flex; align-items: center; gap: 6px;">
                                <span><?php echo esc_html__('Keep All Data & Quarantine Vault', 'webcare-pro-security'); ?></span>
                                <span style="background: #10b981; color: #ffffff; font-size: 10px; font-weight: 800; text-transform: uppercase; padding: 1px 6px; border-radius: 4px;"><?php echo esc_html__('Recommended', 'webcare-pro-security'); ?></span>
                            </div>
                            <div style="font-size: 12px; color: #047857; margin-top: 2px;">
                                <?php echo esc_html__('Preserves quarantined malware files, firewall bypass rules, scan history, and custom settings across reinstalls.', 'webcare-pro-security'); ?>
                            </div>
                        </div>
                    </label>

                    <!-- Option 2: Full Purge -->
                    <label style="display: flex; align-items: flex-start; gap: 12px; padding: 12px 14px; border-radius: 8px; border: 1px solid #e2e8f0; background: #ffffff; cursor: pointer;">
                        <input type="radio" name="webcareproscan_uninstall_choice" value="purge" <?php checked($is_purge_checked); ?> style="margin-top: 3px; accent-color: #dc2626;">
                        <div>
                            <div style="font-weight: 700; color: #0f172a; font-size: 13.5px;">
                                <?php echo esc_html__('Completely Purge All Data & Tables', 'webcare-pro-security'); ?>
                            </div>
                            <div style="font-size: 12px; color: #dc2626; margin-top: 2px;">
                                <?php echo esc_html__('Permanently drops all database tables and deletes quarantined files, virtual patches, and backups.', 'webcare-pro-security'); ?>
                            </div>
                        </div>
                    </label>
                </div>

                <!-- Footer Buttons -->
                <div style="padding: 16px 24px; background: #f8fafc; border-top: 1px solid #e2e8f0; display: flex; justify-content: flex-end; gap: 10px;">
                    <button type="button" id="webcare-uninstall-cancel-btn" class="button" style="padding: 4px 14px; font-size: 13px; font-weight: 600;">
                        <?php echo esc_html__('Cancel', 'webcare-pro-security'); ?>
                    </button>
                    <button type="button" id="webcare-uninstall-confirm-btn" class="button button-primary" style="background: #dc2626; border-color: #b91c1c; padding: 4px 18px; font-size: 13px; font-weight: 700; box-shadow: 0 2px 4px rgba(220, 38, 38, 0.25);">
                        <?php echo esc_html__('Proceed with Deletion', 'webcare-pro-security'); ?>
                    </button>
                </div>
            </div>
        </div>
        <?php
        $saving_label = esc_js(__('Saving preference...', 'webcare-pro-security'));
        $uninstall_modal_js = '
        (function() {
            var targetDeleteLink = null;
            var overlay = document.getElementById("webcare-uninstall-modal-overlay");
            var cancelBtn = document.getElementById("webcare-uninstall-cancel-btn");
            var confirmBtn = document.getElementById("webcare-uninstall-confirm-btn");

            if (!overlay || !cancelBtn || !confirmBtn) return;

            // Intercept click on the "Delete" action link for this plugin
            document.addEventListener("click", function(e) {
                var link = e.target.closest("a");
                if (!link) return;

                var href = link.getAttribute("href") || "";
                var isDelete = href.indexOf("action=delete-selected") !== -1 || (link.classList.contains("delete") && href.indexOf("plugins.php") !== -1);
                var isWebCarePlugin = href.indexOf("webcare-pro-security") !== -1;

                if (!isWebCarePlugin) {
                    var row = link.closest("tr[data-plugin*=\"webcare-\"]");
                    if (row) isWebCarePlugin = true;
                }

                if (isDelete && isWebCarePlugin) {
                    e.preventDefault();
                    e.stopImmediatePropagation();
                    targetDeleteLink = href;
                    overlay.style.display = "flex";
                }
            }, true);

            // Cancel button
            cancelBtn.addEventListener("click", function() {
                overlay.style.display = "none";
                targetDeleteLink = null;
            });

            // Close on backdrop click
            overlay.addEventListener("click", function(e) {
                if (e.target === overlay) {
                    overlay.style.display = "none";
                    targetDeleteLink = null;
                }
            });

            // Confirm & Save preference via AJAX before proceeding
            confirmBtn.addEventListener("click", function() {
                var selected = document.querySelector("input[name=\"webcareproscan_uninstall_choice\"]:checked");
                var shouldPurge = selected ? selected.value === "purge" : false;

                confirmBtn.disabled = true;
                confirmBtn.innerText = "' . $saving_label . '";

                var data = new URLSearchParams();
                data.append("action", "webcareproscan_set_uninstall_purge");
                data.append("nonce", "' . esc_js($nonce) . '");
                data.append("purge", shouldPurge ? "1" : "0");

                fetch(ajaxurl, {
                    method: "POST",
                    body: data,
                    headers: { "Content-Type": "application/x-www-form-urlencoded" }
                }).then(function() {
                    // Navigate to WordPress native delete confirmation
                    if (targetDeleteLink) {
                        window.location.href = targetDeleteLink;
                    } else {
                        overlay.style.display = "none";
                    }
                }).catch(function() {
                    if (targetDeleteLink) {
                        window.location.href = targetDeleteLink;
                    }
                });
            });
        })();
        ';

        wp_register_script('webcare-uninstall-modal-js', false, ['common'], defined('WEBCAREPROSCAN_VERSION') ? WEBCAREPROSCAN_VERSION : '1.0.0', true);
        wp_enqueue_script('webcare-uninstall-modal-js');
        wp_add_inline_script('webcare-uninstall-modal-js', $uninstall_modal_js);
    }
}

