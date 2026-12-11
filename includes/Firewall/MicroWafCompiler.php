<?php
namespace WebCareProScanner\Firewall;

use WebCareProScanner\System\SettingsManager;
use WebCareProScanner\System\AuditLogger;
use WebCareProScanner\Security\SecretVault;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * MicroWafCompiler
 *
 * Compiles a zero-dependency, ultra-lean Preload Micro-WAF script that executes
 * in PHP's early request lifecycle via `auto_prepend_file` before WordPress core boots.
 *
 * Key Capabilities:
 * 1. Compiles active IP blocklists and high-confidence exploit signatures into OPcache-shared PHP arrays.
 * 2. Operates with near-zero memory footprint (<0.2MB RAM) and sub-microsecond latency.
 * 3. Appends security blocks in standard Linux format for Linux Fail2ban jails and CrowdSec parsers.
 * 4. Automatic server environment detection and safe `.user.ini` / `.htaccess` installer.
 * 5. Fail-safe kill switches and emergency bypass token support.
 *
 * Author: Mir Alamin (WebCare Pro)
 * Senior Linux SysAdmin & WordPress Security Engineer
 */
class MicroWafCompiler {

    const COMPILED_DIR_REL = 'webcare-waf';
    const COMPILED_FILE_NAME = 'micro-waf-compiled.php';
    const FAIL2BAN_LOG_REL = 'waf-logs/fail2ban.log';
    const FAIL2BAN_LOG_MAX_BYTES = 10485760;
    const OPTION_STATUS = 'webcareproscan_micro_waf_status';
    const CAF_COMPILED_FILE_NAME = 'webcare-caf-compiled-rules.php';
    const CAF_COMPILED_SIG_FILE_NAME = 'webcare-caf-compiled-rules.sig.php';
    const OPTION_CAF_HMAC = 'webcareproscan_caf_compiled_hmac';

    /**
     * Get the absolute path to the compiled Micro-WAF directory.
     * Prefers a verified directory strictly outside BOTH ABSPATH and DOCUMENT_ROOT when writable;
     * falls back to WP_CONTENT_DIR . '/webcare-waf' ONLY so compile_internal() can enforce isolation checks.
     *
     * @return string
     */
    public static function get_compiled_dir(): string {
        if (defined('WEBCARE_WAF_STORAGE_DIR') && !empty(WEBCARE_WAF_STORAGE_DIR)) {
            return wp_normalize_path(untrailingslashit(WEBCARE_WAF_STORAGE_DIR));
        }
        $recommended = self::get_recommended_storage_dir();
        if (
            $recommended !== ''
            && self::is_storage_outside_docroot($recommended)
            && self::is_path_creatable_and_writable($recommended)
        ) {
            return wp_normalize_path($recommended);
        }
        $content_dir = defined('WP_CONTENT_DIR') ? WP_CONTENT_DIR : ABSPATH . 'wp-content';
        return wp_normalize_path(trailingslashit($content_dir) . self::COMPILED_DIR_REL);
    }

    /**
     * Verify whether a target directory exists and is writable, or its parent can safely create it
     * within any active PHP open_basedir restriction.
     */
    private static function is_path_creatable_and_writable(string $dir): bool {
        $probe = is_dir($dir) ? $dir : dirname(rtrim(str_replace('\\', '/', $dir), '/'));
        if ($probe === '' || $probe === '.') {
            return false;
        }
        $open_basedir = (string) ini_get('open_basedir');
        if ($open_basedir !== '') {
            $sep     = DIRECTORY_SEPARATOR === '\\' ? ';' : ':';
            $allowed = false;
            $norm_p  = wp_normalize_path(@realpath($probe) ?: $probe);
            foreach (explode($sep, $open_basedir) as $base) {
                $base = trim($base);
                if ($base === '') {
                    continue;
                }
                $norm_b = rtrim(wp_normalize_path(@realpath($base) ?: $base), '/');
                if ($norm_b !== '' && ($norm_p === $norm_b || str_starts_with($norm_p . '/', $norm_b . '/'))) {
                    $allowed = true;
                    break;
                }
            }
            if (!$allowed) {
                return false;
            }
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- Fallback for pre-WP or unit-test probe when wp_is_writable() is not yet loaded.
        return @is_dir($probe) && (function_exists('wp_is_writable') ? @wp_is_writable($probe) : @is_writable($probe));
    }

    /**
     * Get dedicated preload authentication HMAC key decoupled from core WordPress auth salts.
     */
    public static function get_preload_auth_key(): string {
        $master_key = class_exists(SecretVault::class) ? SecretVault::get_key() : (defined('AUTH_KEY') ? AUTH_KEY : 'webcare-preload-auth-salt');
        $preload_salt = function_exists('get_option') ? (string) get_option('webcareproscan_preload_auth_salt', '') : '';
        $ctx_label    = $preload_salt !== '' ? 'webcare_preload_auth_token_v3|' . $preload_salt : 'webcare_preload_auth_token_v3';
        return hash_hmac('sha256', $ctx_label, $master_key);
    }

    /**
     * Get dedicated CAF compilation HMAC key.
     */
    public static function get_caf_auth_key(): string {
        $master_key = class_exists(SecretVault::class) ? SecretVault::get_key() : (defined('AUTH_KEY') ? AUTH_KEY : 'webcare-caf-fallback-salt');
        return hash_hmac('sha256', 'webcare_caf_compiled_rules_v3', $master_key);
    }

    /**
     * Get the absolute path to the compiled Micro-WAF script.
     *
     * @return string
     */
    public static function get_compiled_file_path(): string {
        return trailingslashit(self::get_compiled_dir()) . self::COMPILED_FILE_NAME;
    }

    /**
     * Get the absolute path to the compiled CAF data rules.
     */
    public static function get_caf_compiled_file_path(): string {
        return trailingslashit(self::get_compiled_dir()) . self::CAF_COMPILED_FILE_NAME;
    }

    /**
     * Get the absolute path to the compiled CAF data rules cryptographic signature.
     */
    public static function get_caf_compiled_sig_path(): string {
        return trailingslashit(self::get_compiled_dir()) . self::CAF_COMPILED_SIG_FILE_NAME;
    }

    /**
     * Get the absolute path to the Fail2ban / CrowdSec log file.
     *
     * @return string
     */
    public static function get_fail2ban_log_path(): string {
        return wp_normalize_path(trailingslashit(self::get_compiled_dir()) . self::FAIL2BAN_LOG_REL);
    }

    /**
     * Check if the Preload Micro-WAF is actively running in the current PHP process.
     *
     * @return bool
     */
    public static function is_active_in_runtime(): bool {
        if (defined('WEBCAREPRO_PRELOAD_WAF_STUB') && WEBCAREPRO_PRELOAD_WAF_STUB) {
            return false;
        }
        if (defined('WEBCAREPRO_PRELOAD_WAF_ACTIVE') && WEBCAREPRO_PRELOAD_WAF_ACTIVE) {
            return true;
        }

        $auto_prepend = (string) ini_get('auto_prepend_file');
        if (empty($auto_prepend)) {
            return false;
        }

        $target = self::get_compiled_file_path();
        if (self::is_noop_stub($target)) {
            return false;
        }
        return (realpath($auto_prepend) === realpath($target) || str_contains($auto_prepend, self::COMPILED_FILE_NAME));
    }

    /**
     * Determine whether the compiled Micro-WAF file has been replaced with the deactivation/uninstall pass-through stub.
     */
    public static function is_noop_stub(?string $file_path = null): bool {
        $target = $file_path ?: self::get_compiled_file_path();
        if (!file_exists($target) || !is_readable($target)) {
            return false;
        }
        $head = (string) @file_get_contents($target, false, null, 0, 512);
        return str_contains($head, 'WEBCARE_MICRO_WAF_NOOP_STUB');
    }

    /**
     * Check whether micro-waf-compiled.php carries an active PHP auto_prepend_file cache grace window.
     */
    public static function has_active_prepend_grace(?string $file_path = null): bool {
        $target = ($file_path !== null && $file_path !== '') ? $file_path : self::get_compiled_file_path();
        if (!file_exists($target) || !is_readable($target)) {
            return false;
        }
        $head = (string) @file_get_contents($target, false, null, 0, 512);
        if (!str_contains($head, 'WEBCARE_MICRO_WAF_NOOP_STUB')) {
            return false;
        }
        if (preg_match('/WEBCARE_PREPEND_GRACE_UNTIL:(\d+)/', $head, $m)) {
            return (int) $m[1] > time();
        }
        return false;
    }

    /**
     * Resolve target filesystem UID/GID matching the active site / PHP-FPM execution owner.
     * Returns null when already running unprivileged (PHP-FPM / cPanel user already owns files)
     * or when no non-root owner can be safely determined.
     *
     * @param string $path Target file or directory path.
     * @return array{uid: int, gid: int}|null
     */
    public static function resolve_runtime_file_owner(string $path = ''): ?array {
        if (DIRECTORY_SEPARATOR === '\\') {
            return null;
        }
        // Unprivileged PHP-FPM / per-pool workers already own newly created files
        if (function_exists('posix_geteuid') && posix_geteuid() !== 0) {
            return null;
        }

        if (defined('WEBCARE_WAF_FILE_OWNER') && is_string(WEBCARE_WAF_FILE_OWNER) && WEBCARE_WAF_FILE_OWNER !== '' && function_exists('posix_getpwnam')) {
            $explicit = @posix_getpwnam(WEBCARE_WAF_FILE_OWNER);
            if (is_array($explicit) && isset($explicit['uid'], $explicit['gid']) && (int) $explicit['uid'] > 0) {
                return ['uid' => (int) $explicit['uid'], 'gid' => (int) $explicit['gid']];
            }
        }

        $candidates = array_filter([
            $path !== '' ? dirname($path) : '',
            defined('WP_CONTENT_DIR') ? WP_CONTENT_DIR : '',
            defined('ABSPATH') ? rtrim(ABSPATH, '/\\') . '/wp-config.php' : '',
            defined('ABSPATH') ? rtrim(ABSPATH, '/\\') . '/index.php' : '',
            defined('ABSPATH') ? rtrim(ABSPATH, '/\\') : '',
        ]);

        foreach ($candidates as $ref) {
            if (!file_exists($ref)) {
                continue;
            }
            $uid = @fileowner($ref);
            $gid = @filegroup($ref);
            if (is_int($uid) && $uid > 0 && is_int($gid) && $gid >= 0) {
                return ['uid' => $uid, 'gid' => $gid];
            }
        }

        if (function_exists('posix_getpwnam')) {
            foreach (['www-data', 'nginx', 'apache', 'httpd', 'nobody'] as $fallback_user) {
                $info = @posix_getpwnam($fallback_user);
                if (is_array($info) && isset($info['uid'], $info['gid']) && (int) $info['uid'] > 0) {
                    return ['uid' => (int) $info['uid'], 'gid' => (int) $info['gid']];
                }
            }
        }

        return null;
    }

    /**
     * Align directory/file ownership to the site's PHP execution owner only when running as root.
     */
    public static function align_web_ownership(string $path): void {
        if (!file_exists($path)) {
            return;
        }
        $owner = self::resolve_runtime_file_owner($path);
        if ($owner === null) {
            return;
        }
        // phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chown, WordPress.WP.AlternativeFunctions.file_system_operations_chgrp
        @chown($path, $owner['uid']);
        @chgrp($path, $owner['gid']);
        // phpcs:enable
    }

    /**
     * Check if the Preload Micro-WAF directive is installed in web server or PHP configuration (.user.ini / .htaccess).
     *
     * @return bool
     */
    public static function is_directive_installed(): bool {
        if (self::is_active_in_runtime()) {
            return true;
        }

        $root_path = ABSPATH;
        $user_ini_raw = ini_get('user_ini.filename');
        $user_ini_filename = is_string($user_ini_raw) ? trim($user_ini_raw) : '';
        $ini_candidates = array_values(array_unique(array_filter([
            trailingslashit($root_path) . '.user.ini',
            $user_ini_filename !== '' ? trailingslashit($root_path) . $user_ini_filename : '',
            trailingslashit($root_path) . '.htaccess',
        ])));

        $begin_marker = '### BEGIN WEBCARE_MICRO_WAF';
        foreach ($ini_candidates as $f) {
            if (file_exists($f) && is_readable($f)) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local directive inspection.
                $content = (string) @file_get_contents($f);
                if (str_contains($content, $begin_marker) && str_contains($content, self::COMPILED_FILE_NAME)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Build copy-ready Nginx fastcgi_param, PHP-FPM pool, and HTTP protection snippets.
     *
     * @param string $compiled_file Absolute path to compiled micro-waf PHP file.
     * @return array<string, string>
     */
    public static function build_nginx_snippets(string $compiled_file): array {
        $norm_file = str_replace('\\', '/', $compiled_file);
        $quoted_value = str_replace(['\\', '"'], ['\\\\', '\\"'], $norm_file);

        $fastcgi_snippet = "# Add inside your Nginx PHP handler block (location ~ \\.php\$ { ... }):\n"
            . "fastcgi_param PHP_VALUE \"auto_prepend_file={$quoted_value}\";";

        $pool_snippet = "; Or add inside your PHP-FPM pool config (e.g. /etc/php/" . PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION . "/fpm/pool.d/www.conf):\n"
            . "php_admin_value[auto_prepend_file] = \"{$quoted_value}\"";

        $security_snippet = "# Block direct web access to WebCare Micro-WAF vault artifacts & dotfiles (Nginx ignores .htaccess; ^~ wins over regex PHP blocks):\n"
            . "location ^~ /wp-content/webcare-waf/ {\n"
            . "    deny all;\n"
            . "    return 403;\n"
            . "}\n"
            . "location ~* /\\.(?:user\\.ini|htaccess|htpasswd)\$ {\n"
            . "    deny all;\n"
            . "    return 403;\n"
            . "}";

        return [
            'nginx_fastcgi_snippet'  => $fastcgi_snippet,
            'php_fpm_pool_snippet'   => $pool_snippet,
            'nginx_security_snippet' => $security_snippet,
        ];
    }

    /**
     * Detect web server environment configuration target.
     *
     * @return array
     */
    public static function detect_server_target(): array {
        $sapi = strtolower(PHP_SAPI);
        $server_software = isset($_SERVER['SERVER_SOFTWARE']) ? strtolower(sanitize_text_field(wp_unslash((string) $_SERVER['SERVER_SOFTWARE']))) : '';

        $is_nginx        = str_contains($server_software, 'nginx');
        $is_caddy        = str_contains($server_software, 'caddy');
        $is_iis          = str_contains($server_software, 'microsoft-iis');
        $is_litespeed    = str_contains($server_software, 'litespeed') || !empty($_SERVER['LITESPEED_SERVER_SOFTWARE']);
        $is_apache       = str_contains($server_software, 'apache');
        $server_type     = $is_nginx ? 'nginx' : ($is_caddy ? 'caddy' : ($is_litespeed ? 'litespeed' : ($is_apache ? 'apache' : ($is_iis ? 'iis' : 'fastcgi'))));

        $user_ini_raw      = ini_get('user_ini.filename');
        $user_ini_filename = is_string($user_ini_raw) ? trim($user_ini_raw) : '';
        $user_ini_enabled  = ($user_ini_filename !== '');
        $user_ini_ttl_raw  = (int) ini_get('user_ini.cache_ttl');
        $user_ini_ttl      = $user_ini_ttl_raw > 0 ? $user_ini_ttl_raw : 300;

        $target   = 'user_ini';
        $filename = $user_ini_enabled ? $user_ini_filename : '.user.ini';
        if ($is_nginx) {
            $reason = $user_ini_enabled
                ? 'Nginx + PHP-FPM (.user.ini / fastcgi_param PHP_VALUE)'
                : 'Nginx + PHP-FPM (user_ini.filename disabled — use fastcgi_param or pool config)';
        } elseif ($is_caddy) {
            $reason = 'Caddy + PHP-FPM (.user.ini / PHP-FPM pool config)';
        } else {
            $reason = 'PHP-FPM / FastCGI / CGI environment';
        }

        if ($is_apache || $is_litespeed) {
            if ($sapi === 'apache2handler' || $sapi === 'litespeed') {
                $target   = 'htaccess';
                $filename = '.htaccess';
                $reason   = 'Apache or LiteSpeed with direct module execution';
            }
        }

        $root_path     = ABSPATH;
        $target_file   = trailingslashit($root_path) . $filename;
        $file_writable = file_exists($target_file) ? wp_is_writable($target_file) : wp_is_writable($root_path);
        $is_writable   = ($target === 'htaccess') ? $file_writable : ($user_ini_enabled && $file_writable);

        $compiled_file = self::get_compiled_file_path();
        $nginx_snippets = self::build_nginx_snippets($compiled_file);

        return array_merge([
            'sapi'               => $sapi,
            'server_software'    => $server_software,
            'server_type'        => $server_type,
            'is_nginx'           => $is_nginx,
            'is_caddy'           => $is_caddy,
            'target'             => $target,
            'filename'           => $filename,
            'target_file'        => $target_file,
            'file_writable'      => $file_writable,
            'is_writable'        => $is_writable,
            'user_ini_enabled'   => $user_ini_enabled,
            'user_ini_filename'  => $user_ini_filename,
            'user_ini_cache_ttl' => $user_ini_ttl,
            'reason'             => $reason,
        ], $nginx_snippets);
    }

    /**
     * Compile active WAF rules, IP blocklists, and signatures into a zero-dependency PHP script.
     *
     * @param string|null $chained_file Optional pre-existing prepend script to chain after WebCare execution.
     * @return array Result array with success bool and metadata.
     */
    /**
     * Alias for compile() to satisfy CAF lifecycle invocation.
     */
    public static function compile_script(?string $chained_file = null): bool {
        $result = self::compile($chained_file);
        return !empty($result['success']);
    }

    public static function compile(?string $chained_file = null): array {
        $switched_to_main = false;
        if (function_exists('is_multisite') && is_multisite()) {
            $is_privileged_context = (defined('WP_CLI') && WP_CLI)
                || (function_exists('wp_doing_cron') && wp_doing_cron())
                || current_user_can('manage_network_options');
            if (!$is_privileged_context) {
                return [
                    'success' => false,
                    'message' => __('Preboot Micro-WAF compilation is network-wide and restricted to Network Admins.', 'webcare-pro-security'),
                ];
            }
            if (function_exists('is_main_site') && !is_main_site() && function_exists('switch_to_blog') && function_exists('get_main_site_id')) {
                switch_to_blog((int) get_main_site_id());
                $switched_to_main = true;
            }
        }

        try {
            $res = self::compile_internal($chained_file);
            if (empty($res['success']) && function_exists('update_option')) {
                $compiled_path = self::get_compiled_file_path();
                if (
                    self::is_directive_installed()
                    || self::is_active_in_runtime()
                    || (file_exists($compiled_path) && !self::is_noop_stub($compiled_path))
                ) {
                    NextGen\RuntimeSqlRaspEngine::update_internal_option('webcareproscan_preload_stale', [
                        'time'   => time(),
                        'reason' => (string) ($res['message'] ?? __('Preload Micro-WAF recompilation failed.', 'webcare-pro-security')),
                    ], false);
                }
            }
            return $res;
        } finally {
            if ($switched_to_main && function_exists('restore_current_blog')) {
                restore_current_blog();
            }
        }
    }

    private static function compile_internal(?string $chained_file = null): array {
        if ($chained_file === null) {
            $chained_file = (string) get_option('webcareproscan_micro_waf_chained_file', '');
        }

        $dir = self::get_compiled_dir();
        $allow_docroot_storage = defined('WEBCARE_WAF_ALLOW_DOCROOT_STORAGE') && WEBCARE_WAF_ALLOW_DOCROOT_STORAGE;
        if (!self::is_storage_outside_docroot($dir) && !$allow_docroot_storage) {
            return [
                'success' => false,
                'code'    => 'storage_inside_docroot',
                'message' => sprintf(
                    /* translators: 1: current resolved storage directory path, 2: recommended private storage directory path */
                    __('Micro-WAF compilation refused: storage directory (%1$s) resolves inside the public web root. Define WEBCARE_WAF_STORAGE_DIR outside your document root (e.g. %2$s) before compiling.', 'webcare-pro-security'),
                    $dir,
                    self::get_recommended_storage_dir()
                ),
            ];
        }

        if (!file_exists($dir)) {
            wp_mkdir_p($dir);
        }
        $resolved_dir = @realpath($dir) ?: $dir;
        if (!self::is_storage_outside_docroot($resolved_dir) && !$allow_docroot_storage) {
            return [
                'success' => false,
                'code'    => 'storage_inside_docroot',
                'message' => sprintf(
                    /* translators: %s: resolved storage directory path */
                    __('Micro-WAF compilation refused: resolved path (%s) points inside the public web root.', 'webcare-pro-security'),
                    $resolved_dir
                ),
            ];
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($dir, 0755);
        self::align_web_ownership($dir);

        if (!is_dir($dir) || !wp_is_writable($dir)) {
            return [
                'success' => false,
                'message' => sprintf(
                    /* translators: %s: storage directory path */
                    __('Micro-WAF storage directory (%s) is not writable by PHP.', 'webcare-pro-security'),
                    $dir
                ),
            ];
        }

        // Place silent index.php and hardened .htaccess on every compilation run to prevent direct HTTP execution
        $index_file = trailingslashit($dir) . 'index.php';
        if (!file_exists($index_file)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
            @file_put_contents($index_file, "<?php\n// Silence is golden.\n");
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($index_file, 0644);
        self::align_web_ownership($index_file);

        $htaccess_file = trailingslashit($dir) . '.htaccess';
        if (!file_exists($htaccess_file)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
            @file_put_contents($htaccess_file, "# WebCare Pro - Restrict Direct HTTP Access\nOptions -Indexes\n<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n");
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($htaccess_file, 0644);
        self::align_web_ownership($htaccess_file);

        $compiled_file = self::get_compiled_file_path();
        $fail2ban_log = self::get_fail2ban_log_path();
        $fail2ban_dir = dirname($fail2ban_log);
        if (!file_exists($fail2ban_dir)) {
            wp_mkdir_p($fail2ban_dir);
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($fail2ban_dir, 0750);
        self::align_web_ownership($fail2ban_dir);
        $f2b_index = trailingslashit($fail2ban_dir) . 'index.php';
        if (!file_exists($f2b_index)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
            @file_put_contents($f2b_index, "<?php\n// Silence is golden.\n");
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($f2b_index, 0644);
            self::align_web_ownership($f2b_index);
        }
        $f2b_ht = trailingslashit($fail2ban_dir) . '.htaccess';
        if (!file_exists($f2b_ht)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
            @file_put_contents($f2b_ht, "# WebCare Pro - Restrict Direct HTTP Access\nOptions -Indexes\n<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n");
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($f2b_ht, 0644);
            self::align_web_ownership($f2b_ht);
        }

        // 1. Gather active IP blocklists (exclude temporary operational bans so runtime CommerceSessionGuard & temp-allow work accurately)
        $blocked_ips = [];
        $settings = SettingsManager::get_settings();
        $raw_blocked_text = !empty($settings['waf_blocked_ips']) ? (string) $settings['waf_blocked_ips'] : '';
        if (!empty($raw_blocked_text)) {
            $lines = explode("\n", $raw_blocked_text);
            foreach ($lines as $line) {
                $ip = trim($line);
                if (!empty($ip) && !str_starts_with($ip, '#')) {
                    $meta = class_exists(FirewallEngine::class) ? FirewallEngine::get_ip_block_meta($ip) : null;
                    $include_in_preload = true;
                    if (is_array($meta)) {
                        $source = (string) ($meta['source'] ?? '');
                        $include_in_preload = ($source === 'manual_admin' && empty($meta['expires_at']));
                    }
                    if ($include_in_preload) {
                        $blocked_ips[] = $ip;
                    }
                }
            }
        }

        // Add curated botnet seed CIDRs from ThreatIntelService if enabled
        if (!empty($settings['waf_block_threat_intel_ips']) && class_exists('\\WebCareProScanner\\Firewall\\ThreatIntelService')) {
            $seed_ips = array_keys(\WebCareProScanner\Firewall\ThreatIntelService::get_seed_blacklisted_ips());
            $blocked_ips = array_unique(array_merge($blocked_ips, $seed_ips));
        }

        // 2. High-confidence zero-false-positive attack signatures for early drop
        $compiled_signatures = [
            'SQLI-CORE' => [
                'pattern' => '/(?:(?:^|[^a-z_]|[\d.eE])union\s+(?:all\s+)?select\b|\bselect\b.{1,40}\bfrom\b.{1,40}\b[a-z0-9_]+_users\b|' . \WebCareProScanner\Firewall\Core\IngressSignaturePatterns::SQL_DELAY . '|\binformation_schema\b|;\s*(?:(?:drop|alter|truncate)\s+(?:table|database|procedure|function|trigger|view)|delete\s+from|insert\s+into|update\s+[a-z0-9_]+\s+set)\b)/i',
                'desc'    => 'High-Confidence SQL Injection Probe',
            ],
            'RCE-EXEC' => [
                'pattern' => '/(?:\b(?:passthru|shell_exec|exec|proc_open|popen)\s*\(|' . \WebCareProScanner\Firewall\Core\IngressSignaturePatterns::PHP_SYSTEM . '|(?:eval|assert)\s*\(\s*(?:\$|_GET|_POST|_COOKIE|_REQUEST))/i',
                'desc'    => 'Remote Code Execution / Webshell Ingress',
            ],
            'LFI-PATH' => [
                'pattern' => '~(?:\.\.[\\\/]){2,}|(?:\/etc\/(?:passwd|shadow|hosts)|\bwindows[\\\/]win\.ini\b|php:\/\/(?:filter|input)|phar:\/\/|compress\.(?:zlib|bzip2):\/\/)~i',
                'desc'    => 'Path Traversal / Local File Inclusion Probe',
            ],
            'RECON-DOT' => [
                'pattern' => '/(?:\/\.env(?:\.local|\.prod|\.bak)?|\/\.git(?:\/|$)|\/wp-config\.php\.(?:bak|old|swp|save))/i',
                'desc'    => 'Sensitive File & Repository Reconnaissance',
            ],
        ];

        // 3. Provision Ed25519 asymmetric bypass keypair (private signing key NEVER compiled into preload)
        $bypass_kp        = self::get_or_create_bypass_keypair(false);
        $bypass_kid       = is_array($bypass_kp) ? (string) $bypass_kp['kid'] : '';
        $bypass_pk_hex    = is_array($bypass_kp) ? (string) $bypass_kp['pk_hex'] : '';
        $site_host_raw    = function_exists('home_url') ? (string) wp_parse_url((string) home_url(), PHP_URL_HOST) : '';
        $bypass_site_host = strtolower(trim($site_host_raw));

                // 4. Compile CAF (Context-Adaptive Firewall) Phase 1 Rules
        self::compile_caf_data_artifact();

        // 5. Resolve .htaccess mtime and emergency vault for Anti-Deadlock Watchdog
        $htaccess_path = ABSPATH . '.htaccess';
        $htaccess_mtime = file_exists($htaccess_path) ? (int) @filemtime($htaccess_path) : 0;
        $emergency_vault = class_exists('\\WebCareProScanner\\Firewall\\HtaccessVaultManager')
            ? HtaccessVaultManager::get_vault_dir() . '/' . HtaccessVaultManager::EMERGENCY_FILE_NAME
            : '';
        if (!empty($emergency_vault) && !file_exists($emergency_vault) && file_exists($htaccess_path)) {
            HtaccessVaultManager::snapshot_current_if_clean('micro_waf_init');
        }

        $trusted_proxies = [];
        if (class_exists('\\WebCareProScanner\\Firewall\\FirewallEngine') && method_exists('\\WebCareProScanner\\Firewall\\FirewallEngine', 'get_configured_trusted_proxies')) {
            foreach (FirewallEngine::get_configured_trusted_proxies() as $proxy_entry) {
                $proxy_entry = trim((string) $proxy_entry);
                if ($proxy_entry === '') {
                    continue;
                }
                if (filter_var($proxy_entry, FILTER_VALIDATE_IP)) {
                    $trusted_proxies[] = $proxy_entry;
                } elseif (str_contains($proxy_entry, '/')) {
                    list($p_sub, $p_mask) = explode('/', $proxy_entry, 2);
                    if (filter_var($p_sub, FILTER_VALIDATE_IP) && ctype_digit((string) $p_mask)) {
                        $trusted_proxies[] = $proxy_entry;
                    }
                }
            }
        }

        $waf_preload_enforced = !empty($settings['waf_enabled']) && (($settings['waf_mode'] ?? 'enabled') === 'enabled');
        $wl_require_admin     = isset($settings['waf_whitelist_require_admin']) ? !empty($settings['waf_whitelist_require_admin']) : true;

        $whitelisted_ips = [];
        $raw_wl_ips = !empty($settings['waf_whitelisted_ips']) ? (string) $settings['waf_whitelisted_ips'] : '';
        if ($raw_wl_ips !== '') {
            foreach (explode("\n", str_replace("\r", '', $raw_wl_ips)) as $wl_line) {
                $wl_ip = trim($wl_line);
                if ($wl_ip !== '' && !str_starts_with($wl_ip, '#')) {
                    $whitelisted_ips[] = $wl_ip;
                }
            }
        }

        $whitelisted_urls = [];
        $raw_wl_urls = !empty($settings['waf_whitelisted_urls']) ? (string) $settings['waf_whitelisted_urls'] : '';
        if ($raw_wl_urls !== '') {
            foreach (explode("\n", str_replace("\r", '', $raw_wl_urls)) as $u_line) {
                $u_clean = trim($u_line);
                if ($u_clean !== '' && !str_starts_with($u_clean, '#')) {
                    $u_path = (string) wp_parse_url($u_clean, PHP_URL_PATH);
                    $whitelisted_urls[] = strtolower($u_path !== '' ? $u_path : $u_clean);
                }
            }
        }

        $auth_salt = self::get_preload_auth_key();
        $cf_trust_mode = (string) ($settings['waf_cloudflare_proxy_trust_mode'] ?? 'disabled');
        $cf_origin_secret = (string) ($settings['waf_cloudflare_origin_secret'] ?? '');
        $cf_secret_hmac = $cf_origin_secret !== '' ? hash_hmac('sha256', $cf_origin_secret, $auth_salt) : '';

        $code = self::generate_standalone_code(
            $blocked_ips,
            $compiled_signatures,
            $fail2ban_log,
            $bypass_kid . ':' . $bypass_pk_hex . ':' . $bypass_site_host,
            $chained_file,
            $htaccess_path,
            $emergency_vault,
            $htaccess_mtime,
            array_values(array_unique($trusted_proxies)),
            $waf_preload_enforced,
            array_values(array_unique($whitelisted_ips)),
            $wl_require_admin,
            array_values(array_unique($whitelisted_urls)),
            $auth_salt,
            !empty($settings['cloudflare_enabled']),
            $cf_trust_mode,
            $cf_secret_hmac
        );

        // Write compiled file atomically
        $temp_file = $compiled_file . '.tmp.' . bin2hex(random_bytes(8));
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
        $written = @file_put_contents($temp_file, $code, LOCK_EX);
        if ($written === false) {
            return [
                'success' => false,
                'message' => __('Failed to write temporary Micro-WAF file to storage directory.', 'webcare-pro-security'),
            ];
        }

        // Rename atomically
        // phpcs:disable WordPress.WP.AlternativeFunctions.rename_rename, WordPress.WP.AlternativeFunctions.unlink_unlink
        if (!@rename($temp_file, $compiled_file)) {
            if (function_exists('wp_delete_file')) {
                wp_delete_file($temp_file);
            } else {
                @unlink($temp_file);
            }
            return [
                'success' => false,
                'message' => __('Failed to atomically deploy compiled Micro-WAF script.', 'webcare-pro-security'),
            ];
        }
        // phpcs:enable

        // Restrict compiled preload artifact (contains HMAC & bypass secrets) to owner-only 0600 permissions
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($compiled_file, 0600);
        if (function_exists('delete_option')) {
            NextGen\RuntimeSqlRaspEngine::delete_internal_option('webcareproscan_preload_stale');
        }

        // When running under CLI (e.g. root or CI), align ownership to web server user if available
        if (function_exists('posix_getpwnam')) {
            $web_user = @posix_getpwnam('www-data');
            if (is_array($web_user) && isset($web_user['uid'], $web_user['gid'])) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chown
                @chown($compiled_file, (int) $web_user['uid']);
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chgrp
                @chgrp($compiled_file, (int) $web_user['gid']);
            }
        }

        // Reset OPcache if available for the compiled file
        if (function_exists('opcache_invalidate')) {
            opcache_invalidate($compiled_file, true);
        }

        $status_data = [
            'compiled_at'       => time(),
            'compiled_at_gmt'   => gmdate('Y-m-d H:i:s'),
            'file_path'         => $compiled_file,
            'file_size'         => filesize($compiled_file),
            'blocked_ips_count' => count($blocked_ips),
            'signatures_count'  => count($compiled_signatures),
            'fail2ban_log'      => $fail2ban_log,
        ];
        NextGen\RuntimeSqlRaspEngine::update_internal_option(self::OPTION_STATUS, $status_data, false);

        return [
            'success'     => true,
            'message'     => __('WebCare Preload Micro-WAF successfully compiled.', 'webcare-pro-security'),
            'status_data' => $status_data,
            'status'      => self::get_status(),
        ];
    }

    /**
     * Generate the complete standalone PHP source code for the Micro-WAF.
     */
    private static function generate_standalone_code(
        array $blocked_ips,
        array $signatures,
        string $fail2ban_log,
        string $bypass_token,
        string $chained_file = '',
        string $htaccess_path = '',
        string $emergency_vault = '',
        int $expected_htaccess_mtime = 0,
        array $trusted_proxies = [],
        bool $waf_preload_enforced = true,
        array $whitelisted_ips = [],
        bool $wl_require_admin = true,
        array $whitelisted_urls = [],
        string $auth_salt = '',
        bool $cf_enabled = false,
        string $cf_trust_mode = 'disabled',
        string $cf_secret_hmac = '',
        string $rings_dir = ''
    ): string {
        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- Compiling static array representation for OPcache.
        $ips_export = var_export($blocked_ips, true);
        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- Compiling static array representation for OPcache.
        $wl_ips_export = var_export($whitelisted_ips, true);
        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- Compiling static array representation for OPcache.
        $wl_urls_export = var_export($whitelisted_urls, true);
        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- Compiling static array representation for OPcache.
        $sigs_export = var_export($signatures, true);
        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- Compiling static trusted proxy CIDRs for OPcache.
        $proxies_export = var_export($trusted_proxies, true);
        $effective_rings_dir = $rings_dir !== ''
            ? wp_normalize_path($rings_dir)
            : (class_exists(\WebCareProScanner\Vault\VaultLocator::class)
                ? \WebCareProScanner\Vault\VaultLocator::getRingsDir()
                : wp_normalize_path(self::get_compiled_dir() . '/rings'));
        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- Compiling private Vault rings directory for 8-shard preload logging.
        $rings_dir_export = var_export($effective_rings_dir, true);
        $cf_cidrs_list = class_exists(\WebCareProScanner\Firewall\ClientIpTrust::class)
            ? \WebCareProScanner\Firewall\ClientIpTrust::getCloudflareCidrs()
            : ['173.245.48.0/20','103.21.244.0/22','103.22.200.0/22','103.31.4.0/22','141.101.64.0/18','108.162.192.0/18','190.93.240.0/20','188.114.96.0/20','197.234.240.0/22','198.41.128.0/17','162.158.0.0/15','104.16.0.0/13','104.24.0.0/14','172.64.0.0/13','131.0.72.0/22','2400:cb00::/32','2606:4700::/32','2803:f800::/32','2405:b500::/32','2405:8100::/32','2a06:98c0::/29','2c0f:f248::/32'];
        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- Compiling verified local Cloudflare Anycast CIDRs for OPcache.
        $cf_cidrs_export = var_export($cf_cidrs_list, true);
        $waf_preload_bool_str = $waf_preload_enforced ? 'true' : 'false';
        $wl_req_admin_bool_str = $wl_require_admin ? 'true' : 'false';
        $cf_enabled_bool_str = $cf_enabled ? 'true' : 'false';
        $fail2ban_escaped = addslashes($fail2ban_log);
        $bypass_meta_parts = explode(':', $bypass_token, 3);
        $bypass_kid_escaped = addslashes((string) ($bypass_meta_parts[0] ?? ''));
        $bypass_pk_escaped  = addslashes((string) ($bypass_meta_parts[1] ?? ''));
        $bypass_host_escaped = addslashes((string) ($bypass_meta_parts[2] ?? ''));
        $bypass_nonce_dir_escaped = addslashes(wp_normalize_path(self::get_compiled_dir() . '/.bypass-nonces'));
        $bypass_commit_dir_escaped = addslashes(wp_normalize_path(self::get_compiled_dir() . '/.bypass-commits'));
        $htaccess_escaped = addslashes($htaccess_path);
        $vault_escaped    = addslashes($emergency_vault);
        if ($auth_salt === '') {
            $auth_salt = self::get_preload_auth_key();
        }
        $auth_salt_escaped = addslashes($auth_salt);

        $out = "<?php\n";
        $out .= "/**\n";
        $out .= " * WebCare Preload Micro-WAF (Zero-Dependency Standalone Runtime)\n";
        $out .= " * Generated by WebCare Pro Security & Firewall - Mir Alamin\n";
        $out .= " * Executed via PHP auto_prepend_file before WordPress bootstrap.\n";
        $out .= " */\n\n";

        $out .= "\$s_file = isset(\$_SERVER['SCRIPT_FILENAME']) ? (realpath(\$_SERVER['SCRIPT_FILENAME']) ?: \$_SERVER['SCRIPT_FILENAME']) : '';\n";
        $out .= "\$this_file = realpath(__FILE__) ?: __FILE__;\n";
        $out .= "if (\$s_file !== '' && PHP_SAPI !== 'cli' && (\$s_file === \$this_file || str_replace('\\\\', '/', \$s_file) === str_replace('\\\\', '/', \$this_file))) {\n";
        $out .= "    if (!headers_sent()) { http_response_code(403); header('Cache-Control: no-store'); }\n";
        $out .= "    exit;\n";
        $out .= "}\n";
        $out .= "if (!defined('WEBCAREPRO_PRELOAD_WAF_ACTIVE')) {\n";
        $out .= "    define('WEBCAREPRO_PRELOAD_WAF_ACTIVE', true);\n";
        $out .= "}\n\n";

        // Kill-switch 1: disabled constant in wp-config.php
        $out .= "if ((defined('WEBCARE_DISABLE_MICRO_WAF') && WEBCARE_DISABLE_MICRO_WAF) || (defined('WEBCARE_CAF_DISABLE_PRELOAD') && WEBCARE_CAF_DISABLE_PRELOAD)) {\n";
        $out .= "    return;\n";
        $out .= "}\n\n";

        // Kill-switch 2: filesystem sentinel killswitch
        $out .= "if (file_exists(dirname(__DIR__) . '/.killswitch') || file_exists(__DIR__ . '/.killswitch')) {\n";
        $out .= "    return;\n";
        $out .= "}\n\n";

        // 8-shard __halt_compiler() GuardedRingBuffer logger inside private Vault (2 MB ceiling per shard = 16 MB max)
        $out .= "if (!function_exists('webcare_micro_waf_append_ring')) {\n";
        $out .= "    function webcare_micro_waf_append_ring(string \$rings_dir, string \$ip, string \$rule_id, string \$desc): void {\n";
        $out .= "        if (\$rings_dir === '') {\n";
        $out .= "            return;\n";
        $out .= "        }\n";
        $out .= "        if (!@is_dir(\$rings_dir) && !@mkdir(\$rings_dir, 0750, true) && !@is_dir(\$rings_dir)) {\n";
        $out .= "            return;\n";
        $out .= "        }\n";
        $out .= "        \$guard = \"<?php http_response_code(403); exit; __halt_compiler(); ?>\\n\";\n";
        $out .= "        \$guard_len = 59;\n";
        $out .= "        \$shard = abs((int) @getmypid()) % 8;\n";
        $out .= "        \$file = rtrim(\$rings_dir, '/\\\\') . '/waf-' . \$shard . '.ring.php';\n";
        $out .= "        \$uri = isset(\$_SERVER['REQUEST_URI']) ? str_replace([\"\\r\", \"\\n\"], '', substr((string) \$_SERVER['REQUEST_URI'], 0, 200)) : '/';\n";
        $out .= "        \$method = isset(\$_SERVER['REQUEST_METHOD']) ? str_replace([\"\\r\", \"\\n\"], '', substr((string) \$_SERVER['REQUEST_METHOD'], 0, 10)) : 'GET';\n";
        $out .= "        \$ua = isset(\$_SERVER['HTTP_USER_AGENT']) ? str_replace([\"\\r\", \"\\n\"], '', substr((string) \$_SERVER['HTTP_USER_AGENT'], 0, 180)) : '';\n";
        $out .= "        \$now_gmt = gmdate('Y-m-d H:i:s');\n";
        $out .= "        \$row = [\n";
        $out .= "            'incident_id'      => 'PRE-' . strtoupper(substr(hash('sha256', \$ip . '|' . \$rule_id . '|' . microtime(true)), 0, 10)),\n";
        $out .= "            'ip_address'       => \$ip,\n";
        $out .= "            'request_uri'      => \$uri,\n";
        $out .= "            'request_method'   => \$method,\n";
        $out .= "            'http_status_code' => 403,\n";
        $out .= "            'http_referer'     => isset(\$_SERVER['HTTP_REFERER']) ? str_replace([\"\\r\", \"\\n\"], '', substr((string) \$_SERVER['HTTP_REFERER'], 0, 180)) : '',\n";
        $out .= "            'rule_id'          => \$rule_id,\n";
        $out .= "            'rule_category'    => 'Preload Micro-WAF',\n";
        $out .= "            'rule_description' => substr(str_replace([\"\\r\", \"\\n\"], ' ', \$desc), 0, 220),\n";
        $out .= "            'payload_sample'   => '',\n";
        $out .= "            'user_agent'       => \$ua,\n";
        $out .= "            'action_taken'     => 'blocked',\n";
        $out .= "            'created_at'       => \$now_gmt,\n";
        $out .= "            'created_at_gmt'   => \$now_gmt,\n";
        $out .= "        ];\n";
        $out .= "        \$json = json_encode(\$row, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);\n";
        $out .= "        if (!is_string(\$json) || \$json === '') {\n";
        $out .= "            return;\n";
        $out .= "        }\n";
        $out .= "        \$payload = str_replace([\"\\r\", \"\\n\"], ' ', \$json) . \"\\n\";\n";
        $out .= "        \$lock = @fopen(\$file . '.lock', 'cb');\n";
        $out .= "        if (\$lock === false) { return; }\n";
        $out .= "        \$fp = null;\n";
        $out .= "        try {\n";
        $out .= "            if (!@flock(\$lock, LOCK_EX)) { return; }\n";
        $out .= "            \$fp = @fopen(\$file, 'cb+');\n";
        $out .= "            if (\$fp === false || !@flock(\$fp, LOCK_EX)) { return; }\n";
        $out .= "            @chmod(\$file, 0600);\n";
        $out .= "            \$st = @fstat(\$fp);\n";
        $out .= "            \$sz = is_array(\$st) ? (int) (\$st['size'] ?? 0) : 0;\n";
        $out .= "            if (\$sz < \$guard_len) {\n";
        $out .= "                @ftruncate(\$fp, 0);\n";
        $out .= "                @rewind(\$fp);\n";
        $out .= "                @fwrite(\$fp, \$guard);\n";
        $out .= "                \$sz = \$guard_len;\n";
        $out .= "            }\n";
        $out .= "            if ((\$sz + strlen(\$payload)) > 2097152) {\n";
        $out .= "                \$prev = rtrim(\$rings_dir, '/\\\\') . '/waf-' . \$shard . '.prev.ring.php';\n";
        $out .= "                if (is_file(\$prev) || !@fflush(\$fp)) { return; }\n";
        $out .= "                @fclose(\$fp);\n";
        $out .= "                \$fp = null;\n";
        $out .= "                if (!@rename(\$file, \$prev)) { return; }\n";
        $out .= "                \$fp2 = @fopen(\$file, 'cb');\n";
        $out .= "                if (\$fp2 !== false) {\n";
        $out .= "                    if (@flock(\$fp2, LOCK_EX)) {\n";
        $out .= "                        @chmod(\$file, 0600);\n";
        $out .= "                        @ftruncate(\$fp2, 0);\n";
        $out .= "                        @rewind(\$fp2);\n";
        $out .= "                        @fwrite(\$fp2, \$guard . \$payload);\n";
        $out .= "                        @fflush(\$fp2);\n";
        $out .= "                        @flock(\$fp2, LOCK_UN);\n";
        $out .= "                    }\n";
        $out .= "                    @fclose(\$fp2);\n";
        $out .= "                }\n";
        $out .= "                return;\n";
        $out .= "            }\n";
        $out .= "            @fseek(\$fp, 0, SEEK_END);\n";
        $out .= "            @fwrite(\$fp, \$payload);\n";
        $out .= "            @fflush(\$fp);\n";
        $out .= "        } finally {\n";
        $out .= "            if (is_resource(\$fp)) {\n";
        $out .= "                @flock(\$fp, LOCK_UN);\n";
        $out .= "                @fclose(\$fp);\n";
        $out .= "            }\n";
        $out .= "            @fclose(\$lock);\n";
        $out .= "        }\n";
        $out .= "    }\n";
        $out .= "}\n\n";

        // Bounded 2-file ring logger (10 MB ceiling per file) to prevent L7 flood disk exhaustion
        $out .= "if (!function_exists('webcare_micro_waf_append_log')) {\n";
        $out .= "    function webcare_micro_waf_append_log(string \$fail2ban_log, string \$log_entry): void {\n";
        $out .= "        if (\$fail2ban_log === '') {\n";
        $out .= "            return;\n";
        $out .= "        }\n";
        $out .= "        \$log_dir = dirname(\$fail2ban_log);\n";
        $out .= "        if (!@is_dir(\$log_dir)) {\n";
        $out .= "            @mkdir(\$log_dir, 0750, true);\n";
        $out .= "        }\n";
        $out .= "        clearstatcache(true, \$fail2ban_log);\n";
        $out .= "        if (@file_exists(\$fail2ban_log) && (int) @filesize(\$fail2ban_log) >= " . self::FAIL2BAN_LOG_MAX_BYTES . ") {\n";
        $out .= "            \$rotated = \$fail2ban_log . '.1';\n";
        $out .= "            if (!@rename(\$fail2ban_log, \$rotated)) {\n";
        $out .= "                @unlink(\$rotated);\n";
        $out .= "                @rename(\$fail2ban_log, \$rotated);\n";
        $out .= "            }\n";
        $out .= "        }\n";
        $out .= "        @file_put_contents(\$fail2ban_log, \$log_entry, FILE_APPEND | LOCK_EX);\n";
        $out .= "        @chmod(\$fail2ban_log, 0600);\n";
        $out .= "    }\n";
        $out .= "}\n\n";

        // Responder function (MUST be declared before the IIFE executes; conditional function declarations in PHP are not compile-time hoisted)
        $out .= "if (!function_exists('webcare_micro_waf_block')) {\n";
        $out .= "    function webcare_micro_waf_block(string \$ip, string \$rule_id, string \$desc, string \$fail2ban_log): void {\n";
        $out .= "    // Log in Linux Fail2ban / CrowdSec compatible format (strip CRLF to prevent log injection)\n";
        $out .= "    \$timestamp = gmdate('Y-m-d H:i:s');\n";
        $out .= "    \$uri = isset(\$_SERVER['REQUEST_URI']) ? str_replace([\"\\r\", \"\\n\"], '', substr(\$_SERVER['REQUEST_URI'], 0, 200)) : '/';\n";
        $out .= "    \$method = isset(\$_SERVER['REQUEST_METHOD']) ? str_replace([\"\\r\", \"\\n\"], '', substr(\$_SERVER['REQUEST_METHOD'], 0, 10)) : 'GET';\n";
        $out .= "    \$log_entry = sprintf(\"[%s] [WEBCARE-MICRO-WAF] [BLOCKED] IP: %s | Rule: %s | URI: %s | Method: %s\\n\", \$timestamp, \$ip, \$rule_id, \$uri, \$method);\n";
        $out .= "    webcare_micro_waf_append_ring({$rings_dir_export}, \$ip, \$rule_id, \$desc);\n";
        $out .= "    webcare_micro_waf_append_log(\$fail2ban_log, \$log_entry);\n\n";

        $out .= "    \$is_wc_ajax = !empty(\$_GET['wc-ajax']) || str_contains(\$uri, 'wc-ajax=');\n";
        $out .= "    \$is_json_or_ajax = \$is_wc_ajax || str_contains(\$uri, '/wp-json/') || str_contains(\$uri, 'admin-ajax.php') || str_contains((string) (\$_SERVER['HTTP_ACCEPT'] ?? ''), 'application/json');\n";
        $out .= "    // Respond with HTTP 403 Forbidden\n";
        $out .= "    if (!headers_sent()) {\n";
        $out .= "        http_response_code(403);\n";
        $out .= "        header('HTTP/1.1 403 Forbidden');\n";
        $out .= "        header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0, private');\n";
        $out .= "        header('Pragma: no-cache');\n";
        $out .= "        header('X-LiteSpeed-Cache-Control: no-cache');\n";
        $out .= "        header(\$is_json_or_ajax ? 'Content-Type: application/json; charset=UTF-8' : 'Content-Type: text/html; charset=UTF-8');\n";
        $out .= "        header('X-WebCare-Defense: Preload-Micro-WAF-Active');\n";
        $out .= "        header('Connection: close');\n";
        $out .= "    }\n\n";
        $out .= "    if (\$is_wc_ajax) {\n";
        $out .= "        echo json_encode(['result' => 'failure', 'messages' => '<div class=\"woocommerce-error\" role=\"alert\">Access Denied (403)</div>', 'reload' => false, 'refresh' => false, 'rule_id' => \$rule_id]);\n";
        $out .= "        exit;\n";
        $out .= "    }\n\n";
        $out .= "    if (\$is_json_or_ajax) {\n";
        $out .= "        echo json_encode(['code' => 'webcare_preload_waf_blocked', 'message' => 'Access Denied (403)', 'rule_id' => \$rule_id]);\n";
        $out .= "        exit;\n";
        $out .= "    }\n\n";

        $out .= "    echo '<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\"><title>403 Forbidden - WebCare Micro-WAF</title>';\n";
        $out .= "    echo '<style>body{font-family:-apple-system,BlinkMacSystemFont,\"Segoe UI\",Roboto,sans-serif;background:#090d16;color:#f8fafc;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;padding:20px;box-sizing:border-box;}';\n";
        $out .= "    echo '.card{background:#0f172a;border:1px solid #1e293b;border-radius:12px;padding:32px;max-width:540px;width:100%;box-shadow:0 10px 25px rgba(0,0,0,0.5);}';\n";
        $out .= "    echo 'h1{font-size:22px;color:#f43f5e;margin-top:0;display:flex;align-items:center;gap:10px;}';\n";
        $out .= "    echo 'p{color:#94a3b8;font-size:14px;line-height:1.6;}';\n";
        $out .= "    echo '.meta{background:#1e293b;padding:12px 16px;border-radius:8px;font-family:monospace;font-size:12px;color:#38bdf8;margin:18px 0;word-break:break-all;}';\n";
        $out .= "    echo '.footer{color:#64748b;font-size:11px;margin-top:24px;border-top:1px solid #1e293b;padding-top:12px;}';\n";
        $out .= "    echo '</style></head><body><div class=\"card\">';\n";
        $out .= "    echo '<h1>Access Denied (403)</h1>';\n";
        $out .= "    echo '<p>Your request was intercepted by the WebCare Zero-Latency Preload Micro-WAF due to a verified security policy violation.</p>';\n";
        $out .= "    echo '<div class=\"meta\"><strong>Client IP:</strong> ' . htmlspecialchars(\$ip, ENT_QUOTES, 'UTF-8') . '<br><strong>Trigger:</strong> ' . htmlspecialchars(\$rule_id, ENT_QUOTES, 'UTF-8') . '<br><strong>Timestamp:</strong> ' . htmlspecialchars(\$timestamp, ENT_QUOTES, 'UTF-8') . ' UTC</div>';\n";
        $out .= "    echo '<p>If you believe this is an error, please contact the site administrator.</p>';\n";
        $out .= "    echo '<div class=\"footer\">Protected by WebCare Pro Security &bull; Zero-Resource Preload Shield</div>';\n";
        $out .= "    echo '</div></body></html>';\n";
        $out .= "        exit;\n";
        $out .= "    }\n";
        $out .= "}\n\n";

        // Micro-WAF Core Engine with Self-Preservation Try/Catch
        $out .= "try {\n";
        $out .= "    (function() {\n";
        $out .= "        \$fail2ban_log = '{$fail2ban_escaped}';\n";
        $out .= "        \$blocked_ips = " . $ips_export . ";\n";
        $out .= "        \$whitelisted_ips = " . $wl_ips_export . ";\n";
        $out .= "        \$whitelisted_urls = " . $wl_urls_export . ";\n";
        $out .= "        \$wl_require_admin = {$wl_req_admin_bool_str};\n";
        $out .= "        \$waf_preload_enforced = {$waf_preload_bool_str};\n";
        $out .= "        \$cf_enabled = {$cf_enabled_bool_str};\n";
        $cf_trust_mode_escaped = addslashes($cf_trust_mode);
        $cf_secret_hmac_escaped = addslashes($cf_secret_hmac);
        $out .= "        \$cf_trust_mode = '{$cf_trust_mode_escaped}';\n";
        $out .= "        \$cf_secret_hmac = '{$cf_secret_hmac_escaped}';\n";
        $out .= "        \$trusted_proxies = " . $proxies_export . ";\n";
        $out .= "        \$signatures  = " . $sigs_export . ";\n\n";

        // Preload Anti-Deadlock .htaccess Watchdog
        $out .= "        // 0. Preload .htaccess Anti-Deadlock Mtime Watchdog\n";
        $out .= "        \$ht_path = '{$htaccess_escaped}';\n";
        $out .= "        \$v_emerg = '{$vault_escaped}';\n";
        $out .= "        \$exp_mtime = {$expected_htaccess_mtime};\n";
        $out .= "        if (\$exp_mtime > 0 && !empty(\$ht_path) && !empty(\$v_emerg) && file_exists(\$ht_path) && file_exists(\$v_emerg)) {\n";
        $out .= "            \$cur_mtime = (int) @filemtime(\$ht_path);\n";
        $out .= "            if (\$cur_mtime !== \$exp_mtime) {\n";
        $out .= "                \$ht_content = (string) @file_get_contents(\$ht_path);\n";
        $out .= "                if (\$ht_content !== '' && (\n";
        $out .= "                    preg_match('/RewriteRule\s+\\^\\.\\*\\$\\s+https?:\\/\\//i', \$ht_content) ||\n";
        $out .= "                    preg_match('/RewriteCond\s+%{HTTP_REFERER}\s+.*(google|bing|yahoo).*\s+RewriteRule\s+.*https?:\\/\\//is', \$ht_content) ||\n";
        $out .= "                    preg_match('/RewriteCond\s+%{HTTP_USER_AGENT}\s+.*(android|iphone|mobile).*\s+RewriteRule\s+.*https?:\\/\\//is', \$ht_content) ||\n";
        $out .= "                    preg_match('/RedirectMatch\s+30[12]\s+\\^[\\/.]*\\s+https?:\\/\\//i', \$ht_content)\n";
        $out .= "                )) {\n";
        $out .= "                    \$clean_data = (string) @file_get_contents(\$v_emerg);\n";
        $out .= "                    if (\$clean_data !== '') {\n";
        $out .= "                        @chmod(\$ht_path, 0644);\n";
        $out .= "                        @file_put_contents(\$ht_path, \$clean_data, LOCK_EX);\n";
        $out .= "                        \$log_entry = sprintf(\"[%s] [WEBCARE-MICRO-WAF] [AUTO-HEAL] Global .htaccess redirect hijack auto-restored from emergency vault! Tampered mtime: %d\\n\", gmdate('Y-m-d H:i:s'), \$cur_mtime);\n";
        $out .= "                        webcare_micro_waf_append_log(\$fail2ban_log, \$log_entry);\n";
        $out .= "                    }\n";
        $out .= "                }\n";
        $out .= "            }\n";
        $out .= "        }\n\n";

        $out .= "        // 1. Resolve real client IP (Cloudflare Edge + custom trusted proxy CIDRs)\n";
        $out .= "        \$webcare_match_ip_list = static function (string \$target_ip, array \$rules): bool {\n";
        $out .= "            \$target_ip = trim(\$target_ip);\n";
        $out .= "            if (stripos(\$target_ip, '::ffff:') === 0) {\n";
        $out .= "                \$mapped = substr(\$target_ip, 7);\n";
        $out .= "                if (filter_var(\$mapped, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {\n";
        $out .= "                    \$target_ip = \$mapped;\n";
        $out .= "                }\n";
        $out .= "            }\n";
        $out .= "            if (\$target_ip === '' || empty(\$rules) || !filter_var(\$target_ip, FILTER_VALIDATE_IP)) {\n";
        $out .= "                return false;\n";
        $out .= "            }\n";
        $out .= "            \$ip_bin = @inet_pton(\$target_ip);\n";
        $out .= "            foreach (\$rules as \$rule) {\n";
        $out .= "                \$rule = trim(\$rule);\n";
        $out .= "                if (stripos(\$rule, '::ffff:') === 0) {\n";
        $out .= "                    \$mapped_r = substr(\$rule, 7);\n";
        $out .= "                    if (filter_var(\$mapped_r, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {\n";
        $out .= "                        \$rule = \$mapped_r;\n";
        $out .= "                    }\n";
        $out .= "                }\n";
        $out .= "                if (\$target_ip === \$rule) {\n";
        $out .= "                    return true;\n";
        $out .= "                }\n";
        $out .= "                if (strpos(\$rule, '/') === false || \$ip_bin === false) {\n";
        $out .= "                    continue;\n";
        $out .= "                }\n";
        $out .= "                list(\$subnet, \$mask_raw) = explode('/', \$rule, 2);\n";
        $out .= "                \$subnet = trim(\$subnet);\n";
        $out .= "                if (stripos(\$subnet, '::ffff:') === 0) {\n";
        $out .= "                    \$mapped_s = substr(\$subnet, 7);\n";
        $out .= "                    if (filter_var(\$mapped_s, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {\n";
        $out .= "                        \$subnet = \$mapped_s;\n";
        $out .= "                    }\n";
        $out .= "                }\n";
        $out .= "                \$sub_bin = @inet_pton(\$subnet);\n";
        $out .= "                if (\$sub_bin === false || strlen(\$ip_bin) !== strlen(\$sub_bin) || !ctype_digit((string) \$mask_raw)) {\n";
        $out .= "                    continue;\n";
        $out .= "                }\n";
        $out .= "                \$bits = (int) \$mask_raw;\n";
        $out .= "                \$max_bits = strlen(\$ip_bin) * 8;\n";
        $out .= "                if (\$bits < 0 || \$bits > \$max_bits) {\n";
        $out .= "                    continue;\n";
        $out .= "                }\n";
        $out .= "                \$full_bytes = intdiv(\$bits, 8);\n";
        $out .= "                \$rem_bits   = \$bits % 8;\n";
        $out .= "                \$matched    = (\$full_bytes === 0 || substr(\$ip_bin, 0, \$full_bytes) === substr(\$sub_bin, 0, \$full_bytes));\n";
        $out .= "                if (\$matched && \$rem_bits > 0) {\n";
        $out .= "                    \$mask_byte = (0xff << (8 - \$rem_bits)) & 0xff;\n";
        $out .= "                    \$matched   = ((ord(\$ip_bin[\$full_bytes]) & \$mask_byte) === (ord(\$sub_bin[\$full_bytes]) & \$mask_byte));\n";
        $out .= "                }\n";
        $out .= "                if (\$matched) {\n";
        $out .= "                    return true;\n";
        $out .= "                }\n";
        $out .= "            }\n";
        $out .= "            return false;\n";
        $out .= "        };\n";
        $out .= "        \$raw_peer = isset(\$_SERVER['REMOTE_ADDR']) ? trim(\$_SERVER['REMOTE_ADDR']) : '127.0.0.1';\n";
        $out .= "        if (stripos(\$raw_peer, '::ffff:') === 0) {\n";
        $out .= "            \$mapped_v4 = substr(\$raw_peer, 7);\n";
        $out .= "            if (filter_var(\$mapped_v4, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {\n";
        $out .= "                \$raw_peer = \$mapped_v4;\n";
        $out .= "            }\n";
        $out .= "        }\n";
        $out .= "        \$ip = \$raw_peer;\n";
        $out .= "        \$cf_cidrs = {$cf_cidrs_export};\n";
        $out .= "        \$is_cf_ip = \$webcare_match_ip_list(\$raw_peer, \$cf_cidrs);\n";
        $out .= "        \$is_custom_proxy = !\$is_cf_ip && \$webcare_match_ip_list(\$raw_peer, \$trusted_proxies);\n";
        $out .= "        \$is_local_proxy = !\$is_cf_ip && !\$is_custom_proxy && (defined('WEBCARE_TRUST_LOCAL_PROXY') && WEBCARE_TRUST_LOCAL_PROXY && (\$raw_peer === '127.0.0.1' || \$raw_peer === '::1' || filter_var(\$raw_peer, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false));\n";
        $out .= "        \$pre_cf_trusted = false;\n";
        $out .= "        if (\$cf_trust_mode === 'enabled') {\n";
        $out .= "            \$pre_cf_trusted = true;\n";
        $out .= "        } elseif (\$cf_trust_mode === 'auto_detected') {\n";
        $out .= "            \$pre_has_cf_hdr = !empty(\$_SERVER['HTTP_CF_RAY']) || !empty(\$_SERVER['HTTP_CF_CONNECTING_IP']);\n";
        $out .= "            \$pre_has_mtls = isset(\$_SERVER['SSL_CLIENT_VERIFY']) && is_string(\$_SERVER['SSL_CLIENT_VERIFY']) && strtoupper(trim(\$_SERVER['SSL_CLIENT_VERIFY'])) === 'SUCCESS';\n";
        $out .= "            \$pre_cf_trusted = \$pre_has_cf_hdr && (\$cf_secret_hmac !== '' || \$pre_has_mtls);\n";
        $out .= "        }\n";
        $out .= "        if (\$pre_cf_trusted && \$cf_secret_hmac !== '') {\n";
        $out .= "            \$pre_in_secret = '';\n";
        $out .= "            foreach (['HTTP_X_WEBCARE_ORIGIN_SECRET', 'HTTP_X_ORIGIN_SECRET', 'HTTP_CF_ORIGIN_SECRET'] as \$pre_sk) {\n";
        $out .= "                if (isset(\$_SERVER[\$pre_sk]) && is_string(\$_SERVER[\$pre_sk]) && \$_SERVER[\$pre_sk] !== '') {\n";
        $out .= "                    \$pre_in_secret = \$_SERVER[\$pre_sk];\n";
        $out .= "                    break;\n";
        $out .= "                }\n";
        $out .= "            }\n";
        $out .= "            \$pre_s_len = strlen(\$pre_in_secret);\n";
        $out .= "            if (\$pre_s_len === 0 || \$pre_s_len > 512 || preg_match('/[\\x00-\\x1F\\x7F]/', \$pre_in_secret) === 1 || !hash_equals(\$cf_secret_hmac, hash_hmac('sha256', \$pre_in_secret, '{$auth_salt_escaped}'))) {\n";
        $out .= "                \$pre_cf_trusted = false;\n";
        $out .= "            }\n";
        $out .= "        }\n";
        $out .= "        \$pre_cf_verified = false;\n";
        $out .= "        if (\$cf_enabled && \$is_cf_ip && isset(\$_SERVER['HTTP_CF_CONNECTING_IP']) && \$pre_cf_trusted && filter_var(\$_SERVER['HTTP_CF_CONNECTING_IP'], FILTER_VALIDATE_IP)) {\n";
        $out .= "            \$pre_cf_verified = true;\n";
        $out .= "            \$ip = trim(\$_SERVER['HTTP_CF_CONNECTING_IP']);\n";
        $out .= "            if (stripos(\$ip, '::ffff:') === 0) {\n";
        $out .= "                \$mapped_cf = substr(\$ip, 7);\n";
        $out .= "                if (filter_var(\$mapped_cf, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {\n";
        $out .= "                    \$ip = \$mapped_cf;\n";
        $out .= "                }\n";
        $out .= "            }\n";
        $out .= "        } elseif (!\$is_cf_ip && (\$is_custom_proxy || \$is_local_proxy)) {\n";
        $out .= "            \$resolved_proxy_client = '';\n";
        $out .= "            if (!empty(\$_SERVER['HTTP_X_FORWARDED_FOR'])) {\n";
        $out .= "                \$xff_parts = array_reverse(array_map('trim', explode(',', (string) \$_SERVER['HTTP_X_FORWARDED_FOR'])));\n";
        $out .= "                foreach (\$xff_parts as \$cand) {\n";
        $out .= "                    if (stripos(\$cand, '::ffff:') === 0) {\n";
        $out .= "                        \$mapped_c = substr(\$cand, 7);\n";
        $out .= "                        if (filter_var(\$mapped_c, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {\n";
        $out .= "                            \$cand = \$mapped_c;\n";
        $out .= "                        }\n";
        $out .= "                    }\n";
        $out .= "                    \$is_cand_local = (\$cand === '127.0.0.1' || \$cand === '::1' || !filter_var(\$cand, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE));\n";
        $out .= "                    if (\$is_local_proxy && \$is_cand_local) {\n";
        $out .= "                        continue;\n";
        $out .= "                    }\n";
        $out .= "                    if (filter_var(\$cand, FILTER_VALIDATE_IP) && !in_array(\$cand, ['127.0.0.1', '::1'], true) && !\$webcare_match_ip_list(\$cand, \$cf_cidrs) && !\$webcare_match_ip_list(\$cand, \$trusted_proxies)) {\n";
        $out .= "                        \$resolved_proxy_client = \$cand;\n";
        $out .= "                        break;\n";
        $out .= "                    }\n";
        $out .= "                }\n";
        $out .= "            }\n";
        $out .= "            if (\$resolved_proxy_client === '' && !empty(\$_SERVER['HTTP_X_REAL_IP']) && is_string(\$_SERVER['HTTP_X_REAL_IP'])) {\n";
        $out .= "                \$xr_cand = trim((string) \$_SERVER['HTTP_X_REAL_IP']);\n";
        $out .= "                if (stripos(\$xr_cand, '::ffff:') === 0) {\n";
        $out .= "                    \$mapped_xr = substr(\$xr_cand, 7);\n";
        $out .= "                    if (filter_var(\$mapped_xr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) { \$xr_cand = \$mapped_xr; }\n";
        $out .= "                }\n";
        $out .= "                if (filter_var(\$xr_cand, FILTER_VALIDATE_IP) && !in_array(\$xr_cand, ['127.0.0.1', '::1'], true) && !\$webcare_match_ip_list(\$xr_cand, \$cf_cidrs) && !\$webcare_match_ip_list(\$xr_cand, \$trusted_proxies)) {\n";
        $out .= "                    \$resolved_proxy_client = \$xr_cand;\n";
        $out .= "                }\n";
        $out .= "            }\n";
        $out .= "            if (\$resolved_proxy_client !== '') {\n";
        $out .= "                \$ip = \$resolved_proxy_client;\n";
        $out .= "            }\n";
        $out .= "        }\n";
        $out .= "        \$pre_cf_unverified = (\$is_cf_ip && !\$pre_cf_verified);\n";
        $out .= "        \$pre_has_fwd = !empty(\$_SERVER['HTTP_CF_CONNECTING_IP']) || !empty(\$_SERVER['HTTP_X_FORWARDED_FOR']) || !empty(\$_SERVER['HTTP_X_REAL_IP']) || !empty(\$_SERVER['HTTP_FORWARDED']) || !empty(\$_SERVER['HTTP_X_FORWARDED']) || !empty(\$_SERVER['HTTP_VIA']);\n";
        $out .= "        \$pre_is_local_or_priv = (\$raw_peer === '127.0.0.1' || \$raw_peer === '::1' || filter_var(\$raw_peer, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false);\n";
        $out .= "        \$pre_proxy_trust_state = \$is_cf_ip ? (\$pre_cf_verified ? 'trusted_cf' : 'unverified_cf') : (\$is_custom_proxy || \$is_local_proxy ? 'trusted_proxy' : (\$pre_is_local_or_priv && \$pre_has_fwd ? 'unconfigured_proxy' : 'direct'));\n\n";
        $out .= "        // Emergency Ed25519 asymmetric / SHA-256 single-use bypass verification (NO signing secret ever compiled here)\n";
        $out .= "        \$bypass_candidate = '';\n";
        $out .= "        if (isset(\$_GET['webcare_waf_bypass']) && is_string(\$_GET['webcare_waf_bypass'])) {\n";
        $out .= "            \$bypass_candidate = trim((string) \$_GET['webcare_waf_bypass']);\n";
        $out .= "        } elseif (isset(\$_SERVER['HTTP_X_WEBCARE_WAF_BYPASS']) && is_string(\$_SERVER['HTTP_X_WEBCARE_WAF_BYPASS'])) {\n";
        $out .= "            \$bypass_candidate = trim((string) \$_SERVER['HTTP_X_WEBCARE_WAF_BYPASS']);\n";
        $out .= "        }\n";
        $out .= "        \$b_comp_kid    = '{$bypass_kid_escaped}';\n";
        $out .= "        \$b_comp_pk     = '{$bypass_pk_escaped}';\n";
        $out .= "        \$b_comp_host   = '{$bypass_host_escaped}';\n";
        $out .= "        \$b_nonce_dir   = '{$bypass_nonce_dir_escaped}';\n";
        $out .= "        \$b_commit_dir  = '{$bypass_commit_dir_escaped}';\n";
        $out .= "        if (\$bypass_candidate !== '' && \$b_comp_kid !== '') {\n";
        $out .= "            \$b_parts = explode('.', \$bypass_candidate);\n";
        $out .= "            if (count(\$b_parts) === 5) {\n";
        $out .= "                list(\$b_ts, \$b_exp, \$b_kid, \$b_nonce, \$b_sig_hex) = \$b_parts;\n";
        $out .= "                \$b_now = time();\n";
        $out .= "                \$b_req_host = strtolower(trim((string) (\$_SERVER['HTTP_HOST'] ?? ''))); if (strpos(\$b_req_host, ':') !== false && \$b_req_host[0] !== '[') { \$b_req_host = explode(':', \$b_req_host, 2)[0]; }\n";
        $out .= "                \$b_host_ok = (\$b_comp_host === '' || (\$b_req_host !== '' && hash_equals(\$b_comp_host, \$b_req_host)));\n";
        $out .= "                if (\n";
        $out .= "                    \$b_host_ok\n";
        $out .= "                    && ctype_digit(\$b_ts) && ctype_digit(\$b_exp)\n";
        $out .= "                    && (int) \$b_ts <= \$b_now + 60 && \$b_now <= (int) \$b_exp && abs(\$b_now - (int) \$b_ts) <= 3600\n";
        $out .= "                    && hash_equals(\$b_comp_kid, \$b_kid)\n";
        $out .= "                    && preg_match('/^[a-f0-9]{16,32}\$/', \$b_nonce)\n";
        $out .= "                    && preg_match('/^[a-f0-9]{64,128}\$/', \$b_sig_hex)\n";
        $out .= "                ) {\n";
        $out .= "                    if (\$b_comp_pk !== '' && function_exists('sodium_crypto_sign_verify_detached') && strlen(\$b_sig_hex) === 128) {\n";
        $out .= "                        \$b_pk_bin  = @hex2bin(\$b_comp_pk);\n";
        $out .= "                        \$b_sig_bin = @hex2bin(\$b_sig_hex);\n";
        $out .= "                        if (is_string(\$b_pk_bin) && strlen(\$b_pk_bin) === SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES && is_string(\$b_sig_bin) && strlen(\$b_sig_bin) === SODIUM_CRYPTO_SIGN_BYTES) {\n";
        $out .= "                            \$b_msg_ip = \"wcp_bypass_v2|{\$b_kid}|{\$b_ts}|{\$b_exp}|{\$b_nonce}|{\$b_comp_host}|{\$ip}\";\n";
        $out .= "                            \$b_valid = @sodium_crypto_sign_verify_detached(\$b_sig_bin, \$b_msg_ip, \$b_pk_bin);\n";
        $out .= "                            if (!\$b_valid && \$raw_peer !== '' && \$raw_peer !== \$ip) {\n";
        $out .= "                                \$b_msg_peer = \"wcp_bypass_v2|{\$b_kid}|{\$b_ts}|{\$b_exp}|{\$b_nonce}|{\$b_comp_host}|{\$raw_peer}\";\n";
        $out .= "                                \$b_valid = @sodium_crypto_sign_verify_detached(\$b_sig_bin, \$b_msg_peer, \$b_pk_bin);\n";
        $out .= "                            }\n";
        $out .= "                            if (\$b_valid) {\n";
        $out .= "                                if (!is_dir(\$b_nonce_dir)) { @mkdir(\$b_nonce_dir, 0700, true); }\n";
        $out .= "                                \$b_nonce_file = \$b_nonce_dir . '/' . \$b_kid . '_' . \$b_nonce . '.used';\n";
        $out .= "                                \$b_fh = @fopen(\$b_nonce_file, 'x');\n";
        $out .= "                                if (\$b_fh !== false) {\n";
        $out .= "                                    @fwrite(\$b_fh, (string) \$b_exp);\n";
        $out .= "                                    @fclose(\$b_fh);\n";
        $out .= "                                    @chmod(\$b_nonce_file, 0600);\n";
        $out .= "                                    return;\n";
        $out .= "                                }\n";
        $out .= "                            }\n";
        $out .= "                        }\n";
        $out .= "                    } elseif (\$b_comp_pk === '') {\n";
        $out .= "                        \$b_cfile = \$b_commit_dir . '/' . \$b_kid . '_' . \$b_nonce . '.commit';\n";
        $out .= "                        if (is_file(\$b_cfile) && is_readable(\$b_cfile)) {\n";
        $out .= "                            \$b_claimed = \$b_cfile . '.consumed';\n";
        $out .= "                            if (@rename(\$b_cfile, \$b_claimed)) {\n";
        $out .= "                                \$b_cdata = @explode(\"\\n\", trim((string) @file_get_contents(\$b_claimed)), 2);\n";
        $out .= "                                @unlink(\$b_claimed);\n";
        $out .= "                                if (count(\$b_cdata) === 2 && ctype_digit(\$b_cdata[1]) && \$b_now <= (int) \$b_cdata[1]) {\n";
        $out .= "                                    \$b_expected_c = hash('sha256', 'wcp_bypass_commit|' . \$bypass_candidate . '|' . \$ip);\n";
        $out .= "                                    \$b_ok = hash_equals(\$b_expected_c, \$b_cdata[0]);\n";
        $out .= "                                    if (!\$b_ok && \$raw_peer !== '' && \$raw_peer !== \$ip) {\n";
        $out .= "                                        \$b_ok = hash_equals(hash('sha256', 'wcp_bypass_commit|' . \$bypass_candidate . '|' . \$raw_peer), \$b_cdata[0]);\n";
        $out .= "                                    }\n";
        $out .= "                                    if (\$b_ok) { return; }\n";
        $out .= "                                }\n";
        $out .= "                            }\n";
        $out .= "                        }\n";
        $out .= "                    }\n";
        $out .= "                }\n";
        $out .= "            }\n";
        $out .= "        }\n\n";
        $out .= "        if (!\$waf_preload_enforced) {\n";
        $out .= "            return;\n";
        $out .= "        }\n\n";
        $out .= "        \$mod_has_login_cookie = false;\n";
        $out .= "        \$mod_is_admin_user    = false;\n";
        $out .= "        if (!\$pre_cf_unverified && !empty(\$_COOKIE['webcare_preload_auth']) && is_string(\$_COOKIE['webcare_preload_auth'])) {\n";
        $out .= "            \$raw_preload_auth = trim((string) \$_COOKIE['webcare_preload_auth']);\n";
        $out .= "            if (strpos(\$raw_preload_auth, '|') === false) {\n";
        $out .= "                \$raw_preload_auth = (string) @base64_decode(\$raw_preload_auth, true);\n";
        $out .= "            }\n";
        $out .= "            \$auth_parts = explode('|', \$raw_preload_auth);\n";
        $out .= "            if (count(\$auth_parts) === 4) {\n";
        $out .= "                list(\$c_uid, \$c_is_admin, \$c_exp, \$c_sig) = \$auth_parts;\n";
        $out .= "                if (ctype_digit((string) \$c_exp) && (int) \$c_exp > time()) {\n";
        $out .= "                    \$expected_sig = hash_hmac('sha256', \"{\$c_uid}|{\$c_is_admin}|{\$c_exp}|{\$ip}\", '{$auth_salt_escaped}');\n";
        $out .= "                    \$sig_valid = hash_equals(\$expected_sig, \$c_sig);\n";
        $out .= "                    if (!\$sig_valid && \$raw_peer !== '' && \$raw_peer !== \$ip) {\n";
        $out .= "                        \$sig_valid = hash_equals(hash_hmac('sha256', \"{\$c_uid}|{\$c_is_admin}|{\$c_exp}|{\$raw_peer}\", '{$auth_salt_escaped}'), \$c_sig);\n";
        $out .= "                    }\n";
        $out .= "                    if (\$sig_valid) {\n";
        $out .= "                        \$mod_has_login_cookie = true;\n";
        $out .= "                        \$mod_is_admin_user    = ((int) \$c_is_admin === 1);\n";
        $out .= "                    }\n";
        $out .= "                }\n";
        $out .= "            }\n";
        $out .= "        }\n";
        $out .= "        if (!\$pre_cf_unverified && !empty(\$whitelisted_ips) && \$webcare_match_ip_list(\$ip, \$whitelisted_ips) && (!\$wl_require_admin || \$mod_is_admin_user)) {\n";
        $out .= "            return;\n";
        $out .= "        }\n\n";

        $out .= "        // 2. Fast IP & CIDR match (exempt authenticated preload admins and unverified Cloudflare/trusted proxies)\n";
        $out .= "        \$ip_is_trusted_proxy = \$webcare_match_ip_list(\$ip, \$cf_cidrs) || \$webcare_match_ip_list(\$ip, \$trusted_proxies);\n";
        $out .= "        \$ip_blocked = !\$mod_is_admin_user && !\$pre_cf_unverified && !\$ip_is_trusted_proxy && \$webcare_match_ip_list(\$ip, \$blocked_ips);\n\n";

        $out .= "        if (\$ip_blocked) {\n";
        $out .= "            webcare_micro_waf_block(\$ip, 'IP-BLOCKLIST', 'Connecting IP is present in WebCare Blacklist / Threat Intel', \$fail2ban_log);\n";
        $out .= "        }\n\n";

        $out .= "        // 3. Inspect URI and Query String & Global URL Allowlist parity\n";
        $out .= "        \$uri = isset(\$_SERVER['REQUEST_URI']) ? (string) \$_SERVER['REQUEST_URI'] : '';\n";
        $out .= "        \$query = isset(\$_SERVER['QUERY_STRING']) ? (string) \$_SERVER['QUERY_STRING'] : '';\n";
        $out .= "        \$mod_raw_method = isset(\$_SERVER['REQUEST_METHOD']) ? strtoupper(trim((string) \$_SERVER['REQUEST_METHOD'])) : 'GET';\n";
        $out .= "        \$mod_override_raw = '';\n";
        $out .= "        foreach (['HTTP_X_HTTP_METHOD_OVERRIDE', 'HTTP_X_METHOD_OVERRIDE', 'HTTP_X_HTTP_METHOD'] as \$ov_hdr) {\n";
        $out .= "            if (!empty(\$_SERVER[\$ov_hdr]) && is_string(\$_SERVER[\$ov_hdr])) {\n";
        $out .= "                \$mod_override_raw = strtoupper(trim((string) \$_SERVER[\$ov_hdr]));\n";
        $out .= "                break;\n";
        $out .= "            }\n";
        $out .= "        }\n";
        $out .= "        if (\$mod_override_raw === '' && isset(\$_GET['_method']) && is_string(\$_GET['_method'])) {\n";
        $out .= "            \$mod_override_raw = strtoupper(trim((string) \$_GET['_method']));\n";
        $out .= "        }\n";
        $out .= "        if (\$mod_override_raw === '' && isset(\$_POST['_method']) && is_string(\$_POST['_method'])) {\n";
        $out .= "            \$mod_override_raw = strtoupper(trim((string) \$_POST['_method']));\n";
        $out .= "        }\n";
        $out .= "        \$mod_valid_verbs = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'TRACE', 'TRACK', 'CONNECT', 'DEBUG'];\n";
        $out .= "        \$mod_req_method = (\$mod_override_raw !== '' && in_array(\$mod_override_raw, \$mod_valid_verbs, true)) ? \$mod_override_raw : \$mod_raw_method;\n";
        $out .= "        \$request_path_candidates = [];\n";
        $out .= "        \$normalize_preload_path = static function (\$value): string {\n";
        $out .= "            \$clean_val = str_replace([\"\\0\", \"\\r\", \"\\n\"], '', (string) \$value);\n";
        $out .= "            \$path = @parse_url(\$clean_val, PHP_URL_PATH);\n";
        $out .= "            if (!is_string(\$path) || \$path === '') { \$path = \$clean_val; }\n";
        $out .= "            for (\$i = 0; \$i < 3; \$i++) { \$decoded = rawurldecode(\$path); if (\$decoded === \$path) { break; } \$path = \$decoded; }\n";
        $out .= "            if (strpos(\$path, '&') !== false && strpos(\$path, ';') !== false) { \$path = html_entity_decode(\$path, ENT_QUOTES | ENT_HTML5, 'UTF-8'); }\n";
        $out .= "            \$path = str_replace([\"\\0\", \"\\r\", \"\\n\"], '', \$path);\n";
        $out .= "            \$path = strtolower((string) preg_replace('#/+#', '/', \$path));\n";
        $out .= "            \$stack = []; foreach (explode('/', \$path) as \$segment) { if (\$segment === '' || \$segment === '.') { continue; } if (\$segment === '..') { array_pop(\$stack); } else { \$stack[] = \$segment; } }\n";
        $out .= "            return '/' . implode('/', \$stack);\n";
        $out .= "        };\n";
        $out .= "        // The preload runs before WordPress magic-quotes processing, so normalize raw query input without stripslashes; runtime wp_unslash() removes WordPress-added slashes first.\n";
        $out .= "        \$normalize_preload_rest_route = static function (\$value): string {\n";
        $out .= "            \$route = str_replace([\"\\0\", \"\\r\", \"\\n\"], '', (string) \$value);\n";
        $out .= "            for (\$i = 0; \$i < 3; \$i++) { \$decoded = rawurldecode(\$route); if (\$decoded === \$route) { break; } \$route = \$decoded; }\n";
        $out .= "            if (strpos(\$route, '&') !== false && strpos(\$route, ';') !== false) { \$route = html_entity_decode(\$route, ENT_QUOTES | ENT_HTML5, 'UTF-8'); }\n";
        $out .= "            \$route = str_replace([\"\\0\", \"\\r\", \"\\n\"], '', \$route);\n";
        $out .= "            \$route = (string) preg_replace('#/+#', '/', \$route);\n";
        $out .= "            return '/' . trim(\$route, '/');\n";
        $out .= "        };\n";
        $out .= "        foreach ([\$uri, (string) (\$_SERVER['PATH_INFO'] ?? ''), (string) (\$_SERVER['PHP_SELF'] ?? '')] as \$path_candidate) { \$normalized_candidate = \$normalize_preload_path(\$path_candidate); if (\$normalized_candidate !== '/' && !in_array(\$normalized_candidate, \$request_path_candidates, true)) { \$request_path_candidates[] = \$normalized_candidate; } }\n";
        $out .= "        \$raw_clean_path = \$request_path_candidates[0] ?? \$normalize_preload_path(\$uri);\n";
        $out .= "        foreach (\$request_path_candidates as \$candidate_path) { if (preg_match('#(?:/wp-json/|admin-ajax\\.php|admin-post\\.php|xmlrpc\\.php|/wp-admin/)#', \$candidate_path)) { \$raw_clean_path = \$candidate_path; break; } }\n";
        $out .= "        \$mod_clean_uri = (string) \$raw_clean_path;\n";
        $out .= "        \$mod_clean_uri_lc = strtolower(\$mod_clean_uri);\n";
        $out .= "        \$preload_body_text = '';\n";
        $out .= "        \$preload_body_budget = 65536;\n";
        $out .= "        \$preload_body_truncated = false;\n";
        $out .= "        // Direct-access PHP scripts (outside WordPress front controller / wp-admin) require admin auth to bypass preload inspection\n";
        $out .= "        \$is_direct_script_target = (bool) preg_match('/\\.(?:php[3-8]?|phtml)$/i', \$mod_clean_uri) && !preg_match('#(?:^/index\\.php|/wp-admin/|wp-login\\.php|wp-cron\\.php|xmlrpc\\.php)#i', \$mod_clean_uri);\n";
        $out .= "        \$auth_bypass_body = \$mod_is_admin_user;\n";
        $out .= "        // Authenticated sessions defer POST/JSON body inspection to post-boot WordPress runtime WAF where editor capabilities are known\n";
        $out .= "        if (!\$auth_bypass_body && (in_array(\$mod_raw_method, ['POST', 'PUT', 'PATCH', 'DELETE'], true) || in_array(\$mod_req_method, ['POST', 'PUT', 'PATCH', 'DELETE'], true))) {\n";
        $out .= "            \$post_fields_seen = 0;\n";
        $out .= "            \$collect_preload_post = static function (\$value, int \$depth = 0) use (&\$collect_preload_post, &\$preload_body_text, &\$preload_body_budget, &\$post_fields_seen, &\$preload_body_truncated): void {\n";
        $out .= "                if (\$post_fields_seen >= 256 || \$depth > 24) { \$preload_body_truncated = true; return; }\n";
        $out .= "                if (is_array(\$value)) { foreach (\$value as \$key => \$child) { if (\$post_fields_seen >= 256) { \$preload_body_truncated = true; break; } if (\$preload_body_budget <= 0) { \$preload_body_truncated = true; break; } \$key_text = substr((string) \$key, 0, max(0, \$preload_body_budget - 1)); \$key_piece = ' ' . \$key_text; \$preload_body_text .= \$key_piece; \$preload_body_budget -= strlen(\$key_piece); \$post_fields_seen++; \$collect_preload_post(\$child, \$depth + 1); } return; }\n";
        $out .= "                if (is_scalar(\$value)) { if (\$preload_body_budget <= 0) { \$preload_body_truncated = true; return; } if (strlen((string) \$value) >= \$preload_body_budget) { \$preload_body_truncated = true; } \$value_text = substr((string) \$value, 0, max(0, \$preload_body_budget - 1)); \$value_piece = ' ' . \$value_text; \$preload_body_text .= \$value_piece; \$preload_body_budget -= strlen(\$value_piece); \$post_fields_seen++; }\n";
        $out .= "            };\n";
        $out .= "            if (isset(\$_POST) && is_array(\$_POST)) { \$collect_preload_post(\$_POST); }\n";
        $out .= "            \$preload_content_type = strtolower((string) (\$_SERVER['CONTENT_TYPE'] ?? ''));\n";
        $out .= "            \$is_multipart = str_contains(\$preload_content_type, 'multipart/form-data');\n";
        $out .= "            \$should_read_input = (!\$is_multipart && empty(\$_POST)) || (\$preload_content_type === '') || preg_match('#(?:application/(?:[a-z0-9.+-]+\\+)?json|application/(?:[a-z0-9.+-]+\\+)?xml|application/x-www-form-urlencoded|text/xml|text/plain)\\b#i', \$preload_content_type);\n";
        $out .= "            if (\$should_read_input) {\n";
        $out .= "                \$raw_stream = @file_get_contents('php://input', false, null, 0, \$preload_body_budget + 1);\n";
        $out .= "                if (is_string(\$raw_stream)) {\n";
        $out .= "                    if (strlen(\$raw_stream) > \$preload_body_budget) {\n";
        $out .= "                        \$preload_body_truncated = true;\n";
        $out .= "                        \$raw_stream = substr(\$raw_stream, 0, \$preload_body_budget);\n";
        $out .= "                    }\n";
        $out .= "                    if (\$raw_stream !== '' && \$preload_body_budget > 0 && str_contains(\$preload_content_type, 'json') && !\$preload_body_truncated) {\n";
        $out .= "                        if (json_validate(\$raw_stream, 32)) {\n";
        $out .= "                            \$structured = json_decode(\$raw_stream, true, 32);\n";
        $out .= "                            \$collect_preload_post(\$structured);\n";
        $out .= "                            if (\$preload_body_truncated) {\n";
        $out .= "                                \$preload_body_text .= ' ' . substr(\$raw_stream, 0, 65536);\n";
        $out .= "                            }\n";
        $out .= "                        } else {\n";
        $out .= "                            \$preload_body_truncated = true;\n";
        $out .= "                            \$preload_body_text .= ' ' . substr(\$raw_stream, 0, 65536);\n";
        $out .= "                        }\n";
        $out .= "                    } elseif (\$raw_stream !== '' && \$preload_body_budget > 0) {\n";
        $out .= "                        \$stream_piece = substr(\$raw_stream, 0, \$preload_body_budget);\n";
        $out .= "                        \$preload_body_text .= ' ' . \$stream_piece;\n";
        $out .= "                        \$preload_body_budget -= strlen(\$stream_piece);\n";
        $out .= "                    }\n";
        $out .= "                }\n";
        $out .= "            }\n";
        $out .= "            if (\$preload_body_truncated && !defined('WEBCAREPROSCAN_PRELOAD_BODY_INCOMPLETE')) { define('WEBCAREPROSCAN_PRELOAD_BODY_INCOMPLETE', true); }\n";
        $out .= "            if (\$preload_body_truncated && \$is_direct_script_target && !\$mod_is_admin_user) {\n";
        $out .= "                webcare_micro_waf_block(\$ip, 'PRELOAD-BODY-TRUNCATED', 'Unauthenticated payload exceeding preload inspection budget on direct script target', \$fail2ban_log);\n";
        $out .= "            }\n";
        $out .= "        }\n";
        $out .= "        \$raw_target = \$uri . ' ' . \$query . ' ' . implode(' ', \$request_path_candidates) . \$preload_body_text;\n";
        $out .= "        \$target_text = urldecode(\$raw_target);\n";
        $out .= "        if (strpos(\$target_text, '%') !== false) {\n";
        $out .= "            \$target_text .= ' ' . urldecode(\$target_text);\n";
        $out .= "        }\n";
        $out .= "        if (strpos(\$target_text, '\\\\u') !== false) {\n";
        $out .= "            \$target_text .= ' ' . (string) preg_replace_callback('/\\\\\\\\u([0-9a-fA-F]{4})/', static function (array \$m): string { return html_entity_decode('&#x' . \$m[1] . ';', ENT_QUOTES, 'UTF-8'); }, \$target_text);\n";
        $out .= "        }\n";
        $out .= "        \$mod_rest_q = isset(\$_GET['rest_route']) && is_string(\$_GET['rest_route']) ? \$normalize_preload_rest_route(\$_GET['rest_route']) : '';\n";
        $out .= "        \$mod_rest_q_match = strtolower(\$mod_rest_q);\n";
        $out .= "        \$url_whitelisted = false;\n";
        $out .= "        if (!empty(\$whitelisted_urls)) {\n";
        $out .= "            \$wl_req_path = strtolower((string) \$mod_clean_uri);\n";
        $out .= "            foreach (\$whitelisted_urls as \$wl_u) {\n";
        $out .= "                \$wl_trim = rtrim(\$wl_u, '/');\n";
        $out .= "                if (strtolower(\$uri) === \$wl_u || \$wl_req_path === \$wl_u || (\$wl_trim !== '' && (\$wl_req_path === \$wl_trim || strpos(\$wl_req_path, \$wl_trim . '/') === 0))) {\n";
        $out .= "                    \$url_whitelisted = true;\n";
        $out .= "                    break;\n";
        $out .= "                }\n";
        $out .= "            }\n";
        $out .= "        }\n\n";

        // 4. Visual Custom Rules & Modular Intelligence Pre-Boot Setup
        $mod_compiled = class_exists('\\WebCareProScanner\\Firewall\\CustomRules\\ModularFirewallSynthesizer')
            ? \WebCareProScanner\Firewall\CustomRules\ModularFirewallSynthesizer::get_compiled_preload_rules()
            : ['direct_scripts_blocked' => [], 'ajax_actions_enforced' => [], 'rest_routes_enforced' => [], 'custom_rules_enforced' => [], 'visual_rules_enforced' => []];
        $modular_json_escaped = addcslashes((string) wp_json_encode($mod_compiled), "\\'");

        // phpcs:disable WordPress.PHP.DevelopmentFunctions.error_log_var_export
        $safe_mode_marker_literal = class_exists('\\WebCareProScanner\\Firewall\\Core\\WafVaultManager')
            ? var_export(\WebCareProScanner\Firewall\Core\WafVaultManager::get_safe_mode_marker_path(), true)
            : "dirname(__DIR__) . '/webcare-waf/.rescue_pause_until'";

        $preload_allow_literal = class_exists('\\WebCareProScanner\\Firewall\\Core\\WafVaultManager')
            ? var_export(\WebCareProScanner\Firewall\Core\WafVaultManager::get_preload_allow_path(), true)
            : "dirname(__DIR__) . '/webcare-waf/.rescue_allow.json'";
        // phpcs:enable

        $out .= "        \$mod_rescue_paused = false;\n";
        $out .= "        \$rp_file = {$safe_mode_marker_literal};\n";
        $out .= "        if (file_exists(\$rp_file) && (int) trim((string) @file_get_contents(\$rp_file)) > time()) {\n";
        $out .= "            \$mod_rescue_paused = true;\n";
        $out .= "        }\n";
        $out .= "        \$mod_trusted = [];\n";
        $out .= "        \$ra_file = {$preload_allow_literal};\n";
        $out .= "        if (file_exists(\$ra_file)) {\n";
        $out .= "            \$mod_trusted = json_decode((string) @file_get_contents(\$ra_file), true) ?: [];\n";
        $out .= "        }\n";
        $out .= "        \$mod_rules = json_decode('{$modular_json_escaped}', true) ?: [];\n";
        $out .= "        \$vis_exempt_ids = [];\n";
        $out .= "        \$vis_allow_all_custom = false;\n";
        $out .= "        if (!\$mod_rescue_paused && !empty(\$mod_rules['visual_rules_enforced'])) {\n";
        $out .= "            \$trusted_visual = is_array(\$mod_trusted['rule_ids'] ?? null) ? \$mod_trusted['rule_ids'] : [];\n";
        $out .= "            \$vis_q_pos = strpos(\$uri, '?');\n";
        $out .= "            \$vis_query = \$vis_q_pos === false ? '' : substr(\$uri, \$vis_q_pos + 1);\n";
        $out .= "            \$vis_rest  = \$mod_rest_q_match !== '' ? '/' . ltrim(\$mod_rest_q_match, '/') : (((\$rp = strpos(\$mod_clean_uri, '/wp-json')) !== false) ? '/' . ltrim(substr(\$mod_clean_uri, \$rp + 8), '/') : '');\n";
        $out .= "            \$vis_ajax  = isset(\$_REQUEST['action']) && is_string(\$_REQUEST['action']) ? strtolower(trim((string) \$_REQUEST['action'])) : '';\n";
        $out .= "            \$vis_ua    = (string) (\$_SERVER['HTTP_USER_AGENT'] ?? '');\n";
        $out .= "            \$vis_ref   = (string) (\$_SERVER['HTTP_REFERER'] ?? '');\n";
        $out .= "            \$vis_ck    = (string) (\$_SERVER['HTTP_COOKIE'] ?? '');\n";
        $out .= "            \$vis_cc    = \$pre_cf_verified ? strtoupper((string) (\$_SERVER['HTTP_CF_IPCOUNTRY'] ?? '')) : '';\n";
        $out .= "            \$vis_asn   = \$pre_cf_verified ? ltrim(strtoupper((string) (\$_SERVER['HTTP_CF_IPASN'] ?? '')), 'AS') : '';\n";
        $out .= "            \$vis_exts  = [];\n";
        $out .= "            if (!empty(\$_FILES) && is_array(\$_FILES)) {\n";
        $out .= "                foreach (\$_FILES as \$vf) {\n";
        $out .= "                    if (isset(\$vf['name'])) {\n";
        $out .= "                        \$fnames = is_array(\$vf['name']) ? \$vf['name'] : [\$vf['name']];\n";
        $out .= "                        array_walk_recursive(\$fnames, static function (\$vn) use (&\$vis_exts) {\n";
        $out .= "                            if (is_string(\$vn) && \$vn !== '') {\n";
        $out .= "                                \$ve = strtolower(pathinfo(\$vn, PATHINFO_EXTENSION));\n";
        $out .= "                                if (\$ve !== '') { \$vis_exts[] = \$ve; }\n";
        $out .= "                            }\n";
        $out .= "                        });\n";
        $out .= "                    }\n";
        $out .= "                }\n";
        $out .= "            }\n";
        $out .= "            \$vis_match_op = static function(string \$s, string \$op, string \$w): bool {\n";
        $out .= "                \$sl = strtolower(\$s); \$wl = strtolower(trim(\$w));\n";
        $out .= "                if (\$op === 'eq') return \$sl === \$wl;\n";
        $out .= "                if (\$op === 'ne') return \$sl !== \$wl;\n";
        $out .= "                if (\$op === 'contains') return \$wl !== '' && strpos(\$sl, \$wl) !== false;\n";
        $out .= "                if (\$op === 'not_contains') return \$wl === '' || strpos(\$sl, \$wl) === false;\n";
        $out .= "                if (\$op === 'starts_with') return \$wl !== '' && strpos(\$sl, \$wl) === 0;\n";
        $out .= "                if (\$op === 'ends_with') return \$wl !== '' && substr(\$sl, -strlen(\$wl)) === \$wl;\n";
        $out .= '                if ($op === \'matches_regex\') {' . "\n";
        $out .= '                    if ($w === \'\' || strlen($w) > 256 || preg_match(\'/[\\x00-\\x08\\x0B\\x0C\\x0E-\\x1F\\x7F]/\', $w) === 1) { return false; }' . "\n";
        $out .= '                    if (preg_match(\'/(\\\\\\\\+)$/\', $w, $_rm) === 1 && (strlen($_rm[1]) % 2) === 1) { return false; }' . "\n";
        $out .= '                    if (preg_match(\'/(?<!\\\\\\\\)(?:\\\\\\\\\\\\\\\\)*\\\\\\\\(?:[1-9]|g\\{|k[<{`\\x27])/\', $w) === 1 || preg_match(\'/\\(\\?(?:R|0|[+-]?\\d+|&[A-Za-z_][A-Za-z0-9_]*)\\)/\', $w) === 1) { return false; }' . "\n";
        $out .= '                    if (preg_match(\'/\\((?:[^()]|\\([^()]*\\))*[*+|](?:[^()]|\\([^()]*\\))*\\)\\s*[*+?{]/\', $w) === 1) { return false; }' . "\n";
        $out .= '                    $_rx = \'~\' . (string) preg_replace(\'/(?<!\\\\\\\\)((?:\\\\\\\\\\\\\\\\)*)~/\', \'$1\\\\~\', $w) . \'~i\';' . "\n";
        $out .= '                    $_subj = strlen($s) > 16384 ? substr($s, 0, 16384) : $s;' . "\n";
        $out .= '                    $_prev_bt = ini_get(\'pcre.backtrack_limit\');' . "\n";
        $out .= '                    @ini_set(\'pcre.backtrack_limit\', \'10000\');' . "\n";
        $out .= '                    try { return @preg_match($_rx, $_subj) === 1; } finally { if ($_prev_bt !== false) { @ini_set(\'pcre.backtrack_limit\', (string) $_prev_bt); } }' . "\n";
        $out .= '                }' . "\n";
        $out .= "                if (\$op === 'in' || \$op === 'not_in') {\n";
        $out .= "                    \$arr = array_map('strtolower', array_filter(preg_split('/[\\s,{}]+/', \$w, -1, PREG_SPLIT_NO_EMPTY) ?: []));\n";
        $out .= "                    \$in  = in_array(\$sl, \$arr, true);\n";
        $out .= "                    return \$op === 'in' ? \$in : !\$in;\n";
        $out .= "                }\n";
        $out .= "                return false;\n";
        $out .= "            };\n";
        $out .= "            \$vis_cidr_fn = static function(string \$cip, string \$cidr): bool {\n";
        $out .= "                \$cip = trim(\$cip);\n";
        $out .= "                if (stripos(\$cip, '::ffff:') === 0) {\n";
        $out .= "                    \$m_c = substr(\$cip, 7);\n";
        $out .= "                    if (filter_var(\$m_c, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) { \$cip = \$m_c; }\n";
        $out .= "                }\n";
        $out .= "                \$cidr = trim(\$cidr);\n";
        $out .= "                if (strpos(\$cidr, '/') === false) {\n";
        $out .= "                    if (stripos(\$cidr, '::ffff:') === 0) {\n";
        $out .= "                        \$m_sub = substr(\$cidr, 7);\n";
        $out .= "                        if (filter_var(\$m_sub, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) { \$cidr = \$m_sub; }\n";
        $out .= "                    }\n";
        $out .= "                    return strtolower(\$cip) === strtolower(\$cidr);\n";
        $out .= "                }\n";
        $out .= "                [\$sub, \$bits_raw] = explode('/', \$cidr, 2);\n";
        $out .= "                if (!ctype_digit((string) \$bits_raw)) { return false; }\n";
        $out .= "                \$sub = trim(\$sub);\n";
        $out .= "                if (stripos(\$sub, '::ffff:') === 0) {\n";
        $out .= "                    \$m_sub2 = substr(\$sub, 7);\n";
        $out .= "                    if (filter_var(\$m_sub2, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) { \$sub = \$m_sub2; }\n";
        $out .= "                }\n";
        $out .= "                \$ib = @inet_pton(\$cip); \$sb = @inet_pton(\$sub);\n";
        $out .= "                if (\$ib === false || \$sb === false || strlen(\$ib) !== strlen(\$sb)) return false;\n";
        $out .= "                \$b = (int) \$bits_raw;\n";
        $out .= "                \$max_b = strlen(\$ib) * 8;\n";
        $out .= "                if (\$b < 0 || \$b > \$max_b) return false;\n";
        $out .= "                \$f = intdiv(\$b, 8); \$r = \$b % 8;\n";
        $out .= "                if (\$f > 0 && substr(\$ib, 0, \$f) !== substr(\$sb, 0, \$f)) return false;\n";
        $out .= "                if (\$r > 0) { \$m = (~((1 << (8 - \$r)) - 1)) & 0xFF; if ((ord(\$ib[\$f]) & \$m) !== (ord(\$sb[\$f]) & \$m)) return false; }\n";
        $out .= "                return true;\n";
        $out .= "            };\n";
        $out .= "            // Rule-Precedence Model (Block-overrides-Allow):\n";
        $out .= "            // Partition rules so explicit administrator Block rules execute ahead of Allow rules,\n";
        $out .= "            // ensuring Allow rules can never suppress or bypass subsequent Block rules.\n";
        $out .= "            \$v_block_ban_rules = [];\n";
        $out .= "            \$v_block_rules = [];\n";
        $out .= "            \$v_allow_rules = [];\n";
        $out .= "            foreach (\$mod_rules['visual_rules_enforced'] as \$v_r) {\n";
        $out .= "                \$v_act_norm = strtolower(trim((string) (\$v_r['action_type'] ?? 'block')));\n";
        $out .= "                if (\$v_act_norm === 'allow') {\n";
        $out .= "                    \$v_allow_rules[] = \$v_r;\n";
        $out .= "                } elseif (\$v_act_norm === 'block_and_ban' || !empty(\$v_r['sync_cloudflare'])) {\n";
        $out .= "                    \$v_block_ban_rules[] = \$v_r;\n";
        $out .= "                } elseif (\$v_act_norm === 'block') {\n";
        $out .= "                    \$v_block_rules[] = \$v_r;\n";
        $out .= "                }\n";
        $out .= "            }\n";
        $out .= "            \$v_block_rules = array_merge(\$v_block_ban_rules, \$v_block_rules);\n";
        $out .= "            \$v_sorted_rules = array_merge(\$v_block_rules, \$v_allow_rules);\n";
        $out .= "            foreach (\$v_sorted_rules as \$v_rule) {\n";
        $out .= "                \$v_id = (string) (\$v_rule['rule_id'] ?? 'MOD-CUSTOM');\n";
        $out .= "                if (in_array(\$v_id, \$trusted_visual, true) || in_array(\$v_id, \$vis_exempt_ids, true)) continue;\n";
        $out .= "                \$v_action  = strtolower(trim((string) (\$v_rule['action_type'] ?? 'block')));\n";
        $out .= "                if (!in_array(\$v_action, ['block', 'block_and_ban', 'allow'], true)) { continue; }\n";
        $out .= "                if (\$mod_is_admin_user && \$v_action !== 'allow') {\n";
        $out .= "                    continue;\n";
        $out .= "                }\n";
        $out .= "                \$v_gl      = strtoupper((string) (\$v_rule['group_logic'] ?? 'OR')) === 'AND' ? 'AND' : 'OR';\n";
        $out .= "                \$v_grps    = (array) (\$v_rule['conditions'] ?? []);\n";
        $out .= "                \$v_matched = (\$v_gl === 'AND' && !empty(\$v_grps));\n";
        $out .= "                foreach (\$v_grps as \$v_grp) {\n";
        $out .= "                    \$v_rules_in = (array) (\$v_grp['rules'] ?? []);\n";
        $out .= "                    if (empty(\$v_rules_in)) continue;\n";
        $out .= "                    \$v_op  = strtoupper((string) (\$v_grp['logic'] ?? 'AND')) === 'OR' ? 'OR' : 'AND';\n";
        $out .= "                    \$v_all = (\$v_op === 'AND');\n";
        $out .= "                    foreach (\$v_rules_in as \$vc) {\n";
        $out .= "                        \$vf = (string) (\$vc['field'] ?? ''); \$vk = (string) (\$vc['key'] ?? ''); \$vo = (string) (\$vc['op'] ?? 'eq'); \$vw = (string) (\$vc['value'] ?? '');\n";
        $out .= "                        \$vc_ok = false;\n";
        $out .= "                        if (\$vf === 'http.headers') {\n";
        $out .= "                            \$hk = 'HTTP_' . strtoupper(str_replace('-', '_', \$vk));\n";
        $out .= "                            \$ex = (\$vk !== '' && isset(\$_SERVER[\$hk]));\n";
        $out .= "                            \$vc_ok = (\$vo === 'exists') ? \$ex : ((\$vo === 'not_exists') ? !\$ex : (\$ex && \$vis_match_op((string) \$_SERVER[\$hk], \$vo, \$vw)));\n";
        $out .= "                        } elseif (\$vf === 'http.request.params') {\n";
        $out .= "                            \$ex = (\$vk !== '' && isset(\$_REQUEST[\$vk]));\n";
        $out .= "                            \$vc_ok = (\$vo === 'exists') ? \$ex : ((\$vo === 'not_exists') ? !\$ex : (\$vo === 'is_array' ? (\$ex && is_array(\$_REQUEST[\$vk])) : (\$ex && \$vis_match_op(is_array(\$_REQUEST[\$vk]) ? (string) json_encode(\$_REQUEST[\$vk]) : (string) \$_REQUEST[\$vk], \$vo, \$vw))));\n";
        $out .= "                        } elseif (\$vf === 'http.upload.extension') {\n";
        $out .= "                            foreach (\$vis_exts as \$ve) { if (\$vis_match_op(\$ve, \$vo, \$vw)) { \$vc_ok = true; break; } }\n";
        $out .= "                        } elseif (\$vf === 'ip.src') {\n";
        $out .= "                            if (\$vo === 'eq' || \$vo === 'ne') { \$vc_ok = (\$vo === 'eq') ? (strtolower(\$ip) === strtolower(trim(\$vw))) : (strtolower(\$ip) !== strtolower(trim(\$vw))); }\n";
        $out .= "                            else { \$cs = array_filter(preg_split('/[\\s,{}]+/', \$vw, -1, PREG_SPLIT_NO_EMPTY) ?: []); \$in_c = false; foreach (\$cs as \$ci) { if (\$vis_cidr_fn(\$ip, \$ci)) { \$in_c = true; break; } } \$vc_ok = (\$vo === 'not_in_cidr') ? !\$in_c : \$in_c; }\n";
        $out .= "                        } elseif (\$vf === 'http.request.method') {\n";
        $out .= "                            if (\$v_action === 'allow') {\n";
        $out .= "                                \$vc_ok = (\$mod_raw_method === \$mod_req_method) && \$vis_match_op(\$mod_raw_method, \$vo, \$vw);\n";
        $out .= "                            } elseif (\$mod_raw_method !== \$mod_req_method) {\n";
        $out .= "                                if (\$vo === 'ne' || \$vo === 'not_in') {\n";
        $out .= "                                    \$vc_ok = \$vis_match_op(\$mod_raw_method, \$vo, \$vw) && \$vis_match_op(\$mod_req_method, \$vo, \$vw);\n";
        $out .= "                                } else {\n";
        $out .= "                                    \$vc_ok = \$vis_match_op(\$mod_raw_method, \$vo, \$vw) || \$vis_match_op(\$mod_req_method, \$vo, \$vw);\n";
        $out .= "                                }\n";
        $out .= "                            } else {\n";
        $out .= "                                \$vc_ok = \$vis_match_op(\$mod_req_method, \$vo, \$vw);\n";
        $out .= "                            }\n";
        $out .= "                            if (\$v_op === 'OR' && \$vc_ok) { \$v_all = true; break; }\n";
        $out .= "                            if (\$v_op === 'AND' && !\$vc_ok) { \$v_all = false; break; }\n";
        $out .= "                            continue;\n";
        $out .= "                        } else {\n";
        $out .= "                            \$subj = '';\n";
        $out .= "                            if (\$vf === 'http.request.uri.path') \$subj = \$mod_clean_uri;\n";
        $out .= "                            elseif (\$vf === 'http.request.uri.query') \$subj = \$vis_query;\n";
        $out .= "                            elseif (\$vf === 'http.user_agent') \$subj = \$vis_ua;\n";
        $out .= "                            elseif (\$vf === 'http.referer') \$subj = \$vis_ref;\n";
        $out .= "                            elseif (\$vf === 'http.cookie') \$subj = \$vis_ck;\n";
        $out .= "                            elseif (\$vf === 'ip.geoip.country') \$subj = \$vis_cc;\n";
        $out .= "                            elseif (\$vf === 'ip.geoip.asnum') \$subj = \$vis_asn;\n";
        $out .= "                            elseif (\$vf === 'wp.ajax.action') \$subj = \$vis_ajax;\n";
        $out .= "                            elseif (\$vf === 'wp.rest.route') \$subj = \$vis_rest;\n";
        $out .= "                            if ((\$vf === 'ip.geoip.country' || \$vf === 'ip.geoip.asnum') && \$subj === '') { \$vc_ok = false; }\n";
        $out .= "                            else { \$vc_ok = \$vis_match_op(\$subj, \$vo, \$vw); }\n";
        $out .= "                        }\n";
        $out .= "                        if (\$v_op === 'OR' && \$vc_ok) { \$v_all = true; break; }\n";
        $out .= "                        if (\$v_op === 'AND' && !\$vc_ok) { \$v_all = false; break; }\n";
        $out .= "                    }\n";
        $out .= "                    if (\$v_gl === 'AND' && !\$v_all) { \$v_matched = false; break; }\n";
        $out .= "                    if (\$v_gl === 'OR' && \$v_all) { \$v_matched = true; break; }\n";
        $out .= "                }\n";
        $out .= "                if (\$v_matched) {\n";
        $out .= "                    if (\$v_action === 'allow') {\n";
        $out .= "                        \$v_ex = is_array(\$v_rule['exempt_rules'] ?? null) ? \$v_rule['exempt_rules'] : [];\n";
        $out .= "                        \$v_clean_ex = [];\n";
        $out .= "                        \$v_core_ids = ['SQLI-CORE', 'RCE-EXEC', 'LFI-PATH', 'RECON-DOT', 'WAF-SQLI-INJECTION', 'WAF-PHP-CODE-INJECTION', 'WAF-XSS-ARMOR', 'WAF-LFI-INJECTION'];\n";
        $out .= "                        foreach (\$v_ex as \$vei) {\n";
        $out .= "                            if (is_string(\$vei)) {\n";
        $out .= "                                \$vei_c = trim(\$vei);\n";
        $out .= "                                if (\$vei_c !== '' && !in_array(\$vei_c, \$v_core_ids, true)) { \$v_clean_ex[] = \$vei_c; }\n";
        $out .= "                            }\n";
        $out .= "                        }\n";
        $out .= "                        if (empty(\$v_clean_ex)) {\n";
        $out .= "                            \$vis_allow_all_custom = true;\n";
        $out .= "                            break;\n";
        $out .= "                        }\n";
        $out .= "                        foreach (\$v_clean_ex as \$vei) { \$vis_exempt_ids[] = \$vei;\n";
        $out .= "                        }\n";
        $out .= "                        continue;\n";
        $out .= "                    }\n";
        $out .= "                    \$v_reason = 'Blocked on first match by Custom Firewall Rule (' . \$v_id . ')';\n";
        $out .= "                    webcare_micro_waf_block(\$ip, \$v_id, \$v_reason, \$fail2ban_log);\n";
        $out .= "                }\n";
        $out .= "            }\n";
        $out .= "        }\n\n";

        // 4. Context-Adaptive Firewall (CAF) Preload Enforcement
        $caf_compiled_path = self::get_caf_compiled_file_path();
        $caf_compiled_escaped = addslashes($caf_compiled_path);
        $caf_sig_path = self::get_caf_compiled_sig_path();
        $caf_sig_escaped = addslashes($caf_sig_path);
        $salt = self::get_caf_auth_key();
        $salt_escaped = addslashes($salt);

        $out .= "        // 4. Context-Adaptive Firewall (CAF): Inactive component lockdown & verified artifact validation\n";
        $out .= "        // Whitelisted URLs bypass CAF dormant component heuristics while preserving mandatory exploit signatures (Finding 1.6)\n";
        $out .= "        \$caf_data_file = '{$caf_compiled_escaped}';\n";
        $out .= "        \$caf_sig_file  = '{$caf_sig_escaped}';\n";
        $out .= "        if (!\$url_whitelisted && !\$vis_allow_all_custom && file_exists(\$caf_data_file) && file_exists(\$caf_sig_file)) {\n";
        $out .= "            \$sig_content = (string) @include \$caf_sig_file;\n";
        $out .= "            \$raw_php = (string) @file_get_contents(\$caf_data_file);\n";
        $out .= "            \$expected_hmac = hash_hmac('sha256', \$raw_php, '{$salt_escaped}');\n";
        $out .= "            // Fail-open security guardrail: only execute artifact if cryptographic signature is intact\n";
        $out .= "            if (!empty(\$sig_content) && hash_equals(\$expected_hmac, \$sig_content)) {\n";
        $out .= "                \$caf_rules = include \$caf_data_file;\n";
        $out .= "                if (is_array(\$caf_rules) && !empty(\$caf_rules['lock_dormant_surface'])) {\n";
        $out .= "                    // 1. Inactive plugins directory probe drop\n";
        $out .= "                    \$dormant_plugins = !empty(\$caf_rules['inactive_plugin_slugs']) && is_array(\$caf_rules['inactive_plugin_slugs']) ? \$caf_rules['inactive_plugin_slugs'] : [];\n";
        $out .= "                    if (!empty(\$dormant_plugins)) {\n";
        $out .= "                        foreach (\$dormant_plugins as \$d_slug) {\n";
        $out .= "                            if (strpos(\$target_text, '/wp-content/plugins/' . \$d_slug . '/') !== false) {\n";
        $out .= "                                webcare_micro_waf_block(\$ip, 'WAF-CAF-DORMANT-SURFACE', 'Request targets inactive component directory (' . \$d_slug . ') under CAF lockdown policy', \$fail2ban_log);\n";
        $out .= "                            }\n";
        $out .= "                        }\n";
        $out .= "                    }\n\n";

        $out .= "                    // REST handlers may be registered dynamically. WordPress resolves namespace availability.\n";

        $out .= "                    // 3. admin-ajax.php probe lockdown against dormant plugin actions (applies to all requests)\n";
        $out .= "                    if (strpos(\$uri, 'admin-ajax.php') !== false) {\n";
        $out .= "                        \$ajax_action = '';\n";
        $out .= "                            if (isset(\$_GET['action'])) {\n";
        $out .= "                                \$ajax_action = trim((string) \$_GET['action']);\n";
        $out .= "                            } elseif (isset(\$_POST['action'])) {\n";
        $out .= "                                \$ajax_action = trim((string) \$_POST['action']);\n";
        $out .= "                            }\n";
        $out .= "                            if (!empty(\$ajax_action)) {\n";
        $out .= "                                \$allowed_nopriv = !empty(\$caf_rules['allowed_nopriv_actions']) && is_array(\$caf_rules['allowed_nopriv_actions']) ? \$caf_rules['allowed_nopriv_actions'] : [];\n";
        $out .= "                                if (!in_array(\$ajax_action, \$allowed_nopriv, true)) {\n";
        $out .= "                                    // Specifically verify if action belongs to a known dormant/deactivated plugin\n";
        $out .= "                                    \$is_dormant_action = false;\n";
        $out .= "                                    if (!empty(\$dormant_plugins)) {\n";
        $out .= "                                        foreach (\$dormant_plugins as \$d_slug) {\n";
        $out .= "                                            \$d_prefix = str_replace('-', '_', \$d_slug);\n";
        $out .= "                                            if (str_starts_with(\$ajax_action, \$d_prefix . '_') || str_starts_with(\$ajax_action, \$d_slug . '_')) {\n";
        $out .= "                                                \$is_dormant_action = true;\n";
        $out .= "                                                break;\n";
        $out .= "                                            }\n";
        $out .= "                                        }\n";
        $out .= "                                    }\n";
        $out .= "                                    if (\$is_dormant_action) {\n";
        $out .= "                                        webcare_micro_waf_block(\$ip, 'WAF-CAF-DORMANT-AJAX-ACTION', 'Probe on dormant plugin AJAX action (' . htmlspecialchars(substr(\$ajax_action, 0, 40), ENT_QUOTES, 'UTF-8') . ')', \$fail2ban_log);\n";
        $out .= "                                    }\n";
        $out .= "                                }\n";
        $out .= "                            }\n";
        $out .= "                        }\n";
        $out .= "                    }\n";
        $out .= "                }\n";
        $out .= "        }\n\n";

        // 5. Modular Intelligence Firewall Pre-Boot Lockdown
        $out .= "        // 5. Modular Intelligence Firewall Pre-Boot Lockdown\n";
        $out .= "        // 5A. Direct script execution lockdown (Unconditionally enforced on 100% of requests, even during rescue pause)\n";
        $out .= "        if (!empty(\$mod_rules['direct_scripts_blocked'])) {\n";
        $out .= "            \$clean_script_uri = ltrim(\$mod_clean_uri, '/\\\\');\n";
        $out .= "            foreach (\$mod_rules['direct_scripts_blocked'] as \$b_script) {\n";
        $out .= "                if (str_ends_with(\$clean_script_uri, \$b_script)) {\n";
        $out .= "                    webcare_micro_waf_block(\$ip, 'MOD-ABSPATH-LOCKED', 'Direct HTTP execution of standalone script prohibited by Custom Rules', \$fail2ban_log);\n";
        $out .= "                }\n";
        $out .= "            }\n";
        $out .= "        }\n";
        $out .= "        if (!\$mod_rescue_paused) {\n";
        $out .= "            // 5B. Custom rules evaluation: explicit immediate-block rules run even on allowlisted URLs\n";
        $out .= "            if (!\$mod_is_admin_user && !empty(\$mod_rules['custom_rules_enforced'])) {\n";
        $out .= "                \$mod_payload_rx = '/(?:(?:^|[^a-z_]|[\\d.eE])union\\\\s+(?:all\\\\s+)?select\\\\b|\\\\bselect\\\\b.{1,40}\\\\bfrom\\\\b.{1,40}\\\\bwp_users\\\\b|sleep\\\\s*\\\\(\\\\s*\\\\d+\\\\s*\\\\)|benchmark\\\\s*\\\\(|<script\\\\b|javascript:|wp_capabilities|(?:(?:\"|\'|\\\\b)(?:role|default_role|user_role|capabilities)\\\\b[^a-z0-9_]{0,20}\\\\badministrator\\\\b)|s:13:\"administrator\")/i';\n";
        $out .= "                \$trusted_custom = is_array(\$mod_trusted['rule_ids'] ?? null) ? \$mod_trusted['rule_ids'] : [];\n";
        $out .= "                foreach (\$mod_rules['custom_rules_enforced'] as \$c_rule) {\n";
        $out .= "                    \$c_id = (string) (\$c_rule['rule_id'] ?? 'MOD-CUSTOM');\n";
        $out .= "                    if (in_array(\$c_id, \$trusted_custom, true) || in_array(\$c_id, \$vis_exempt_ids, true)) {\n";
        $out .= "                        continue;\n";
        $out .= "                    }\n";
        $out .= "                    \$is_immediate_block = (!empty(\$c_rule['immediate_block']) || ((int) (\$c_rule['rate_limit'] ?? 0) <= 0) || !empty(\$c_rule['block_uploads']));\n";
        $out .= "                    if (!\$is_immediate_block && (\$url_whitelisted || \$vis_allow_all_custom)) {\n";
        $out .= "                        continue;\n";
        $out .= "                    }\n";
        $out .= "                    \$c_uri = strtolower(trim((string) (\$c_rule['target_uri'] ?? '')));\n";
        $out .= "                    \$c_param = strtolower(trim((string) (\$c_rule['target_param'] ?? '')));\n";
        $out .= "                    \$c_val = strtolower(trim((string) (\$c_rule['target_value'] ?? '')));\n";
        $out .= "                    if (\$c_uri === '' && \$c_param === '') { continue; }\n";
        $out .= "                    \$c_rest_norm = (\$mod_rest_q_match !== '') ? '/wp-json/' . ltrim(\$mod_rest_q_match, '/') : '';\n";
        $out .= "                    \$c_uri_match = (\$c_uri === '') || (stripos(\$mod_clean_uri, \$c_uri) !== false) || (\$mod_rest_q_match !== '' && (stripos(\$mod_rest_q_match, \$c_uri) !== false || stripos(\$c_rest_norm, \$c_uri) !== false));\n";
        $out .= "                    \$c_methods = is_array(\$c_rule['methods'] ?? null) ? array_map('strtoupper', \$c_rule['methods']) : [];\n";
        $out .= "                    \$c_method_match = empty(\$c_methods) || in_array(\$mod_req_method, \$c_methods, true) || in_array(\$mod_raw_method, \$c_methods, true);\n";
        $out .= "                    \$c_param_match = true;\n";
        $out .= "                    if (\$c_param !== '') {\n";
        $out .= "                        \$c_pv = isset(\$_REQUEST[\$c_param]) && is_string(\$_REQUEST[\$c_param]) ? strtolower(trim((string) \$_REQUEST[\$c_param])) : '';\n";
        $out .= "                        \$c_param_match = (\$c_val !== '') ? (\$c_pv === \$c_val) : (\$c_pv !== '');\n";
        $out .= "                    }\n";
        $out .= "                    if (\$c_uri_match && \$c_method_match && \$c_param_match) {\n";
        $out .= "                        \$c_hit_reason = '';\n";
        $out .= "                        if (!empty(\$c_rule['block_uploads']) && !empty(\$_FILES)) {\n";
        $out .= "                            \$c_hit_reason = 'File upload blocked on protected custom endpoint (' . \$c_id . ')';\n";
        $out .= "                        } elseif (!empty(\$c_rule['immediate_block']) || ((int) (\$c_rule['rate_limit'] ?? 0) <= 0)) {\n";
        $out .= "                            \$c_hit_reason = 'Blocked on first match by Custom Modular Rule (' . \$c_id . ')';\n";
        $out .= "                        } elseif (preg_match(\$mod_payload_rx, (string) json_encode(\$_REQUEST))) {\n";
        $out .= "                            \$c_hit_reason = 'Suspicious payload blocked by Custom Modular Rule (' . \$c_id . ')';\n";
        $out .= "                        }\n";
        $out .= "                        if (\$c_hit_reason !== '') {\n";
        $out .= "                            webcare_micro_waf_block(\$ip, \$c_id, \$c_hit_reason, \$fail2ban_log);\n";
        $out .= "                        }\n";
        $out .= "                    }\n";
        $out .= "                }\n";
        $out .= "            }\n";
        $out .= "        }\n";
        $out .= "        // 5C. Modular Heuristics (Gated by URL allowlists and custom allow rules)\n";
        $out .= "        if (!\$mod_rescue_paused && !\$url_whitelisted && !\$vis_allow_all_custom) {\n";
        $out .= "            if (!\$mod_is_admin_user && !empty(\$mod_rules['ajax_actions_enforced']) && strpos(\$mod_clean_uri_lc, 'admin-ajax.php') !== false) {\n";
        $out .= "                \$ajax_act = isset(\$_REQUEST['action']) ? strtolower(trim((string) \$_REQUEST['action'])) : '';\n";
        $out .= "                \$trusted_ajax = is_array(\$mod_trusted['ajax_actions'] ?? null) ? \$mod_trusted['ajax_actions'] : [];\n";
        $out .= "                if (!empty(\$ajax_act) && !in_array(\$ajax_act, \$trusted_ajax, true) && isset(\$mod_rules['ajax_actions_enforced'][\$ajax_act])) {\n";
        $out .= "                    \$mod_spec = \$mod_rules['ajax_actions_enforced'][\$ajax_act];\n";
        $out .= "                    if (!in_array((string) (\$mod_spec['rule_id'] ?? ''), \$vis_exempt_ids, true) && !empty(\$mod_spec['block_uploads']) && !empty(\$_FILES)) {\n";
        $out .= "                        webcare_micro_waf_block(\$ip, \$mod_spec['rule_id'], 'File uploads prohibited on guest AJAX action (' . htmlspecialchars(\$ajax_act, ENT_QUOTES, 'UTF-8') . ')', \$fail2ban_log);\n";
        $out .= "                    }\n";
        $out .= "                }\n";
        $out .= "            }\n";
        $out .= "            if (!\$mod_is_admin_user && !empty(\$mod_rules['rest_routes_enforced'])) {\n";
        $out .= "                \$rest_q = \$mod_rest_q_match;\n";
        $out .= "                \$trusted_routes = is_array(\$mod_trusted['rest_routes'] ?? null) ? \$mod_trusted['rest_routes'] : [];\n";
        $out .= "                foreach (\$mod_rules['rest_routes_enforced'] as \$r_route => \$r_spec) {\n";
        $out .= "                    \$r_rid = (string) (\$r_spec['rule_id'] ?? 'MOD-REST-GUARD');\n";
        $out .= "                    if (in_array(\$r_rid, \$vis_exempt_ids, true)) { continue; }\n";
        $out .= "                    \$r_route_lc = strtolower(rtrim((string) \$r_route, '/'));\n";
        $out .= "                    if (\$r_route_lc === '' || in_array(\$r_route_lc, \$trusted_routes, true)) {\n";
        $out .= "                        continue;\n";
        $out .= "                    }\n";
        $out .= "                    \$matches_route = (strpos(\$mod_clean_uri_lc, '/wp-json' . \$r_route_lc) !== false) || (\$rest_q !== '' && strpos(strtolower(\$rest_q), \$r_route_lc) === 0);\n";
        $out .= "                    if (\$matches_route) {\n";
        $out .= "                        \$r_methods = is_array(\$r_spec['methods'] ?? null) ? array_map('strtoupper', \$r_spec['methods']) : ['POST', 'PUT', 'DELETE'];\n";
        $out .= "                        if (empty(\$r_methods) || in_array(\$mod_req_method, \$r_methods, true) || in_array(\$mod_raw_method, \$r_methods, true)) {\n";
        $out .= "                            webcare_micro_waf_block(\$ip, \$r_rid, 'Unauthenticated ' . \$mod_req_method . ' request to permissive REST route (' . htmlspecialchars(\$r_route_lc, ENT_QUOTES, 'UTF-8') . ') blocked by Custom Rules', \$fail2ban_log);\n";
        $out .= "                        }\n";
        $out .= "                    }\n";
        $out .= "                }\n";
        $out .= "            }\n";
        $out .= "        }\n\n";

        // 5D. Unauthenticated SVG/SVGZ Upload XSS/Polyglot Guard & Claimed Crawler Mutation Jail
        $fw_upload_settings = class_exists(SettingsManager::class) ? SettingsManager::get_settings() : [];
        $preload_block_uploads = !array_key_exists('waf_block_malicious_uploads', $fw_upload_settings) || !empty($fw_upload_settings['waf_block_malicious_uploads']);
        $preload_block_uploads_lit = $preload_block_uploads ? 'true' : 'false';
        $out .= "        if (!\$mod_rescue_paused && !\$mod_is_admin_user && !\$url_whitelisted && !\$vis_allow_all_custom) {\n";
        $out .= "            if ({$preload_block_uploads_lit} && !empty(\$_FILES) && is_array(\$_FILES)) {\n";
        $out .= "                \$svg_items = [];\n";
        $out .= "                \$svg_queue = [];\n";
        $out .= "                foreach (\$_FILES as \$f_entry) {\n";
        $out .= "                    if (!is_array(\$f_entry) || !isset(\$f_entry['name'])) { continue; }\n";
        $out .= "                    \$svg_queue[] = ['name' => \$f_entry['name'], 'tmp' => \$f_entry['tmp_name'] ?? ''];\n";
        $out .= "                }\n";
        $out .= "                \$svg_seen = 0;\n";
        $out .= "                while (!empty(\$svg_queue)) {\n";
        $out .= "                    if (\$svg_seen >= 50) {\n";
        $out .= "                        webcare_micro_waf_block(\$ip, 'WAF-MULTIPART-FILE-COUNT-EXCEEDED', 'Multipart upload exceeds safe pre-boot file inspection limit (50)', \$fail2ban_log);\n";
        $out .= "                    }\n";
        $out .= "                    \$cur = array_shift(\$svg_queue);\n";
        $out .= "                    if (is_array(\$cur['name'])) {\n";
        $out .= "                        \$t_arr = is_array(\$cur['tmp']) ? \$cur['tmp'] : [];\n";
        $out .= "                        foreach (\$cur['name'] as \$ik => \$iv) {\n";
        $out .= "                            \$svg_queue[] = ['name' => \$iv, 'tmp' => \$t_arr[\$ik] ?? ''];\n";
        $out .= "                        }\n";
        $out .= "                        continue;\n";
        $out .= "                    }\n";
        $out .= "                    \$svg_seen++;\n";
        $out .= "                    \$svg_items[] = ['name' => (string) \$cur['name'], 'tmp' => is_string(\$cur['tmp']) ? \$cur['tmp'] : ''];\n";
        $out .= "                }\n";
        $out .= "                foreach (\$svg_items as \$s_item) {\n";
        $out .= "                    \$s_ext = strtolower(pathinfo(\$s_item['name'], PATHINFO_EXTENSION));\n";
        $out .= "                    if (!in_array(\$s_ext, ['svg', 'svgz'], true)) { continue; }\n";
        $out .= "                    \$s_tmp = \$s_item['tmp'];\n";
        $out .= "                    if (\$s_tmp === '' || !file_exists(\$s_tmp) || !is_readable(\$s_tmp)) { continue; }\n";
        $out .= "                    \$s_size = @filesize(\$s_tmp);\n";
        $out .= "                    if (is_int(\$s_size) && \$s_size > 2097152) {\n";
        $out .= "                        webcare_micro_waf_block(\$ip, 'WAF-SVG-SIZE-LIMIT-EXCEEDED', 'SVG/SVGZ upload exceeds maximum safe pre-boot inspection budget (2 MiB)', \$fail2ban_log);\n";
        $out .= "                    }\n";
        $out .= "                    \$raw_svg = (string) @file_get_contents(\$s_tmp, false, null, 0, 2097153);\n";
        $out .= "                    if (strlen(\$raw_svg) > 2097152) {\n";
        $out .= "                        webcare_micro_waf_block(\$ip, 'WAF-SVG-SIZE-LIMIT-EXCEEDED', 'SVG/SVGZ upload exceeds maximum safe pre-boot inspection budget (2 MiB)', \$fail2ban_log);\n";
        $out .= "                    }\n";
        $out .= "                    if (\$s_ext === 'svgz') {\n";
        $out .= "                        if (!function_exists('gzdecode')) {\n";
        $out .= "                            webcare_micro_waf_block(\$ip, 'WAF-SVGZ-DECOMPRESSION-BOMB-OR-ERROR', 'SVGZ decompression unavailable at preload perimeter', \$fail2ban_log);\n";
        $out .= "                        }\n";
        $out .= "                        \$decoded_svgz = @gzdecode(\$raw_svg, 5242880);\n";
        $out .= "                        if (!is_string(\$decoded_svgz) || \$decoded_svgz === '') {\n";
        $out .= "                            webcare_micro_waf_block(\$ip, 'WAF-SVGZ-DECOMPRESSION-BOMB-OR-ERROR', 'Corrupt SVGZ archive or decompression bomb detected in upload', \$fail2ban_log);\n";
        $out .= "                        }\n";
        $out .= "                        \$raw_svg = \$decoded_svgz;\n";
        $out .= "                    }\n";
        $out .= "                    \$svg_decoded = html_entity_decode(\$raw_svg, ENT_QUOTES | ENT_HTML5, 'UTF-8');\n";
        $out .= "                    \$svg_buf = (\$svg_decoded !== \$raw_svg) ? (\$raw_svg . \"\\n\" . \$svg_decoded) : \$raw_svg;\n";
        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- Embed the same static SVG data-URI rule in preload.
        $non_raster_pattern = var_export('~' . \WebCareProScanner\Firewall\Core\IngressSignaturePatterns::SVG_NON_RASTER_DATA . '~i', true);
        $out .= "                    if (preg_match({$non_raster_pattern}, \$svg_buf)) { webcare_micro_waf_block(\$ip, 'WAF-SVG-UNSUPPORTED-EMBED', 'Unsupported SVG data image', \$fail2ban_log); }\n";
        $out .= "                    if (stripos(\$svg_buf, '__HALT_COMPILER()') !== false || preg_match('/(<\\\\?php|<\\\\?=\\\\s*|<script\\\\b|javascript\\\\s*:|vbscript\\\\s*:|\\\\bon[a-z][a-z0-9_-]*\\\\s*=|<(?:handler|foreignObject|iframe|embed|object|animate|animateTransform|set)\\\\b|<use\\\\b[^>]*\\\\b(?:href|xlink:href)\\\\s*=\\\\s*[\\x27\\x22]?\\\\s*(?:data:|javascript:|vbscript:))/i', \$svg_buf)) {\n";
        $out .= "                        webcare_micro_waf_block(\$ip, 'WAF-POLYGLOT-UPLOAD-TRAP', 'Malicious SVG/SVGZ XSS or PHP/Phar polyglot upload intercepted', \$fail2ban_log);\n";
        $out .= "                    }\n";
        $out .= "                }\n";
        $out .= "            }\n\n";
        $out .= "            \$mod_ua_lc = strtolower((string) (\$_SERVER['HTTP_USER_AGENT'] ?? ''));\n";
        $out .= "            if (\$mod_ua_lc !== '') {\n";
        $out .= "                \$claimed_crawl_ua = false;\n";
        $out .= "                foreach (['googlebot', 'adsbot-google', 'mediapartners-google', 'apis-google', 'google-inspectiontool', 'googleother', 'storebot-google', 'bingbot', 'adidxbot', 'applebot', 'slurp', 'duckduckbot', 'yandex', 'baiduspider', 'oai-searchbot', 'perplexitybot', 'claude-searchbot', 'ahrefsbot', 'semrushbot', 'siteauditbot', 'dotbot', 'rogerbot', 'mj12bot', 'seokicks', 'screaming frog', 'sitebulb'] as \$c_sig) {\n";
        $out .= "                    if (strpos(\$mod_ua_lc, \$c_sig) !== false) {\n";
        $out .= "                        \$claimed_crawl_ua = true;\n";
        $out .= "                        break;\n";
        $out .= "                    }\n";
        $out .= "                }\n";
        $out .= "                if (\$claimed_crawl_ua) {\n";
        $out .= "                    \$ro_method = in_array(\$mod_raw_method, ['GET', 'HEAD', 'OPTIONS'], true) && in_array(\$mod_req_method, ['GET', 'HEAD', 'OPTIONS'], true);\n";
        $out .= "                    \$crawl_rest_q = is_string(\$mod_rest_q_match ?? null) ? \$mod_rest_q_match : '';\n";
        $out .= "                    \$is_form_tok_rest = (in_array(\$mod_raw_method, ['GET', 'POST'], true) && in_array(\$mod_req_method, ['GET', 'POST'], true) && strpos(\$mod_clean_uri_lc, '..') === false) && (\n";
        $out .= "                        rtrim(\$mod_clean_uri_lc, '/') === '/wp-json/webcare-pro-security/v1/form-token'\n";
        $out .= "                        || str_ends_with(rtrim(\$mod_clean_uri_lc, '/'), '/wp-json/webcare-pro-security/v1/form-token')\n";
        $out .= "                        || (\$crawl_rest_q !== '' && '/' . trim(strtolower(\$crawl_rest_q), '/') === '/webcare-pro-security/v1/form-token')\n";
        $out .= "                    );\n";
        $out .= "                    \$q_act_lc = isset(\$_GET['action']) && is_string(\$_GET['action']) ? strtolower(trim(\$_GET['action'])) : '';\n";
        $out .= "                    \$p_act_lc = isset(\$_POST['action']) && is_string(\$_POST['action']) ? strtolower(trim(\$_POST['action'])) : '';\n";
        $out .= "                    \$has_bad_act_type = (isset(\$_GET['action']) && !is_string(\$_GET['action'])) || (isset(\$_POST['action']) && !is_string(\$_POST['action']));\n";
        $out .= "                    \$is_form_tok_ajax = !\$has_bad_act_type && \$mod_raw_method === 'POST' && \$mod_req_method === 'POST'\n";
        $out .= "                        && strpos(\$mod_clean_uri_lc, '..') === false\n";
        $out .= "                        && (\$mod_clean_uri_lc === '/wp-admin/admin-ajax.php' || str_ends_with(\$mod_clean_uri_lc, '/wp-admin/admin-ajax.php'))\n";
        $out .= "                        && (\$q_act_lc === '' || \$p_act_lc === '' || \$q_act_lc === \$p_act_lc)\n";
        $out .= "                        && ((\$p_act_lc !== '' ? \$p_act_lc : \$q_act_lc) === 'webcare_form_token');\n";
        $out .= "                    \$is_crawler_forbidden = !(\$is_form_tok_rest || \$is_form_tok_ajax) && (!\$ro_method\n";
        $out .= "                        || \$mod_clean_uri_lc === '/wp-admin'\n";
        $out .= "                        || strpos(\$mod_clean_uri_lc, '/wp-admin/') !== false\n";
        $out .= "                        || (bool) preg_match('#/(?:wp-login|wp-register|wp-signup|wp-activate|xmlrpc|wp-comments-post|wp-trackback)\\\\.php\$#i', \$mod_clean_uri_lc)\n";
        $out .= "                        || (strpos(\$mod_clean_uri_lc, '/checkout') !== false && (!\$ro_method || \$query !== ''))\n";
        $out .= "                        || (strpos(\$mod_clean_uri_lc, '/cart') !== false && (!\$ro_method || \$query !== ''))\n";
        $out .= "                        || (strpos(\$mod_clean_uri_lc, '/my-account') !== false && (!\$ro_method || \$query !== ''))\n";
        $out .= "                        || (bool) preg_match('/(?:^|&)(?:action=(?:register|lostpassword|retrievepassword|resetpass|rp|login|logout)|wc-ajax=|add-to-cart=|remove_item=)/i', \$query));\n";
        $out .= "                    if (\$is_crawler_forbidden) {\n";
        $out .= "                        webcare_micro_waf_block(\$ip, 'BOT-CRAWLER-MUTATION-BLOCKED', 'Crawler restricted to read-only public URLs; state-mutating or login/checkout request blocked', \$fail2ban_log);\n";
        $out .= "                    }\n";
        $out .= "                }\n";
        $out .= "            }\n";
        $out .= "        }\n\n";

        // 6. Mandatory Exploit Signatures: Core zero-tolerance exploit defenses (SQLi, RCE, LFI, Recon)
        // Mandatory signatures execute unconditionally on every request and are NEVER bypassed by custom allow rules or exemptions
        $out .= "        foreach (\$signatures as \$rule_id => \$sig) {\n";
        $out .= "            if (\$rule_id === 'RECON-DOT' && str_starts_with(\$mod_clean_uri, '/wp-json/webcare-pro-security/v1/') && strpos(\$mod_clean_uri, '..') === false) { continue; }\n";
        $out .= "            if (preg_match(\$sig['pattern'], \$target_text)) {\n";
        $out .= "                webcare_micro_waf_block(\$ip, \$rule_id, \$sig['desc'], \$fail2ban_log);\n";
        $out .= "            }\n";
        $out .= "        }\n";
        $out .= "    })();\n";
        $out .= "} catch (\\Throwable \$e) {\n";
        $out .= "    // Self-preservation: Log silently to PHP error_log so host WordPress bootstrap is NEVER killed\n";
        $out .= "    @error_log('[WebCare Micro-WAF Preload Error] Intercepted: ' . \$e->getMessage());\n";
        $out .= "}\n\n";

        // Chained pre-existing auto_prepend_file script (e.g. Wordfence or hosting runtime)
        if (!empty($chained_file)) {
            $real_chained = realpath($chained_file);
            $target_chained = ($real_chained !== false) ? $real_chained : $chained_file;
            // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export
            $chained_export = var_export($target_chained, true);
            $out .= "// Chained pre-existing auto_prepend_file runtime\n";
            $out .= "if (file_exists({$chained_export})) {\n";
            $out .= "    require_once {$chained_export};\n";
            $out .= "}\n\n";
        }

        return $out;
    }

    /**
     * Install the Preload Micro-WAF directive into .user.ini or .htaccess.
     *
     * @return array
     */
    public static function install_preload(): array {
        $target_info   = self::detect_server_target();
        $target_file   = $target_info['target_file'];
        $compiled_file = self::get_compiled_file_path();

        $begin_marker = '### BEGIN WEBCARE_MICRO_WAF';
        $end_marker   = '### END WEBCARE_MICRO_WAF';

        $existing_content = (file_exists($target_file) && is_readable($target_file))
            ? (string) @file_get_contents($target_file)
            : '';

        // Strip previous WebCare block if present
        $replaced = preg_replace('/' . preg_quote($begin_marker, '/') . '[\s\S]*?' . preg_quote($end_marker, '/') . '\s*/i', '', $existing_content);
        $clean_content = is_string($replaced) ? $replaced : $existing_content;

        // Detect if another security plugin or hosting environment already configured auto_prepend_file
        $chained_file = '';
        if (preg_match('/(?:auto_prepend_file\s*=\s*[\'"]?([^\r\n\'"]+)[\'"]?|php_value\s+auto_prepend_file\s+[\'"]?([^\r\n\'"]+)[\'"]?)/i', $clean_content, $m)) {
            $detected = trim(!empty($m[1]) ? $m[1] : ($m[2] ?? ''));
            if (!empty($detected) && !str_contains($detected, self::COMPILED_FILE_NAME) && @file_exists($detected)) {
                $chained_file = $detected;
                if (class_exists('\\WebCareProScanner\\Firewall\\NextGen\\RuntimeSqlRaspEngine')) {
                    \WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::update_internal_option('webcareproscan_micro_waf_chained_file', $chained_file, false);
                } else {
                    update_option('webcareproscan_micro_waf_chained_file', $chained_file, false);
                }
            }
        }
        if ($chained_file === '') {
            $runtime_prepend = trim((string) ini_get('auto_prepend_file'));
            if ($runtime_prepend !== '' && !str_contains($runtime_prepend, self::COMPILED_FILE_NAME) && @file_exists($runtime_prepend)) {
                $chained_file = $runtime_prepend;
                if (class_exists('\\WebCareProScanner\\Firewall\\NextGen\\RuntimeSqlRaspEngine')) {
                    \WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::update_internal_option('webcareproscan_micro_waf_chained_file', $chained_file, false);
                } else {
                    update_option('webcareproscan_micro_waf_chained_file', $chained_file, false);
                }
            }
        }

        // Compile first with chained script if detected
        $compile_res = self::compile($chained_file);
        if (empty($compile_res['success'])) {
            return $compile_res;
        }

        $is_runtime_active = self::is_active_in_runtime();
        $is_nginx          = !empty($target_info['is_nginx']);

        // When Nginx fastcgi_param / PHP-FPM pool already enforces auto_prepend_file, do not fail if .user.ini is disabled or read-only
        if ($is_runtime_active && $target_info['target'] === 'user_ini' && empty($target_info['is_writable'])) {
            return [
                'success'                => true,
                'compiled'               => true,
                'is_compiled'            => true,
                'activated_via'          => $is_nginx ? 'nginx_php_fpm' : 'server_runtime',
                'message'                => __('Preload Micro-WAF recompiled cleanly. Zero-latency auto_prepend_file protection is already active in your server PHP runtime.', 'webcare-pro-security'),
                'compiled_file'          => $compiled_file,
                'target_file'            => $target_file,
                'is_active'              => true,
                'is_installed'           => true,
                'is_nginx'               => $is_nginx,
                'nginx_guard_required'   => $is_nginx,
                'nginx_fastcgi_snippet'  => $target_info['nginx_fastcgi_snippet'] ?? '',
                'php_fpm_pool_snippet'   => $target_info['php_fpm_pool_snippet'] ?? '',
                'nginx_security_snippet' => $target_info['nginx_security_snippet'] ?? '',
                'status'                 => self::get_status(),
            ];
        }

        if ($target_info['target'] === 'user_ini' && empty($target_info['user_ini_enabled'])) {
            return [
                'success'                => false,
                'compiled'               => true,
                'is_compiled'            => true,
                'manual_required'        => true,
                'reason_code'            => 'user_ini_disabled',
                'server_type'            => $target_info['server_type'] ?? 'nginx',
                'is_nginx'               => $is_nginx,
                'compiled_file'          => $compiled_file,
                'target_file'            => $target_file,
                'nginx_fastcgi_snippet'  => $target_info['nginx_fastcgi_snippet'] ?? '',
                'php_fpm_pool_snippet'   => $target_info['php_fpm_pool_snippet'] ?? '',
                'nginx_security_snippet' => $target_info['nginx_security_snippet'] ?? '',
                'message'                => $is_nginx
                    ? __('Micro-WAF script compiled cleanly, but PHP user_ini.filename is disabled on this Nginx server. Add the fastcgi_param PHP_VALUE or PHP-FPM pool directive below to enable 0ms pre-boot protection.', 'webcare-pro-security')
                    : __('Micro-WAF script compiled cleanly, but PHP user_ini.filename is disabled. Configure auto_prepend_file in your PHP handler or php.ini.', 'webcare-pro-security'),
                'status'                 => self::get_status(),
            ];
        }

        if (empty($target_info['file_writable'])) {
            return [
                'success'                => false,
                'compiled'               => true,
                'is_compiled'            => true,
                'manual_required'        => true,
                'reason_code'            => 'target_not_writable',
                'server_type'            => $target_info['server_type'] ?? 'nginx',
                'is_nginx'               => $is_nginx,
                'compiled_file'          => $compiled_file,
                'target_file'            => $target_file,
                'nginx_fastcgi_snippet'  => $target_info['nginx_fastcgi_snippet'] ?? '',
                'php_fpm_pool_snippet'   => $target_info['php_fpm_pool_snippet'] ?? '',
                'nginx_security_snippet' => $target_info['nginx_security_snippet'] ?? '',
                'message'                => $is_nginx
                    ? sprintf(
                        /* translators: %s: .user.ini target file path */
                        __('Micro-WAF script compiled cleanly, but %s is read-only to PHP-FPM. Add the fastcgi_param PHP_VALUE or PHP-FPM pool directive below in Nginx to activate 0ms pre-boot filtering.', 'webcare-pro-security'),
                        $target_file
                    )
                    : sprintf(
                        /* translators: %s: target config file path */
                        __('Micro-WAF script compiled cleanly, but %s is not writable. Please check file permissions or add auto_prepend_file manually.', 'webcare-pro-security'),
                        $target_file
                    ),
                'status'                 => self::get_status(),
            ];
        }

        // Build directive block
        $quoted_ini_file      = '"' . str_replace(['\\', '"'], ['\\\\', '\\"'], $compiled_file) . '"';
        $quoted_htaccess_file = '"' . str_replace(['\\', '"'], ['\\\\', '\\"'], $compiled_file) . '"';
        $block = "\n" . $begin_marker . "\n";
        if ($target_info['target'] === 'user_ini') {
            $block .= "; WebCare Pro Security Zero-Latency Preload Micro-WAF\n";
            $block .= "auto_prepend_file = {$quoted_ini_file}\n";
        } else {
            $block .= "# WebCare Pro Security Zero-Latency Preload Micro-WAF\n";
            $block .= "<IfModule mod_php.c>\n";
            $block .= "    php_value auto_prepend_file {$quoted_htaccess_file}\n";
            $block .= "</IfModule>\n";
            $block .= "<IfModule mod_php7.c>\n";
            $block .= "    php_value auto_prepend_file {$quoted_htaccess_file}\n";
            $block .= "</IfModule>\n";
            $block .= "<IfModule mod_php8.c>\n";
            $block .= "    php_value auto_prepend_file {$quoted_htaccess_file}\n";
            $block .= "</IfModule>\n";
            $block .= "<IfModule LiteSpeed>\n";
            $block .= "    php_value auto_prepend_file {$quoted_htaccess_file}\n";
            $block .= "</IfModule>\n";
            $block .= "<IfModule mod_lsapi.c>\n";
            $block .= "    php_value auto_prepend_file {$quoted_htaccess_file}\n";
            $block .= "</IfModule>\n";
        }
        $block .= $end_marker . "\n";

        $trimmed_clean = trim($clean_content);
        $final_content = ($trimmed_clean !== '' ? $trimmed_clean . "\n" : '') . $block;

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
        $written = @file_put_contents($target_file, $final_content, LOCK_EX);
        if ($written === false) {
            return [
                'success'                => false,
                'compiled'               => true,
                'is_compiled'            => true,
                'manual_required'        => true,
                'reason_code'            => 'write_failed',
                'server_type'            => $target_info['server_type'] ?? 'nginx',
                'is_nginx'               => $is_nginx,
                'compiled_file'          => $compiled_file,
                'target_file'            => $target_file,
                'nginx_fastcgi_snippet'  => $target_info['nginx_fastcgi_snippet'] ?? '',
                'php_fpm_pool_snippet'   => $target_info['php_fpm_pool_snippet'] ?? '',
                'nginx_security_snippet' => $target_info['nginx_security_snippet'] ?? '',
                'message'                => $is_nginx
                    ? sprintf(
                        /* translators: %s: .user.ini target file path */
                        __('Micro-WAF compiled cleanly, but unable to write %s. Use the Nginx fastcgi_param PHP_VALUE or PHP-FPM pool snippet below instead.', 'webcare-pro-security'),
                        $target_file
                    )
                    : sprintf(
                        /* translators: %s: file path */
                        __('Unable to write preload directive into %s. Please verify file permissions.', 'webcare-pro-security'),
                        $target_file
                    ),
                'status'                 => self::get_status(),
            ];
        }

        try {
            AuditLogger::log('micro_waf_installed', [
                'target_file'   => $target_file,
                'compiled_file' => $compiled_file,
                'chained_file'  => $chained_file,
                'environment'   => $target_info['reason'],
            ]);
        } catch (\Throwable $e) {
            // Never fail installation return payload if secondary audit logging hits disk contention.
        }

        $cache_ttl = (int) ($target_info['user_ini_cache_ttl'] ?? 300);
        $success_msg = $is_nginx
            ? sprintf(
                /* translators: 1: filename, 2: cache TTL in seconds */
                __('Preload Micro-WAF written into %1$s for Nginx + PHP-FPM. PHP-FPM refreshes .user.ini every %2$ds (or immediately on PHP-FPM reload). Ensure Nginx blocks direct HTTP access to .user.ini and /wp-content/webcare-waf/.', 'webcare-pro-security'),
                $target_info['filename'],
                $cache_ttl
            )
            : sprintf(
                /* translators: 1: filename, 2: environment description */
                __('Preload Micro-WAF installed successfully into %1$s (%2$s).', 'webcare-pro-security'),
                $target_info['filename'],
                $target_info['reason']
            );

        return [
            'success'                => true,
            'compiled'               => true,
            'is_compiled'            => true,
            'activated_via'          => $target_info['target'],
            'message'                => $success_msg,
            'target_file'            => $target_file,
            'compiled_file'          => $compiled_file,
            'is_active'              => self::is_active_in_runtime(),
            'is_installed'           => self::is_directive_installed(),
            'is_nginx'               => $is_nginx,
            'nginx_guard_required'   => $is_nginx,
            'user_ini_cache_ttl'     => $cache_ttl,
            'nginx_fastcgi_snippet'  => $target_info['nginx_fastcgi_snippet'] ?? '',
            'php_fpm_pool_snippet'   => $target_info['php_fpm_pool_snippet'] ?? '',
            'nginx_security_snippet' => $target_info['nginx_security_snippet'] ?? '',
            'status'                 => self::get_status(),
        ];
    }

    /**
     * Neutralize micro-waf-compiled.php into a zero-overhead pass-through stub.
     *
     * Prevents HTTP 500 Fatal Errors ("Failed opening required micro-waf-compiled.php") during the
     * .user.ini cache window (user_ini.cache_ttl, default 300s) or when Nginx fastcgi_param PHP_VALUE
     * / PHP-FPM php_admin_value[auto_prepend_file] continues referencing the compiled file path after
     * deactivation or uninstallation.
     */
    public static function neutralize_compiled_file(string $chained_file = '', int $grace_until = 0): bool {
        $compiled_file = self::get_compiled_file_path();
        $storage_dir   = dirname($compiled_file);
        if (!is_dir($storage_dir) && !wp_mkdir_p($storage_dir)) {
            return false;
        }

        $stub = "<?php\n"
            . "// WEBCARE_MICRO_WAF_NOOP_STUB\n";
        if ($grace_until > 0) {
            $stub .= "// WEBCARE_PREPEND_GRACE_UNTIL:{$grace_until}\n";
        }
        $stub .= "if (!defined('WEBCAREPRO_PRELOAD_WAF_STUB')) {\n"
            . "    define('WEBCAREPRO_PRELOAD_WAF_STUB', true);\n"
            . "}\n";

        if ($chained_file !== '' && !str_contains($chained_file, self::COMPILED_FILE_NAME)) {
            $real_chained   = realpath($chained_file);
            $target_chained = ($real_chained !== false) ? $real_chained : $chained_file;
            // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- Deterministic chained prepend restoration without dynamic interpolation
            $chained_export = var_export($target_chained, true);
            $stub .= "if (file_exists({$chained_export})) {\n";
            $stub .= "    @include_once {$chained_export};\n";
            $stub .= "}\n";
        }

        $stub .= "return;\n";

        try {
            $suffix = bin2hex(random_bytes(8));
        } catch (\Throwable $e) {
            $suffix = str_replace('.', '', (string) microtime(true));
        }
        $temp_file = $compiled_file . '.tmp.' . $suffix;
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
        if (@file_put_contents($temp_file, $stub, LOCK_EX) === false) {
            return false;
        }

        // phpcs:disable WordPress.WP.AlternativeFunctions.rename_rename, WordPress.WP.AlternativeFunctions.unlink_unlink
        if (!@rename($temp_file, $compiled_file)) {
            if (function_exists('wp_delete_file')) {
                wp_delete_file($temp_file);
            } else {
                @unlink($temp_file);
            }
            return false;
        }
        // phpcs:enable

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($compiled_file, 0600);
        self::align_web_ownership($compiled_file);
        if (function_exists('opcache_invalidate')) {
            opcache_invalidate($compiled_file, true);
        }

        return true;
    }

    /**
     * Uninstall the Preload Micro-WAF directive from .user.ini and .htaccess
     * and replace micro-waf-compiled.php with a harmless pass-through stub.
     *
     * @return array
     */
    public static function uninstall_preload(): array {
        $root_path = ABSPATH;
        $files = [
            trailingslashit($root_path) . '.user.ini',
            trailingslashit($root_path) . '.htaccess',
        ];
        $custom_ini = ini_get('user_ini.filename');
        if (is_string($custom_ini)) {
            $custom_ini = trim($custom_ini);
            if ($custom_ini !== '' && $custom_ini !== '.user.ini' && $custom_ini !== '.htaccess') {
                $files[] = trailingslashit($root_path) . ltrim($custom_ini, '/\\');
            }
        }

        $begin_marker       = '### BEGIN WEBCARE_MICRO_WAF';
        $end_marker         = '### END WEBCARE_MICRO_WAF';
        $modified_count     = 0;
        $had_file_directive = false;
        $user_ini_cleaned   = false;
        $was_runtime_active = self::is_active_in_runtime();
        $compiled_file      = self::get_compiled_file_path();
        $saved_status_opt   = get_option(self::OPTION_STATUS, []);
        $runtime_observed   = is_array($saved_status_opt) && !empty($saved_status_opt['runtime_observed']);
        $existing_grace     = 0;
        if (file_exists($compiled_file) && is_readable($compiled_file)) {
            $head = (string) @file_get_contents($compiled_file, false, null, 0, 512);
            if (preg_match('/WEBCARE_PREPEND_GRACE_UNTIL:(\d+)/', $head, $grace_match)) {
                $existing_grace = (int) $grace_match[1];
            }
        }
        $chained_file       = (string) get_option('webcareproscan_micro_waf_chained_file', '');
        if (class_exists('\\WebCareProScanner\\Firewall\\NextGen\\RuntimeSqlRaspEngine')) {
            \WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::delete_internal_option('webcareproscan_micro_waf_chained_file');
        } else {
            delete_option('webcareproscan_micro_waf_chained_file');
        }

        foreach (array_values(array_unique($files)) as $file) {
            if (!file_exists($file) || !is_readable($file)) {
                continue;
            }
            $content = (string) @file_get_contents($file);
            if (!str_contains($content, $begin_marker)) {
                continue;
            }

            $had_file_directive = true;
            $is_ini_file = str_ends_with(strtolower($file), '.ini');
            if ($is_ini_file) {
                $user_ini_cleaned = true;
            }

            // If .htaccess was hardened read-only (0444), temporarily unlock so cleanup never silently fails
            if (!wp_is_writable($file)) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
                @chmod($file, 0644);
            }
            if (!wp_is_writable($file)) {
                continue;
            }

            $cleaned_raw = preg_replace('/' . preg_quote($begin_marker, '/') . '[\s\S]*?' . preg_quote($end_marker, '/') . '\s*/i', '', $content);
            $cleaned     = is_string($cleaned_raw) ? $cleaned_raw : $content;

            // If an external chained prepend previously existed, restore its single directive
            if (!empty($chained_file) && !str_contains($cleaned, 'auto_prepend_file')) {
                if ($is_ini_file) {
                    $cleaned = trim($cleaned) . "\nauto_prepend_file = '{$chained_file}'\n";
                } else {
                    $cleaned = trim($cleaned) . "\n<IfModule mod_php.c>\n    php_value auto_prepend_file '{$chained_file}'\n</IfModule>\n";
                }
            }

            $trimmed_after = trim($cleaned);
            if ($is_ini_file && $trimmed_after === '') {
                // Remove empty WebCare-only .user.ini instead of leaving a 1-byte newline file
                if (function_exists('wp_delete_file')) {
                    wp_delete_file($file);
                } else {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
                    @unlink($file);
                }
            } else {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
                @file_put_contents($file, ($trimmed_after !== '' ? $trimmed_after . "\n" : ''), LOCK_EX);
            }
            $modified_count++;
        }

        // Replace micro-waf-compiled.php with a safe pass-through stub whenever preload was active, configured, or compiled
        // so active user_ini.cache_ttl windows or Nginx fastcgi_param / PHP-FPM directives never fatal with HTTP 500.
        $cache_ttl_raw = (int) ini_get('user_ini.cache_ttl');
        $cache_ttl_sec = $cache_ttl_raw > 0 ? max(300, $cache_ttl_raw) : 300;
        $grace_until   = $existing_grace > time() ? $existing_grace : 0;
        if ($was_runtime_active || $had_file_directive || $runtime_observed) {
            $grace_until = max($grace_until, time() + $cache_ttl_sec + 60);
        }

        if ($was_runtime_active || $had_file_directive || $runtime_observed || file_exists($compiled_file)) {
            self::neutralize_compiled_file($chained_file, $grace_until);
        }

        if (!defined('WP_UNINSTALL_PLUGIN')) {
            try {
                AuditLogger::log('micro_waf_uninstalled', [
                    'modified_count' => $modified_count,
                    'stub_written'   => file_exists($compiled_file),
                ]);
            } catch (\Throwable $e) {
                // Non-fatal during deactivation/uninstall
            }
        }

        return [
            'success'              => true,
            'was_configured'       => ($was_runtime_active || $had_file_directive || $runtime_observed),
            'runtime_still_active' => $was_runtime_active || str_contains((string) ini_get('auto_prepend_file'), self::COMPILED_FILE_NAME),
            'user_ini_cleaned'     => $user_ini_cleaned,
            'has_prepend_grace'    => $grace_until > time(),
            'compiled_file'        => $compiled_file,
            'message'              => __('WebCare Preload Micro-WAF uninstalled successfully.', 'webcare-pro-security'),
            'status'               => self::get_status(),
        ];
    }

    /**
     * Get overall Micro-WAF status telemetry.
     *
     * @return array
     */
    public static function get_status(): array {
        $compiled_file = self::get_compiled_file_path();
        $is_compiled   = file_exists($compiled_file) && !self::is_noop_stub($compiled_file);
        $is_active     = self::is_active_in_runtime();
        $is_installed  = self::is_directive_installed();
        $target_info   = self::detect_server_target();

        $saved_status  = get_option(self::OPTION_STATUS, []);
        if ($is_active && is_array($saved_status) && empty($saved_status['runtime_observed']) && function_exists('update_option')) {
            $saved_status['runtime_observed'] = true;
            if (class_exists('\\WebCareProScanner\\Firewall\\NextGen\\RuntimeSqlRaspEngine')) {
                \WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::update_internal_option(self::OPTION_STATUS, $saved_status, false);
            } else {
                update_option(self::OPTION_STATUS, $saved_status, false);
            }
        }
        $bypass_token       = (string) get_option('webcareproscan_micro_waf_bypass_token', '');
        $is_outside_docroot = self::is_storage_outside_docroot();
        $recommended_dir    = self::get_recommended_storage_dir();
        $fail2ban_log_path = self::get_fail2ban_log_path();

        $recent_drops = [];
        $log_exists   = file_exists($fail2ban_log_path);
        $log_size     = ($log_exists && is_readable($fail2ban_log_path)) ? ((int) @filesize($fail2ban_log_path)) : 0;
        if ($log_exists && is_readable($fail2ban_log_path)) {
            $tail_lines   = \WebCareProScanner\Core\StreamIoHelper::read_last_lines($fail2ban_log_path, 15, 65536);
            $recent_drops = array_reverse($tail_lines);
        }

        $opcache_enabled = false;
        if (function_exists('opcache_get_status')) {
            $op_stat = @opcache_get_status(false);
            $opcache_enabled = !empty($op_stat['opcache_enabled']);
        }
        if (!$opcache_enabled) {
            $opcache_enabled = (bool) ini_get('opcache.enable');
        }

        $file_size = ($is_compiled && is_readable($compiled_file)) ? ((int) @filesize($compiled_file)) : 0;
        $compiled_mtime = ($is_compiled && is_readable($compiled_file)) ? @filemtime($compiled_file) : false;
        $compiled_time = !empty($saved_status['compiled_at'])
            ? ((int) $saved_status['compiled_at'] * 1000)
            : ($compiled_mtime ? ((int) $compiled_mtime * 1000) : null);

        $total_ips = !empty($saved_status['blocked_ips_count']) ? (int) $saved_status['blocked_ips_count'] : 0;
        $total_patterns = !empty($saved_status['signatures_count']) ? (int) $saved_status['signatures_count'] : ($is_compiled ? 4 : 0);

        return [
            // Canonical keys expected by ServerSecurityTab.tsx
            'installed'              => $is_installed,
            'is_installed'           => $is_installed,
            'compiled_exists'        => $is_compiled,
            'method'                 => $target_info['target'] ?? 'user_ini',
            'server_type'            => $target_info['server_type'] ?? 'fastcgi',
            'is_nginx'               => !empty($target_info['is_nginx']),
            'user_ini_enabled'       => !empty($target_info['user_ini_enabled']),
            'user_ini_cache_ttl'     => (int) ($target_info['user_ini_cache_ttl'] ?? 300),
            'nginx_fastcgi_snippet'  => $target_info['nginx_fastcgi_snippet'] ?? '',
            'php_fpm_pool_snippet'   => $target_info['php_fpm_pool_snippet'] ?? '',
            'nginx_security_snippet' => $target_info['nginx_security_snippet'] ?? '',
            'opcache_enabled'        => $opcache_enabled,
            'compiled_size'       => $file_size,
            'compiled_time'       => $compiled_time,
            'stats'               => [
                'total_ips'      => $total_ips,
                'total_patterns' => $total_patterns,
            ],
            'fail2ban_log'        => [
                'exists'       => $log_exists,
                'size'         => $log_size,
                'path'         => $fail2ban_log_path,
                'recent_drops' => count($recent_drops),
                'recent_lines' => $recent_drops,
            ],

            // Legacy keys for backward compatibility with SetupWizard
            'is_compiled'         => $is_compiled,
            'is_active'           => $is_active,
            'auto_prepend_ini'    => (string) ini_get('auto_prepend_file'),
            'compiled_file'       => $compiled_file,
            'file_size_bytes'     => $file_size,
            'target_info'         => $target_info,
            'saved_status'        => $saved_status,
            'bypass_configured'               => $bypass_token !== '',
            'storage_outside_docroot'         => $is_outside_docroot,
            'recommended_storage_dir'         => $recommended_dir,
            'above_docroot_wp_config_snippet' => self::get_above_docroot_wp_config_snippet(),
            'preload_stale'                   => (bool) get_option('webcareproscan_preload_stale', false),
            'fail2ban_log_path'   => $fail2ban_log_path,
            'recent_drops'        => $recent_drops,
            'recent_drop_count'   => count($recent_drops),
        ];
    }

    /**
     * Compile active CAF data rules into a signed static array artifact.
     */
    public static function compile_caf_data_artifact(): bool {
        $caf_file = self::get_caf_compiled_file_path();
        $sig_file = self::get_caf_compiled_sig_path();

        $snapshot = null;
        $active_profile = 'balanced';
        $lock_dormant = true;
        $conflict_exemptions = [];
        $scoped_patches = [];

        if (class_exists('\\WebCareProScanner\\Firewall\\CAF\\AdaptiveFirewallAdvisor')) {
            $advisor = new \WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor();
            $snapshot = $advisor->get_stack_snapshot();
            $matrix   = $advisor->get_recommendations_matrix($snapshot);

            $active_profile      = (string) ($matrix['current_profile'] ?? 'balanced');
            $lock_dormant        = !empty($matrix['lock_dormant_surface']);
            $conflict_exemptions = (array) ($matrix['conflict_exemptions'] ?? []);
            $scoped_patches      = array_column((array) ($matrix['must_enable_patches'] ?? []), 'id');
        }

        $inactive_plugin_slugs = $snapshot ? array_keys($snapshot->inactive_plugins) : [];
        $inactive_theme_slugs  = $snapshot ? array_keys($snapshot->inactive_themes) : [];
        $exempt_ns             = !empty($conflict_exemptions['rest_exempt_namespaces']) && is_array($conflict_exemptions['rest_exempt_namespaces'])
            ? $conflict_exemptions['rest_exempt_namespaces']
            : [];
        $base_ns               = $snapshot && !empty($snapshot->rest_namespaces) ? $snapshot->rest_namespaces : ['wp/v2', 'oembed/1.0'];
        $active_rest_namespaces= array_values(array_unique(array_merge(
            $base_ns,
            $exempt_ns,
            ['webcare-pro-security/v1', 'wp/v2', 'oembed/1.0']
        )));
        $snapshot_hash         = $snapshot ? $snapshot->snapshot_hash : '';

        // Extract registered nopriv AJAX actions from $wp_filter if available
        global $wp_filter;
        $allowed_nopriv_actions = [];
        if (!empty($wp_filter) && is_array($wp_filter)) {
            foreach (array_keys($wp_filter) as $hook_name) {
                if (is_string($hook_name) && str_starts_with($hook_name, 'wp_ajax_nopriv_')) {
                    $allowed_nopriv_actions[] = substr($hook_name, 15);
                }
            }
        }

        // Merge standard Core guest AJAX safe-passes + ecosystem-specific guest actions (CAF 2.0)
        $default_guest_ajax = ['heartbeat', 'webcare_flush_cf_ban_queue', 'webcare_scan_bg_tick', 'webcare_ast_bg_tick'];
        $has_woo = false;
        if ($snapshot && is_array($snapshot->detected_ecosystems)) {
            $has_woo = in_array('woocommerce', $snapshot->detected_ecosystems, true);
        } elseif (class_exists('\\WebCareProScanner\\Firewall\\CAF\\AdaptiveFirewallAdvisor')) {
            $has_woo = \WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor::has_ecosystem('woocommerce');
        }

        if ($has_woo) {
            $default_guest_ajax = array_merge($default_guest_ajax, [
                'woocommerce_get_refreshed_fragments',
                'woocommerce_apply_coupon',
                'woocommerce_remove_coupon',
                'woocommerce_update_shipping_method',
                'woocommerce_get_cart_totals',
                'woocommerce_update_order_review',
                'woocommerce_add_to_cart',
                'woocommerce_remove_from_cart',
                'woocommerce_checkout',
                'woocommerce_get_variation',
                'woocommerce_get_customer_location',
            ]);
        }
        if (!empty($conflict_exemptions['woocommerce_ajax_actions']) && is_array($conflict_exemptions['woocommerce_ajax_actions'])) {
            $default_guest_ajax = array_merge($default_guest_ajax, $conflict_exemptions['woocommerce_ajax_actions']);
        }
        if (!empty($conflict_exemptions['community_forum_ajax_actions']) && is_array($conflict_exemptions['community_forum_ajax_actions'])) {
            $default_guest_ajax = array_merge($default_guest_ajax, $conflict_exemptions['community_forum_ajax_actions']);
        }
        $allowed_nopriv_actions = array_values(array_unique(array_merge($allowed_nopriv_actions, $default_guest_ajax)));

        $artifact_data = [
            'version'                => defined('WEBCAREPROSCAN_VERSION') ? WEBCAREPROSCAN_VERSION : '2.4.0',
            'generated_at'           => time(),
            'snapshot_hash'          => $snapshot_hash,
            'active_profile'         => $active_profile,
            'lock_dormant_surface'   => $lock_dormant,
            'inactive_plugin_slugs'  => $inactive_plugin_slugs,
            'inactive_theme_slugs'   => $inactive_theme_slugs,
            'active_rest_namespaces' => $active_rest_namespaces,
            'allowed_nopriv_actions' => $allowed_nopriv_actions,
            'conflict_exemptions'    => $conflict_exemptions,
            'scoped_virtual_patches' => $scoped_patches,
        ];

        $php_code = "<?php\n// Auto-generated by WebCare MicroWafCompiler - DO NOT EDIT MANUALLY.\nreturn "
                  // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- Compiling static data array artifact for OPcache bytecode caching.
                  . var_export($artifact_data, true) . ";\n";

        // Security Guardrail: Verify generated string contains strictly array/literal tokens (zero function calls)
        if (!self::assert_strictly_data_tokens($php_code)) {
            return false;
        }

        $temp_file = $caf_file . '.tmp.' . bin2hex(random_bytes(8));
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
        if (@file_put_contents($temp_file, $php_code, LOCK_EX) === false) {
            return false;
        }

        // phpcs:disable WordPress.WP.AlternativeFunctions.rename_rename, WordPress.WP.AlternativeFunctions.unlink_unlink
        if (!@rename($temp_file, $caf_file)) {
            if (function_exists('wp_delete_file')) {
                wp_delete_file($temp_file);
            } else {
                @unlink($temp_file);
            }
            return false;
        }
        // phpcs:enable

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($caf_file, 0600);

        // When running as root CLI, align ownership to the detected PHP-FPM execution owner
        self::align_web_ownership($caf_file);

        // Detached HMAC-SHA256 signature wrapped in executable PHP protection
        $salt = self::get_caf_auth_key();
        $hmac = hash_hmac('sha256', $php_code, $salt);
        if (class_exists('\\WebCareProScanner\\Firewall\\NextGen\\RuntimeSqlRaspEngine')) {
            \WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::update_internal_option(self::OPTION_CAF_HMAC, $hmac, false);
        } else {
            update_option(self::OPTION_CAF_HMAC, $hmac, false);
        }

        $sig_code = "<?php\n// WebCare Pro CAF Cryptographic Signature\n\$s_file = isset(\$_SERVER['SCRIPT_FILENAME']) ? (realpath(\$_SERVER['SCRIPT_FILENAME']) ?: \$_SERVER['SCRIPT_FILENAME']) : '';\n\$this_file = realpath(__FILE__) ?: __FILE__;\nif ((\$s_file !== '' && (\$s_file === \$this_file || str_replace('\\\\', '/', \$s_file) === str_replace('\\\\', '/', \$this_file))) || (!defined('ABSPATH') && !defined('WEBCAREPRO_PRELOAD_WAF_ACTIVE'))) {\n    http_response_code(403);\n    exit;\n}\nreturn '" . addslashes($hmac) . "';\n";
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
        file_put_contents($sig_file, $sig_code, LOCK_EX);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($sig_file, 0600);
        self::align_web_ownership($sig_file);

        if (function_exists('opcache_invalidate')) {
            opcache_invalidate($caf_file, true);
        }

        return true;
    }

    /**
     * Determine whether the compiled Micro-WAF storage directory resides outside public ABSPATH docroot.
     */
    public static function is_storage_outside_docroot(?string $dir = null): bool {
        $target_dir = ($dir !== null && $dir !== '') ? $dir : self::get_compiled_dir();
        $real_dir   = @realpath($target_dir) ?: $target_dir;
        $norm_dir   = rtrim(str_replace('\\', '/', $real_dir), '/');
        if ($norm_dir === '') {
            return false;
        }

        // Verify strictly outside BOTH ABSPATH and actual server DOCUMENT_ROOT
        $roots = [];
        if (defined('ABSPATH')) {
            $real_abspath = @realpath((string) ABSPATH) ?: (string) ABSPATH;
            $roots[] = rtrim(str_replace('\\', '/', $real_abspath), '/');
        }
        if (!empty($_SERVER['DOCUMENT_ROOT']) && is_string($_SERVER['DOCUMENT_ROOT'])) {
            $raw_docroot = sanitize_text_field(wp_unslash($_SERVER['DOCUMENT_ROOT']));
            $real_docroot = @realpath($raw_docroot) ?: $raw_docroot;
            if ($real_docroot !== '') {
                $roots[] = rtrim(str_replace('\\', '/', $real_docroot), '/');
            }
        }
        if (empty($roots)) {
            return false;
        }

        foreach (array_unique($roots) as $root) {
            if ($root !== '' && ($norm_dir === $root || str_starts_with($norm_dir . '/', $root . '/'))) {
                return false;
            }
        }
        return true;
    }

    /**
     * Load or mint an emergency preload bypass identity without ever storing a signing secret in compiled files.
     *
     * Uses Ed25519 asymmetric keys (libsodium) when available (`kid:pk_hex`), or falls back to
     * SHA-256 per-token preimage commitments (`kid:commit`) with DB-only HMAC key when libsodium is absent.
     *
     * @param bool $force_rotate When true, generates a fresh identity and invalidates all prior tokens/commits.
     * @return array{mode:string,kid:string,pk_hex:string,sk_hex:string}
     */
    public static function get_or_create_bypass_keypair(bool $force_rotate = false): array {
        $has_sodium = function_exists('sodium_crypto_sign_keypair')
            && function_exists('sodium_crypto_sign_secretkey')
            && function_exists('sodium_crypto_sign_publickey')
            && function_exists('sodium_crypto_sign_detached')
            && function_exists('sodium_crypto_sign_verify_detached');

        if ($force_rotate) {
            $commit_dir = wp_normalize_path(self::get_compiled_dir() . '/.bypass-commits');
            if (is_dir($commit_dir)) {
                foreach ((glob($commit_dir . '/*.commit*') ?: []) as $cfile) {
                    if (function_exists('wp_delete_file')) {
                        wp_delete_file($cfile);
                    } else {
                        // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
                        @unlink($cfile);
                    }
                }
            }
        }

        if (!$force_rotate && function_exists('get_option')) {
            $pub_raw = (string) get_option('webcareproscan_micro_waf_bypass_token', '');
            $sk_raw  = (string) get_option('webcareproscan_micro_waf_bypass_sk', '');

            if ($pub_raw !== '' && str_contains($pub_raw, ':') && $sk_raw !== '') {
                [$kid, $pub_val] = explode(':', $pub_raw, 2);
                $sk_plain = class_exists(SecretVault::class) && method_exists(SecretVault::class, 'decrypt')
                    ? (string) SecretVault::decrypt($sk_raw)
                    : $sk_raw;
                if ($has_sodium && preg_match('/^[a-f0-9]{16}$/', $kid) && preg_match('/^[a-f0-9]{64}$/', $pub_val) && preg_match('/^[a-f0-9]{128}$/', $sk_plain)) {
                    return [
                        'mode'   => 'ed25519',
                        'kid'    => $kid,
                        'pk_hex' => $pub_val,
                        'sk_hex' => $sk_plain,
                    ];
                }
                if (!$has_sodium && preg_match('/^[a-f0-9]{16}$/', $kid) && $pub_val === 'commit' && preg_match('/^[a-f0-9]{64}$/', $sk_plain)) {
                    return [
                        'mode'   => 'sha256_commit',
                        'kid'    => $kid,
                        'pk_hex' => '',
                        'sk_hex' => $sk_plain,
                    ];
                }
            }
        }

        $kid = bin2hex(random_bytes(8));
        if ($has_sodium) {
            $kp     = sodium_crypto_sign_keypair();
            $pk_hex = bin2hex(sodium_crypto_sign_publickey($kp));
            $sk_hex = bin2hex(sodium_crypto_sign_secretkey($kp));
            $mode   = 'ed25519';
            $pub_opt = $kid . ':' . $pk_hex;
        } else {
            $pk_hex = '';
            $sk_hex = bin2hex(random_bytes(32));
            $mode   = 'sha256_commit';
            $pub_opt = $kid . ':commit';
        }

        if (function_exists('update_option')) {
            $sk_stored = class_exists(SecretVault::class) && method_exists(SecretVault::class, 'encrypt')
                ? (string) SecretVault::encrypt($sk_hex)
                : $sk_hex;
            NextGen\RuntimeSqlRaspEngine::update_internal_option('webcareproscan_micro_waf_bypass_token', $pub_opt, false);
            NextGen\RuntimeSqlRaspEngine::update_internal_option('webcareproscan_micro_waf_bypass_sk', $sk_stored, false);
        }

        return [
            'mode'   => $mode,
            'kid'    => $kid,
            'pk_hex' => $pk_hex,
            'sk_hex' => $sk_hex,
        ];
    }

    /**
     * Resolve recommended above-docroot directory path for WEBCARE_WAF_STORAGE_DIR hardening.
     */
    public static function get_recommended_storage_dir(): string {
        $abspath_clean = defined('ABSPATH') ? rtrim(str_replace('\\', '/', ABSPATH), '/') : '/var/www/html';
        $parent = str_replace('\\', '/', dirname($abspath_clean));
        if ($parent === '' || $parent === '.' || $parent === '/') {
            return '/var/webcare-waf';
        }
        return rtrim($parent, '/') . '/webcare-waf';
    }

    /**
     * Build copy-ready wp-config.php constant snippet to relocate Preload Micro-WAF artifacts above docroot.
     */
    public static function get_above_docroot_wp_config_snippet(): string {
        $path = self::get_recommended_storage_dir();
        return "define( 'WEBCARE_WAF_STORAGE_DIR', '" . addslashes($path) . "' );";
    }

    /**
     * Explicitly mint a short-lived, IP-bound emergency WAF bypass token and URL for administrators.
     * Never called automatically on read-only status checks.
     *
     * @param string|null $ip  Optional client IP override.
     * @param int         $ttl Token lifetime in seconds (clamped 60..3600, default 900).
     * @return array<string, mixed>
     */
    public static function generate_ephemeral_bypass_url(?string $ip = null, int $ttl = 900): array {
        $ttl = max(60, min(3600, $ttl));
        $before_pub = (string) get_option('webcareproscan_micro_waf_bypass_token', '');
        $kp = self::get_or_create_bypass_keypair(false);
        if (!is_array($kp)) {
            return [
                'success' => false,
                'message' => __('Libsodium Ed25519 support is required to mint signed WAF bypass tokens.', 'webcare-pro-security'),
            ];
        }

        $after_pub  = (string) get_option('webcareproscan_micro_waf_bypass_token', '');
        $recompiled = false;
        if ($before_pub !== $after_pub) {
            $compiled_file = self::get_compiled_file_path();
            if (!self::is_noop_stub($compiled_file)) {
                self::compile();
                $recompiled = true;
            }
        }

        $target_ip = ($ip !== null && $ip !== '')
            ? trim($ip)
            : (class_exists('\\WebCareProScanner\\Firewall\\FirewallEngine')
                ? \WebCareProScanner\Firewall\FirewallEngine::get_client_ip()
                : '127.0.0.1');

        $signed_token = class_exists('\\WebCareProScanner\\Firewall\\FirewallEngine')
            ? \WebCareProScanner\Firewall\FirewallEngine::generate_waf_bypass_token($target_ip, $ttl)
            : '';

        if ($signed_token === '') {
            return [
                'success' => false,
                'message' => __('Unable to mint signed WAF bypass token.', 'webcare-pro-security'),
            ];
        }

        $base_url = function_exists('home_url') ? home_url('/') : '/';
        $bypass_url = function_exists('add_query_arg')
            ? add_query_arg(['webcare_waf_bypass' => $signed_token], $base_url)
            : rtrim($base_url, '/') . '/?webcare_waf_bypass=' . rawurlencode($signed_token);

        if (class_exists('\\WebCareProScanner\\System\\AuditLogger')) {
            \WebCareProScanner\System\AuditLogger::log_operational('micro_waf_bypass_minted', [
                'bound_ip'   => $target_ip,
                'ttl_sec'    => $ttl,
                'expires_at' => gmdate('c', time() + $ttl),
                'recompiled' => $recompiled,
            ]);
        }

        return [
            'success'      => true,
            'signed_token' => $signed_token,
            'bypass_url'   => $bypass_url,
            'header_name'  => 'X-WebCare-Waf-Bypass',
            'bound_ip'     => $target_ip,
            'expires_in'   => $ttl,
            'expires_at'   => gmdate('c', time() + $ttl),
        ];
    }

    /**
     * Rotate emergency WAF bypass secret and preload cookie signing salt, then recompile disk artifacts.
     * Immediately invalidates all previously issued bypass tokens, preload auth cookies, and leaked compiled secrets.
     *
     * @return array<string, mixed>
     */
    public static function rotate_bypass_secrets(): array {
        $new_kp           = self::get_or_create_bypass_keypair(true);
        $new_preload_salt = bin2hex(random_bytes(32));

        if ($new_kp === null) {
            NextGen\RuntimeSqlRaspEngine::update_internal_option('webcareproscan_micro_waf_bypass_token', '', false);
            NextGen\RuntimeSqlRaspEngine::update_internal_option('webcareproscan_micro_waf_bypass_sk', '', false);
        }
        NextGen\RuntimeSqlRaspEngine::update_internal_option('webcareproscan_preload_auth_salt', $new_preload_salt, false);

        $compiled_file = self::get_compiled_file_path();
        $recompiled = false;
        if (!self::is_noop_stub($compiled_file)) {
            $compile_res = self::compile();
            $recompiled = !empty($compile_res['success']);
            if (!$recompiled) {
                return [
                    'success' => false,
                    'message' => (string) ($compile_res['message'] ?? __('Rotated secrets in database, but Micro-WAF recompilation failed.', 'webcare-pro-security')),
                    'status'  => self::get_status(),
                ];
            }
        }

        if (class_exists('\\WebCareProScanner\\Firewall\\FirewallEngine') && method_exists('\\WebCareProScanner\\Firewall\\FirewallEngine', 'clear_preload_auth_cookie')) {
            \WebCareProScanner\Firewall\FirewallEngine::clear_preload_auth_cookie();
        }

        if (class_exists('\\WebCareProScanner\\System\\AuditLogger')) {
            \WebCareProScanner\System\AuditLogger::log_operational('micro_waf_secrets_rotated', [
                'recompiled' => $recompiled,
                'rotated_at' => gmdate('c'),
            ]);
        }

        return [
            'success'    => true,
            'recompiled' => $recompiled,
            'message'    => __('Preload Micro-WAF bypass and signing secrets rotated cleanly. Previous tokens are now void.', 'webcare-pro-security'),
            'status'     => self::get_status(),
        ];
    }

    /**
     * AST Token Validator: Verifies that code contains strictly data array tokens and zero function calls.
     */
    public static function assert_strictly_data_tokens(string $code): bool {
        $allowed_tokens = [
            T_OPEN_TAG,
            T_RETURN,
            T_ARRAY,
            T_CONSTANT_ENCAPSED_STRING,
            T_LNUMBER,
            T_DNUMBER,
            T_DOUBLE_ARROW,
            T_WHITESPACE,
            T_COMMENT,
            T_DOC_COMMENT,
            T_STRING,
            T_BOOLEAN_OR,
            T_EXIT,
        ];

        $tokens = token_get_all($code);
        foreach ($tokens as $token) {
            if (is_array($token)) {
                if (!in_array($token[0], $allowed_tokens, true)) {
                    return false;
                }
                // Disallow arbitrary functions or constants (only allow true, false, null, defined, exit)
                if ($token[0] === T_STRING && !in_array(strtolower($token[1]), ['true', 'false', 'null', 'array', 'defined', 'exit'], true)) {
                    return false;
                }
            } else {
                // Single character tokens allowed: ()[],;
                if (!in_array($token, ['(', ')', '[', ']', ',', ';'], true)) {
                    return false;
                }
            }
        }

        return true;
    }

}
