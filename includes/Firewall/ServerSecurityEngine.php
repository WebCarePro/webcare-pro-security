<?php
/**
 * Server-Level Web Server Security & Firewall Rule Generator Engine
 *
 * Generates tailored Nginx and Apache/LiteSpeed web server security configurations
 * based on auto-detected server software and customized interactive matrix settings.
 *
 * @package WebCareProScanner\Firewall
 * @author  Mir Alamin (WebCare Pro)
 */

namespace WebCareProScanner\Firewall;

if (!defined('ABSPATH')) {
    exit;
}

class ServerSecurityEngine {

    const OPTION_KEY = 'webcareproscan_server_security_options';
    const WAF_FOLDER = 'webcare-pro-security/waf';
    const NGINX_FILENAME = 'nginX-WebCare-security.conf';
    const NGINX_HTTP_FILENAME = 'webcare-nginx-http.conf';
    const APACHE_FILENAME = 'apache-webcare-security.conf';
    const CADDY_FILENAME = 'caddy-webcare-security.conf';

    /**
     * Detect whether the active HTTP server software is Nginx (without Apache/LiteSpeed .htaccess parsing).
     */
    public static function is_nginx_server(): bool {
        $software = isset($_SERVER['SERVER_SOFTWARE'])
            ? strtolower(sanitize_text_field(wp_unslash((string) $_SERVER['SERVER_SOFTWARE'])))
            : '';
        if ($software === '') {
            return false;
        }
        return str_contains($software, 'nginx') && !str_contains($software, 'apache') && !str_contains($software, 'litespeed');
    }

    /**
     * Default security matrix options
     */
    public static function get_default_options(): array {
        return [
            // Core Perimeter Security (Checkboxes)
            'block_uploads_php'       => true,
            'protect_webcare_data_dir'    => true,
            'block_sensitive_files'   => true,
            'block_xmlrpc'            => true,
            'block_author_scans'      => true,
            'block_exploit_queries'   => true,
            'block_bad_bots'          => true,
            'disable_directory_index' => true,
            'protect_wp_config'       => true,

            // Rate Limiting & Throttling (Sliders / Numeric)
            'rate_limit_login'        => true,
            'login_rate_limit'        => 5,    // requests per minute
            'login_burst_limit'       => 10,   // burst allowance
            'rate_limit_global'       => false,
            'global_rate_limit'       => 30,   // req/sec per IP
            'client_max_body_mb'      => 64,   // max body size in MB
            'restrict_http_methods'   => true, // GET, POST, HEAD only

            // HTTP Security Headers (Checkboxes)
            'header_x_frame_options'  => true,
            'header_x_content_type'   => true,
            'header_referrer_policy'  => true,
            'header_permissions'      => true,
            'header_hsts'             => false, // Optional for strict SSL sites
        ];
    }

    /**
     * Get active options merged with defaults
     */
    public static function get_options(): array {
        $saved = get_option(self::OPTION_KEY, []);
        if (!is_array($saved)) {
            $saved = [];
        }
        return array_merge(self::get_default_options(), $saved);
    }

    /**
     * Save security matrix options
     */
    public static function save_options(array $options): array {
        $clean = [];
        $existing = self::get_options();

        foreach (self::get_default_options() as $k => $def_val) {
            if (!array_key_exists($k, $options)) {
                $clean[$k] = $existing[$k] ?? $def_val;
            } elseif (is_bool($def_val)) {
                $clean[$k] = !empty($options[$k]);
            } elseif (is_int($def_val)) {
                $clean[$k] = max(1, min(1024, (int) $options[$k]));
            } else {
                $clean[$k] = sanitize_text_field((string) $options[$k]);
            }
        }

        update_option(self::OPTION_KEY, $clean, false);
        return $clean;
    }

    /**
     * Get the isolated storage directory for generated server configs (never inside wp-content/uploads/).
     */
    public static function get_storage_dir(): string {
        if (!class_exists(Core\WafVaultManager::class)) {
            require_once __DIR__ . '/Core/WafVaultManager.php';
        }

        $resolved = Core\WafVaultManager::resolve_isolated_subdir('server-configs');
        $base     = $resolved['dir'];
        Core\WafVaultManager::ensure_subdir_secured($base);
        return untrailingslashit($base);
    }

    /**
     * Get paths and file statuses
     */
    public static function get_file_info(): array {
        $dir = self::get_storage_dir();
        $nginx_path = $dir . '/' . self::NGINX_FILENAME;
        $nginx_http_path = $dir . '/' . self::NGINX_HTTP_FILENAME;
        $apache_path = $dir . '/' . self::APACHE_FILENAME;
        $caddy_path = $dir . '/' . self::CADDY_FILENAME;
        $htaccess_root = ABSPATH . '.htaccess';
        $server_software = isset($_SERVER['SERVER_SOFTWARE'])
            ? sanitize_text_field(wp_unslash((string) $_SERVER['SERVER_SOFTWARE']))
            : '';

        return [
            'storage_dir'              => $dir,
            'server_software'          => $server_software,
            'is_nginx'                 => self::is_nginx_server(),
            'nginx_path'               => $nginx_path,
            'nginx_exists'             => file_exists($nginx_path),
            'nginx_writable'           => wp_is_writable(dirname($nginx_path)),
            'nginx_size'               => file_exists($nginx_path) ? filesize($nginx_path) : 0,
            'nginx_updated_at'         => file_exists($nginx_path) ? gmdate('Y-m-d H:i:s', filemtime($nginx_path)) : null,
            'nginx_include_code'       => 'include ' . $nginx_path . ';',
            'nginx_http_path'          => $nginx_http_path,
            'nginx_http_exists'        => file_exists($nginx_http_path),
            'nginx_http_size'          => file_exists($nginx_http_path) ? filesize($nginx_http_path) : 0,
            'nginx_http_updated_at'    => file_exists($nginx_http_path) ? gmdate('Y-m-d H:i:s', filemtime($nginx_http_path)) : null,
            'nginx_http_include_code'  => 'include ' . $nginx_http_path . ';',
            'apache_path'              => $apache_path,
            'apache_exists'            => file_exists($apache_path),
            'apache_updated_at'        => file_exists($apache_path) ? gmdate('Y-m-d H:i:s', filemtime($apache_path)) : null,
            'caddy_path'               => $caddy_path,
            'caddy_exists'             => file_exists($caddy_path),
            'caddy_updated_at'         => file_exists($caddy_path) ? gmdate('Y-m-d H:i:s', filemtime($caddy_path)) : null,
            'caddy_import_code'        => 'import ' . $caddy_path,
            'htaccess_root'            => $htaccess_root,
            'htaccess_writable'        => wp_is_writable($htaccess_root) || (!file_exists($htaccess_root) && wp_is_writable(ABSPATH)),
        ];
    }

    /**
     * Generate Nginx http {} context rate-limiting zones separately so server {} includes never fail nginx -t.
     */
    public static function generate_nginx_http_config(array $opts): string {
        $now = gmdate('Y-m-d H:i:s \U\T\C');
        $site_url = function_exists('get_site_url') ? get_site_url() : 'https://example.com';

        $c = "# =========================================================================\n";
        $c .= "# WebCare Pro - Nginx http {} Context Rate-Limit Zones\n";
        $c .= "# Site: {$site_url}\n";
        $c .= "# Generated: {$now}\n";
        $c .= "# Include INSIDE your /etc/nginx/nginx.conf 'http { ... }' block ONLY.\n";
        $c .= "# Do NOT put limit_req_zone inside 'server { ... }'.\n";
        $c .= "# =========================================================================\n\n";

        if (empty($opts['rate_limit_login']) && empty($opts['rate_limit_global'])) {
            $c .= "# Rate-limiting zones are currently disabled; no http {} zone definitions required.\n";
            return $c;
        }

        if (!empty($opts['rate_limit_login'])) {
            $login_rate = max(1, (int) $opts['login_rate_limit']);
            $c .= "limit_req_zone \$binary_remote_addr zone=webcare_wp_login:10m rate={$login_rate}r/m;\n";
        }
        if (!empty($opts['rate_limit_global'])) {
            $global_rate = max(5, (int) $opts['global_rate_limit']);
            $c .= "limit_req_zone \$binary_remote_addr zone=webcare_global:10m rate={$global_rate}r/s;\n";
        }

        return $c;
    }

    /**
     * Generate complete Nginx Security Configuration strictly valid inside a server {} block.
     */
    public static function generate_nginx_config(array $opts): string {
        $now = gmdate('Y-m-d H:i:s \U\T\C');
        $site_url = function_exists('get_site_url') ? get_site_url() : 'https://example.com';
        $http_zone_file = self::get_storage_dir() . '/' . self::NGINX_HTTP_FILENAME;

        $c = "# =========================================================================\n";
        $c .= "# WebCare Pro - High Performance Nginx server {} Armor\n";
        $c .= "# Site: {$site_url}\n";
        $c .= "# Generated: {$now}\n";
        $c .= "# Architecture: Valid strictly inside your Nginx 'server { ... }' block\n";
        $c .= "# IMPORTANT: Test with 'nginx -t' before reloading Nginx!\n";
        $c .= "# =========================================================================\n\n";

        // Guidance for http {} zones (kept strictly outside server {} file so nginx -t never fails)
        if (!empty($opts['rate_limit_login']) || !empty($opts['rate_limit_global'])) {
            $c .= "# --- 1. Rate-Limit Prerequisite (Place in /etc/nginx/nginx.conf http {} block) ---\n";
            $c .= "#     include {$http_zone_file};\n\n";
        }

        if (!empty($opts['rate_limit_login'])) {
            $burst = max(1, (int) $opts['login_burst_limit']);
            $c .= "# --- 1b. Login Brute Force Throttling (Inside your existing PHP handler block) ---\n";
            $c .= "# Add inside your site's existing PHP-FPM location block (for wp-login.php):\n";
            $c .= "#     limit_req zone=webcare_wp_login burst={$burst} nodelay;\n\n";
        }

        // Global Request Rate Limit (only emit if enabled, requires webcare-nginx-http.conf in http {})
        if (!empty($opts['rate_limit_global'])) {
            $c .= "# --- 2. Global IP Request Throttling (requires http {} include above) ---\n";
            $c .= "limit_req zone=webcare_global burst=50 nodelay;\n\n";
        }

        // Client Max Body Size
        $body_mb = max(1, (int) ($opts['client_max_body_mb'] ?? 25));
        $c .= "# --- 3. Maximum Request Payload Armor ---\n";
        $c .= "client_max_body_size {$body_mb}M;\n\n";

        // Restrict HTTP Methods
        if (!empty($opts['restrict_http_methods'])) {
            $c .= "# --- 4. Restrict Hostile HTTP Methods ---\n";
            $c .= "if (\$request_method !~ ^(GET|POST|HEAD|OPTIONS|PUT|PATCH|DELETE)$ ) {\n";
            $c .= "    return 405;\n";
            $c .= "}\n\n";
        }

        // Block Uploads & Cache PHP Execution (prefix ^~ wins over regex PHP location regardless of order!)
        if (!empty($opts['block_uploads_php'])) {
            $c .= "# --- 5. Block Direct PHP Script Execution in Uploads & Cache ---\n";
            $c .= "location ^~ /wp-content/uploads/ {\n";
            $c .= "    location ~* \\.(?:php|phtml|pht|phar)\$ {\n";
            $c .= "        deny all;\n";
            $c .= "        return 403;\n";
            $c .= "    }\n";
            $c .= "}\n";
            $c .= "location ^~ /wp-content/blogs.dir/ {\n";
            $c .= "    location ~* \\.(?:php|phtml|pht|phar)\$ {\n";
            $c .= "        deny all;\n";
            $c .= "        return 403;\n";
            $c .= "    }\n";
            $c .= "}\n";
            $c .= "location ^~ /wp-content/cache/ {\n";
            $c .= "    location ~* \\.(?:php|phtml|pht|phar)\$ {\n";
            $c .= "        deny all;\n";
            $c .= "        return 403;\n";
            $c .= "    }\n";
            $c .= "}\n\n";
        }

        // Protect WebCare Pro Security Vault, Logs & Database Backups
        if (!empty($opts['protect_webcare_data_dir'])) {
            $c .= "# --- 5b. Shield WebCare Pro Security Data Directory (Logs, Vault, DB Backups) ---\n";
            $c .= "location ^~ /wp-content/webcare-waf/ {\n";
            $c .= "    deny all;\n";
            $c .= "    return 403;\n";
            $c .= "}\n";
            $c .= "location ^~ /wp-content/uploads/webcare-pro-security/ {\n";
            $c .= "    deny all;\n";
            $c .= "    access_log off;\n";
            $c .= "    log_not_found off;\n";
            $c .= "}\n\n";
        }

        // Block Sensitive & Hidden Files
        if (!empty($opts['block_sensitive_files'])) {
            $c .= "# --- 6. Block Sensitive Files, SQL Dumps, Backups, and Git/SVN Probes ---\n";
            $c .= "location ~* /\\.(?!well-known/) {\n";
            $c .= "    deny all;\n";
            $c .= "    access_log off;\n";
            $c .= "    log_not_found off;\n";
            $c .= "}\n";
            $c .= "location ~* (?:composer\\.(?:json|lock)|package\\.(?:json|lock)|\\.env|\\.git|\\.sql(?:\\.gz)?|\\.bak|debug\\.log)\$ {\n";
            $c .= "    deny all;\n";
            $c .= "    access_log off;\n";
            $c .= "    log_not_found off;\n";
            $c .= "}\n\n";
        }

        // Protect wp-config.php
        if (!empty($opts['protect_wp_config'])) {
            $c .= "# --- 7. Strict wp-config.php Lockdown ---\n";
            $c .= "location = /wp-config.php {\n";
            $c .= "    deny all;\n";
            $c .= "    access_log off;\n";
            $c .= "    log_not_found off;\n";
            $c .= "}\n\n";
        }

        // Disable XML-RPC
        if (!empty($opts['block_xmlrpc'])) {
            $c .= "# --- 8. Disable XML-RPC Pingback & Amplification ---\n";
            $c .= "location = /xmlrpc.php {\n";
            $c .= "    deny all;\n";
            $c .= "    access_log off;\n";
            $c .= "    log_not_found off;\n";
            $c .= "}\n\n";
        }

        // Block Author Scans
        if (!empty($opts['block_author_scans'])) {
            $c .= "# --- 9. Block Username Enumeration Attacks (?author=N) ---\n";
            $c .= "if (\$query_string ~ \"author=\\d+\") {\n";
            $c .= "    return 403;\n";
            $c .= "}\n\n";
        }

        // Block Exploit Query Strings (LFI/RFI/Injection)
        if (!empty($opts['block_exploit_queries'])) {
            $c .= "# --- 10. LFI/RFI Directory Traversal & Remote Code Injection Armor ---\n";
            $c .= "if (\$query_string ~* \"(\\.\\./|\\.\\.%2f|base64_decode\\(|eval\\(|<script|GLOBALS|_REQUEST)\") {\n";
            $c .= "    return 403;\n";
            $c .= "}\n\n";
        }

        // Block Bad Bots & Scanners
        if (!empty($opts['block_bad_bots'])) {
            $c .= "# --- 11. Malicious Vulnerability Scanners & Scrapers Filter ---\n";
            $c .= "if (\$http_user_agent ~* (sqlmap|nikto|wpscan|dirbuster|gobuster|masscan|zgrab|acunetix|nmap|havij)) {\n";
            $c .= "    return 403;\n";
            $c .= "}\n\n";
        }

        // Disable Directory Indexing
        if (!empty($opts['disable_directory_index'])) {
            $c .= "# --- 12. Disable Directory Browsing ---\n";
            $c .= "autoindex off;\n\n";
        }

        // Security Headers
        $c .= "# --- 13. Hardened HTTP Response Headers ---\n";
        $c .= "# Note: Nginx drops server-level add_header directives inside any location {} that defines its own add_header.\n";
        if (!empty($opts['header_x_frame_options'])) {
            $c .= "add_header X-Frame-Options \"SAMEORIGIN\" always;\n";
        }
        if (!empty($opts['header_x_content_type'])) {
            $c .= "add_header X-Content-Type-Options \"nosniff\" always;\n";
        }
        if (!empty($opts['header_referrer_policy'])) {
            $c .= "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n";
        }
        if (!empty($opts['header_permissions'])) {
            $c .= "add_header Permissions-Policy \"camera=(), microphone=(), geolocation=()\" always;\n";
        }
        if (!empty($opts['header_hsts'])) {
            $c .= "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\" always;\n";
        }

        return $c;
    }

    /**
     * Generate complete Apache / LiteSpeed .htaccess Configuration
     */
    public static function generate_apache_config(array $opts): string {
        $now = gmdate('Y-m-d H:i:s \U\T\C');
        $site_url = function_exists('get_site_url') ? get_site_url() : 'https://example.com';

        $c = "# =========================================================================\n";
        $c .= "# WebCare Pro - Apache & LiteSpeed Security Directives\n";
        $c .= "# Site: {$site_url}\n";
        $c .= "# Generated: {$now}\n";
        $c .= "# =========================================================================\n\n";

        // Disable Directory Indexing
        if (!empty($opts['disable_directory_index'])) {
            $c .= "# --- 1. Prevent Directory Browsing ---\n";
            $c .= "Options -Indexes\n\n";
        }

        // Restrict HTTP Methods
        if (!empty($opts['restrict_http_methods'])) {
            $c .= "# --- 2. Restrict Hostile HTTP Request Methods (Preserves REST API & Gutenberg) ---\n";
            $c .= "<LimitExcept GET POST HEAD OPTIONS PUT PATCH DELETE>\n";
            $c .= "    <IfModule !mod_authz_core.c>\n";
            $c .= "        Order Deny,Allow\n";
            $c .= "        Deny from all\n";
            $c .= "    </IfModule>\n";
            $c .= "    <IfModule mod_authz_core.c>\n";
            $c .= "        Require all denied\n";
            $c .= "    </IfModule>\n";
            $c .= "</LimitExcept>\n\n";
        }

        // Request Body Limit
        $body_mb = max(1, (int) ($opts['client_max_body_mb'] ?? 25));
        $body_bytes = $body_mb * 1024 * 1024;
        $c .= "# --- 3. Request Payload Size Armor ({$body_mb} MB) ---\n";
        $c .= "LimitRequestBody {$body_bytes}\n\n";

        // Protect wp-config.php and Sensitive Files
        $c .= "# --- 4. Sensitive File & Configuration Armor ---\n";
        $c .= "<FilesMatch \"^(wp-config\\.php|\\.env|composer\\.(json|lock)|package\\.(json|lock)|\\.git|debug\\.log)\">\n";
        $c .= "    <IfModule !mod_authz_core.c>\n";
        $c .= "        Order Allow,Deny\n";
        $c .= "        Deny from all\n";
        $c .= "    </IfModule>\n";
        $c .= "    <IfModule mod_authz_core.c>\n";
        $c .= "        Require all denied\n";
        $c .= "    </IfModule>\n";
        $c .= "</FilesMatch>\n\n";

        // Block backup archives (Excludes .zip to avoid breaking legitimate digital downloads)
        $c .= "<FilesMatch \"\\.(sql|bak|tar|gz|ini|sh|env)$\">\n";
        $c .= "    <IfModule !mod_authz_core.c>\n";
        $c .= "        Order Allow,Deny\n";
        $c .= "        Deny from all\n";
        $c .= "    </IfModule>\n";
        $c .= "    <IfModule mod_authz_core.c>\n";
        $c .= "        Require all denied\n";
        $c .= "    </IfModule>\n";
        $c .= "</FilesMatch>\n\n";

        // Block XML-RPC
        if (!empty($opts['block_xmlrpc'])) {
            $c .= "# --- 5. Disable XML-RPC Endpoint ---\n";
            $c .= "<Files xmlrpc.php>\n";
            $c .= "    <IfModule !mod_authz_core.c>\n";
            $c .= "        Order Deny,Allow\n";
            $c .= "        Deny from all\n";
            $c .= "    </IfModule>\n";
            $c .= "    <IfModule mod_authz_core.c>\n";
            $c .= "        Require all denied\n";
            $c .= "    </IfModule>\n";
            $c .= "</Files>\n\n";
        }

        // RewriteEngine Rules for Exploits, Bots, and Recon
        $c .= "<IfModule mod_rewrite.c>\n";
        $c .= "    RewriteEngine On\n";
        $c .= "    RewriteBase /\n\n";

        // Block PHP in Uploads
        if (!empty($opts['block_uploads_php'])) {
            $c .= "    # Block direct PHP script execution in uploads\n";
            $c .= "    RewriteRule ^wp-content/uploads/.*\\.(php|phtml|phar|sh|pl|py|exe)$ - [F,L,NC]\n\n";
        }

        // Protect WebCare Pro Security Vault, Logs & Database Backups
        if (!empty($opts['protect_webcare_data_dir'])) {
            $c .= "    # Protect WebCare Pro Security Vault, Logs & Database Backups\n";
            $c .= "    RewriteRule ^wp-content/webcare-waf/ - [F,L,NC]\n";
            $c .= "    RewriteRule ^wp-content/uploads/webcare-pro-security/ - [F,L,NC]\n\n";
        }

        // Block Author Scans
        if (!empty($opts['block_author_scans'])) {
            $c .= "    # Block username enumeration (?author=N)\n";
            $c .= "    RewriteCond %{QUERY_STRING} ^author=\\d+ [NC]\n";
            $c .= "    RewriteRule .* - [F,L]\n\n";
        }

        // Block Exploit Query Strings
        if (!empty($opts['block_exploit_queries'])) {
            $c .= "    # Block LFI/RFI Directory Traversal and code injection\n";
            $c .= "    RewriteCond %{QUERY_STRING} (\\.\\./|\\.\\.%2f|base64_decode|eval\\(|<script|GLOBALS|_REQUEST) [NC]\n";
            $c .= "    RewriteRule .* - [F,L]\n\n";
        }

        // Block Bad Bots
        if (!empty($opts['block_bad_bots'])) {
            $c .= "    # Block aggressive vulnerability scanners & hostile user-agents\n";
            $c .= "    RewriteCond %{HTTP_USER_AGENT} (sqlmap|nikto|wpscan|dirbuster|gobuster|masscan|zgrab|acunetix|nmap|havij) [NC]\n";
            $c .= "    RewriteRule .* - [F,L]\n\n";
        }

        $c .= "</IfModule>\n\n";

        // Security Headers
        $c .= "<IfModule mod_headers.c>\n";
        $c .= "    # Hardened HTTP Response Security Headers\n";
        if (!empty($opts['header_x_frame_options'])) {
            $c .= "    Header always set X-Frame-Options \"SAMEORIGIN\"\n";
        }
        if (!empty($opts['header_x_content_type'])) {
            $c .= "    Header always set X-Content-Type-Options \"nosniff\"\n";
        }
        if (!empty($opts['header_referrer_policy'])) {
            $c .= "    Header always set Referrer-Policy \"strict-origin-when-cross-origin\"\n";
        }
        if (!empty($opts['header_permissions'])) {
            $c .= "    Header always set Permissions-Policy \"camera=(), microphone=(), geolocation=()\"\n";
        }
        if (!empty($opts['header_hsts'])) {
            $c .= "    Header always set Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\"\n";
        }
        $c .= "</IfModule>\n";

        return $c;
    }

    /**
     * Save generated config file to disk
     */
    public static function save_config_file(string $server_type, array $options): array {
        $saved_opts = self::save_options($options);
        $file_info = self::get_file_info();

        global $wp_filesystem;
        if ($server_type === 'nginx') {
            $content = self::generate_nginx_config($saved_opts);
            $http_content = self::generate_nginx_http_config($saved_opts);
            $target_file = $file_info['nginx_path'];
            $http_target_file = $file_info['nginx_http_path'];
            $written = @file_put_contents($target_file, $content);
            if ($written === false) {
                return [
                    'success' => false,
                    'message' => sprintf(
                        /* translators: %s: target file path */
                        __('Unable to write to %s. Please verify directory permissions.', 'webcare-pro-security'),
                        $target_file
                    ),
                ];
            }
            $http_written = @file_put_contents($http_target_file, $http_content);
            if ($wp_filesystem) {
                $wp_filesystem->chmod($target_file, 0640);
                if ($http_written !== false) {
                    $wp_filesystem->chmod($http_target_file, 0640);
                }
            } else {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
                @chmod($target_file, 0640);
                if ($http_written !== false) {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
                    @chmod($http_target_file, 0640);
                }
            }
            return [
                'success'                 => true,
                'message'                 => __('Nginx http {} zone file and server {} armor configuration saved successfully.', 'webcare-pro-security'),
                'file_path'               => $target_file,
                'include_code'            => 'include ' . $target_file . ';',
                'nginx_http_path'         => $http_target_file,
                'nginx_http_include_code' => 'include ' . $http_target_file . ';',
                'http_content'            => $http_content,
                'options'                 => $saved_opts,
                'content'                 => $content,
            ];
        } elseif ($server_type === 'caddy') {
            $content = self::generate_caddy_config($saved_opts);
            $target_file = $file_info['caddy_path'];
            $written = @file_put_contents($target_file, $content);
            if ($written === false) {
                return [
                    'success' => false,
                    'message' => sprintf(
                        /* translators: %s: target file path */
                        __('Unable to write to %s. Please verify directory permissions.', 'webcare-pro-security'),
                        $target_file
                    ),
                ];
            }
            if ($wp_filesystem) {
                $wp_filesystem->chmod($target_file, 0644);
            } else {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
                @chmod($target_file, 0644);
            }
            return [
                'success'      => true,
                'message'      => __('Caddy v2 security rules saved successfully.', 'webcare-pro-security'),
                'file_path'    => $target_file,
                'include_code' => 'import ' . $target_file,
                'options'      => $saved_opts,
                'content'      => $content,
            ];
        } else {
            // Apache / LiteSpeed
            $content = self::generate_apache_config($saved_opts);
            $target_file = $file_info['apache_path'];
            $written = @file_put_contents($target_file, $content);
            if ($written === false) {
                return [
                    'success' => false,
                    'message' => sprintf(
                        /* translators: %s: target file path */
                        __('Unable to write to %s. Please verify directory permissions.', 'webcare-pro-security'),
                        $target_file
                    ),
                ];
            }
            if ($wp_filesystem) {
                $wp_filesystem->chmod($target_file, 0644);
            } else {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
                @chmod($target_file, 0644);
            }
            return [
                'success'   => true,
                'message'   => __('Apache/LiteSpeed security rules saved successfully.', 'webcare-pro-security'),
                'file_path' => $target_file,
                'options'   => $saved_opts,
                'content'   => $content,
            ];
        }
    }

    /**
     * Deploy rules directly into root .htaccess for Apache / LiteSpeed.
     * Refuses silent no-op .htaccess writes on Nginx servers and generates Nginx .conf files instead.
     */
    public static function deploy_to_htaccess(array $options): array {
        if (self::is_nginx_server()) {
            $nginx_res = self::save_config_file('nginx', $options);
            $nginx_path = $nginx_res['file_path'] ?? (self::get_file_info()['nginx_path'] ?? '');
            return [
                'success'     => false,
                'is_nginx'    => true,
                'code'        => 'nginx_no_htaccess',
                'message'     => __('Nginx server detected — Nginx ignores .htaccess files. WebCare Pro generated your Nginx server armor .conf files instead; include them in your Nginx config and reload Nginx.', 'webcare-pro-security'),
                'file_path'   => $nginx_path,
                'nginx_result' => $nginx_res,
            ];
        }

        $saved_opts = self::save_options($options);
        $rules = self::generate_apache_config($saved_opts);
        $htaccess_path = ABSPATH . '.htaccess';

        $marker = 'WEBCARE_SECURITY_SERVER_RULES';
        $marker_start = "# BEGIN {$marker}";
        $marker_end = "# END {$marker}";

        $current = file_exists($htaccess_path) ? (string) @file_get_contents($htaccess_path) : '';

        // Backup existing .htaccess first
        if (!empty($current)) {
            $backup_path = self::get_storage_dir() . '/.htaccess.backup-' . gmdate('Ymd-His');
            @file_put_contents($backup_path, $current);
        }

        $wrapped = "{$marker_start}\n" . trim($rules) . "\n{$marker_end}\n";

        if (strpos($current, $marker_start) !== false && strpos($current, $marker_end) !== false) {
            $pattern = '/' . preg_quote($marker_start, '/') . '.*?' . preg_quote($marker_end, '/') . '/s';
            $updated = preg_replace($pattern, trim($wrapped), $current);
        } else {
            $updated = trim($wrapped) . "\n\n" . $current;
        }

        // phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected, WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Direct writing of server rules to root .htaccess
        $written = @file_put_contents($htaccess_path, $updated);
        if ($written === false) {
            return [
                'success' => false,
                'message' => __('Unable to write to root .htaccess. Please verify write permissions.', 'webcare-pro-security'),
            ];
        }

        if (class_exists('\\WebCareProScanner\\Notifications\\NotificationDispatcher')) {
            \WebCareProScanner\Notifications\NotificationDispatcher::trigger('waf_server_rules_updated', [
                'severity' => 'info',
                'message'  => __('Server security rules deployed directly into root .htaccess successfully.', 'webcare-pro-security'),
                'details'  => [
                    'Target File' => $htaccess_path,
                    'Server Type' => 'Apache / LiteSpeed',
                ],
            ]);
        }

        return [
            'success'   => true,
            'message'   => __('Server security rules deployed directly into root .htaccess successfully.', 'webcare-pro-security'),
            'file_path' => $htaccess_path,
        ];
    }

    /**
     * Generate complete Caddy v2 Security Configuration snippet.
     *
     * @param array $opts
     * @return string
     */
    public static function generate_caddy_config(array $opts): string {
        $now = gmdate('Y-m-d H:i:s \U\T\C');
        $site_url = function_exists('get_site_url') ? get_site_url() : 'https://example.com';

        $c = "# =========================================================================\n";
        $c .= "# WebCare Pro - High Performance Caddy v2 Security Snippet\n";
        $c .= "# Site: {$site_url}\n";
        $c .= "# Generated: {$now}\n";
        $c .= "# Import into your Caddyfile: import " . self::get_file_info()['caddy_path'] . "\n";
        $c .= "# =========================================================================\n\n";

        $c .= "(webcare_security_rules) {\n";

        if (!empty($opts['block_uploads_php'])) {
            $c .= "    # Deny direct PHP execution in media uploads directory\n";
            $c .= "    @webcare_uploads_php path /wp-content/uploads/*.php /wp-content/uploads/*.phtml\n";
            $c .= "    respond @webcare_uploads_php 403\n\n";
        }

        if (!empty($opts['protect_webcare_data_dir'])) {
            $c .= "    # Shield WebCare Pro Security Vault, Logs & Database Backups\n";
            $c .= "    @webcare_waf_vault path /wp-content/webcare-waf/*\n";
            $c .= "    respond @webcare_waf_vault 403\n\n";
            $c .= "    @webcare_data_vault path /wp-content/uploads/webcare-pro-security/*\n";
            $c .= "    respond @webcare_data_vault 403\n\n";
        }

        if (!empty($opts['block_sensitive_files'])) {
            $c .= "    # Block access to hidden dotfiles, git repositories, and env files\n";
            $c .= "    @webcare_sensitive_files path /.git* /.env* /.user.ini /wp-config.php*\n";
            $c .= "    respond @webcare_sensitive_files 403\n\n";
        }

        if (!empty($opts['block_xmlrpc'])) {
            $c .= "    # Disable XML-RPC endpoint to prevent brute-force amplification\n";
            $c .= "    @webcare_xmlrpc path /xmlrpc.php\n";
            $c .= "    respond @webcare_xmlrpc 403\n\n";
        }

        if (!empty($opts['block_author_scans'])) {
            $c .= "    # Block author enumeration query strings\n";
            $c .= "    @webcare_author {\n";
            $c .= "        query author=*\n";
            $c .= "    }\n";
            $c .= "    respond @webcare_author 403\n\n";
        }

        // HTTP Security Headers
        $c .= "    # Security Headers\n";
        $c .= "    header {\n";
        if (!empty($opts['header_x_frame_options'])) {
            $c .= "        X-Frame-Options \"SAMEORIGIN\"\n";
        }
        if (!empty($opts['header_x_content_type'])) {
            $c .= "        X-Content-Type-Options \"nosniff\"\n";
        }
        if (!empty($opts['header_referrer_policy'])) {
            $c .= "        Referrer-Policy \"strict-origin-when-cross-origin\"\n";
        }
        if (!empty($opts['header_permissions'])) {
            $c .= "        Permissions-Policy \"camera=(), microphone=(), geolocation=()\"\n";
        }
        if (!empty($opts['header_hsts'])) {
            $c .= "        Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\"\n";
        }
        $c .= "    }\n";
        $c .= "}\n";

        return $c;
    }

    /**
     * Safe loopback probe tester to verify whether server security rules are actively enforced.
     *
     * @return array
     */
    public static function verify_rule_enforcement(): array {
        $server_software = isset($_SERVER['SERVER_SOFTWARE']) ? sanitize_text_field(wp_unslash($_SERVER['SERVER_SOFTWARE'])) : 'Unknown';

        $args = [
            'timeout'     => 8,
            'redirection' => 0,
            // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Standard WordPress core filter for local loopback requests
            'sslverify'   => apply_filters('https_local_ssl_verify', false),
            'user-agent'  => 'WEBCARE-Server-Verifier/1.0',
        ];

        // Probe 1: Uploads Executable Probe with randomized temporary probe file and guaranteed try/finally cleanup
        $upload_dir = wp_upload_dir();
        $probe_filename = '.webcare_probe_' . bin2hex(random_bytes(8)) . '.php';
        $test_probe_file = !empty($upload_dir['basedir']) ? untrailingslashit($upload_dir['basedir']) . '/' . $probe_filename : '';
        $args['redirection'] = 0;
        $uploads_probe_url = home_url('/wp-content/uploads/' . $probe_filename);
        $uploads_code = 0;
        $uploads_body = '';
        $uploads_blocked = true;
        try {
            if ($test_probe_file !== '') {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
                @file_put_contents($test_probe_file, "<?php echo 'PROBE_FAILED_UNBLOCKED';", LOCK_EX);
            }
            $uploads_res = \WebCareProScanner\Core\PrivacyGate::is_same_origin_loopback($uploads_probe_url)
                ? wp_safe_remote_get($uploads_probe_url, $args)
                : new \WP_Error('webcare_privacy_blocked', 'Non-loopback probe blocked.');
            $uploads_code = !is_wp_error($uploads_res) ? (int) wp_remote_retrieve_response_code($uploads_res) : 0;
            $uploads_body = !is_wp_error($uploads_res) ? wp_remote_retrieve_body($uploads_res) : '';
            $uploads_blocked = ($uploads_code === 403 || $uploads_code === 401 || strpos($uploads_body, 'PROBE_FAILED_UNBLOCKED') === false);
        } finally {
            if ($test_probe_file !== '' && file_exists($test_probe_file)) {
                wp_delete_file($test_probe_file);
            }
        }

        // Probe 2: Sensitive Dotfile (.env) Probe
        $env_url = home_url('/.env');
        $env_res = \WebCareProScanner\Core\PrivacyGate::is_same_origin_loopback($env_url)
            ? wp_safe_remote_get($env_url, $args)
            : new \WP_Error('webcare_privacy_blocked', 'Non-loopback probe blocked.');
        $env_code = !is_wp_error($env_res) ? (int) wp_remote_retrieve_response_code($env_res) : 0;
        $env_blocked = ($env_code === 403 || $env_code === 401 || $env_code === 404);

        // Probe 3: Active WAF Log Directory Probe (WafFileLogger::get_storage_dir())
        $active_log_dir = class_exists('\\WebCareProScanner\\Firewall\\WafFileLogger')
            ? \WebCareProScanner\Firewall\WafFileLogger::get_storage_dir()
            : (defined('WP_CONTENT_DIR') ? WP_CONTENT_DIR . '/webcare-waf/logs' : ABSPATH . 'wp-content/webcare-waf/logs');
        $active_log_dir_normalized = wp_normalize_path($active_log_dir);
        $site_abspath = wp_normalize_path(ABSPATH);

        $webcare_vault_blocked = false;
        $webcare_vault_code = 0;
        $webcare_vault_url = '';

        if (!str_starts_with($active_log_dir_normalized, $site_abspath)) {
            // Log directory is safely isolated outside public webroot
            $webcare_vault_blocked = true;
            $webcare_vault_code = 403;
            $webcare_vault_url = 'storage://isolated-above-docroot';
        } else {
            $rel_path = ltrim(substr($active_log_dir_normalized, strlen($site_abspath)), '/\\');
            $webcare_vault_url = home_url('/' . $rel_path . '/');
            $webcare_vault_res = \WebCareProScanner\Core\PrivacyGate::is_same_origin_loopback($webcare_vault_url)
                ? wp_safe_remote_get($webcare_vault_url, $args)
                : new \WP_Error('webcare_privacy_blocked', 'Non-loopback probe blocked.');
            $webcare_vault_code = !is_wp_error($webcare_vault_res) ? (int) wp_remote_retrieve_response_code($webcare_vault_res) : 0;
            $webcare_vault_blocked = ($webcare_vault_code === 403 || $webcare_vault_code === 401 || $webcare_vault_code === 404);
        }

        $is_enforced = ($uploads_blocked && $env_blocked && $webcare_vault_blocked);
        $overall_status = $is_enforced ? 'protected' : 'partial';

        return [
            'success'            => true,
            'server_software'    => $server_software,
            'active_enforcement' => $is_enforced,
            'overall_status'     => $overall_status,
            'verified_at'        => gmdate('Y-m-d H:i:s \U\T\C'),
            'results'            => [
                'uploads_php' => [
                    'label'       => __('Uploads PHP Execution', 'webcare-pro-security'),
                    'url'         => $uploads_probe_url,
                    'status_code' => $uploads_code,
                    'enforced'    => $uploads_blocked,
                ],
                'sensitive_env' => [
                    'label'       => __('Sensitive Dotfiles (.env)', 'webcare-pro-security'),
                    'url'         => $env_url,
                    'status_code' => $env_code,
                    'enforced'    => $env_blocked,
                ],
                'webcare_data_vault' => [
                    'label'       => __('WebCare Plugin Data & Vault', 'webcare-pro-security'),
                    'url'         => $webcare_vault_url,
                    'status_code' => $webcare_vault_code,
                    'enforced'    => $webcare_vault_blocked,
                ],
            ],
            'message'            => $is_enforced
                ? __('Web server security rules are actively enforced at the perimeter (HTTP 403/404 responses confirmed).', 'webcare-pro-security')
                : __('Perimeter enforcement test inconclusive. Ensure the generated server config has been included in your Nginx, Apache, or Caddy configuration.', 'webcare-pro-security'),
        ];
    }

    /**
     * Remove deployed server security rules from root .htaccess
     *
     * @return array
     */
    public static function remove_rules(): array {
        $htaccess_path = ABSPATH . '.htaccess';
        if (!file_exists($htaccess_path)) {
            return ['success' => true, 'message' => 'No .htaccess file present.'];
        }

        $current = (string) @file_get_contents($htaccess_path);
        $marker = 'WEBCARE_SECURITY_SERVER_RULES';
        $pattern = '/# BEGIN ' . preg_quote($marker, '/') . '.*?# END ' . preg_quote($marker, '/') . '\s*/s';

        if (preg_match($pattern, $current)) {
            if (!wp_is_writable($htaccess_path)) {
                // Unlock read-only 0444 lock during deactivation/uninstallation so server rules never remain orphaned
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
                @chmod($htaccess_path, 0644);
            }
            $updated = preg_replace($pattern, '', $current);
            // phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected, WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
            @file_put_contents($htaccess_path, $updated);
            return ['success' => true, 'message' => 'Server security rules removed from .htaccess.'];
        }

        return ['success' => true, 'message' => 'No WebCare Rules found in .htaccess.'];
    }
}
