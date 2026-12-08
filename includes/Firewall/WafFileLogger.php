<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * WafFileLogger
 *
 * High-performance, filesystem-partitioned WAF incident logging engine.
 * Writes zero-SQL, append-only daily JSON files under /uploads/webcare-pro-security/waf-logs/
 * to eliminate MySQL lockups and database connection exhaustion during brute-force attacks.
 */
class WafFileLogger {

    const SUBDIR = 'logs';
    const RETENTION_OPTION = 'webcareproscan_waf_log_retention_days';
    const DEFAULT_RETENTION_DAYS = 60;
    const CRON_HOOK = 'webcareproscan_waf_log_retention_prune';

    /**
     * Bootstrap WAF File Logger hooks and daily cron maintenance
     */
    public static function init() {
        if (class_exists('\\WebCareProScanner\\System\\Cron\\CronControlCenter')) {
            add_action(self::CRON_HOOK, static function () {
                \WebCareProScanner\System\Cron\CronControlCenter::invoke_task_handler(self::CRON_HOOK, 'wp_cron');
            });

            add_action('init', static function () {
                \WebCareProScanner\System\Cron\CronControlCenter::ensure_scheduled(self::CRON_HOOK, HOUR_IN_SECONDS, 'daily');
            }, 20);
            return;
        }

        add_action(self::CRON_HOOK, [__CLASS__, 'prune_expired_logs']);

        if (!wp_next_scheduled(self::CRON_HOOK)) {
            wp_schedule_event(time() + 3600, 'daily', self::CRON_HOOK);
        }
    }

    /**
     * Optional custom storage directory override for isolated testing environments.
     */
    public static ?string $custom_storage_dir = null;

    /**
     * Get the absolute path to the WAF logs storage directory.
     *
     * @return string
     */
    public static function get_storage_dir(): string {
        if (self::$custom_storage_dir !== null && self::$custom_storage_dir !== '') {
            return rtrim(self::$custom_storage_dir, '/\\');
        }

        // 1. Prefer external WEBCARE_WAF_STORAGE_DIR (above webroot) when defined, scoped per blog in Multisite
        if (defined('WEBCARE_WAF_STORAGE_DIR') && is_string(WEBCARE_WAF_STORAGE_DIR) && WEBCARE_WAF_STORAGE_DIR !== '') {
            $ext_base = rtrim(wp_normalize_path(WEBCARE_WAF_STORAGE_DIR), '/\\');
            if (function_exists('is_multisite') && is_multisite() && function_exists('get_current_blog_id')) {
                $blog_id = (int) get_current_blog_id();
                if ($blog_id > 1) {
                    $ext_base .= '/sites/' . $blog_id;
                }
            }
            return $ext_base . '/' . self::SUBDIR;
        }

        // 2. Default to hardened WAF Vault directory (WP_CONTENT_DIR/webcare-waf[/sites/{id}]/vault/logs)
        if (class_exists('\\WebCareProScanner\\Firewall\\Core\\WafVaultManager')) {
            return wp_normalize_path(rtrim(\WebCareProScanner\Firewall\Core\WafVaultManager::get_vault_dir(), '/\\') . '/' . self::SUBDIR);
        }

        $base = defined('WP_CONTENT_DIR') ? WP_CONTENT_DIR : ABSPATH . 'wp-content';
        $site_suffix = '';
        if (function_exists('is_multisite') && is_multisite() && function_exists('get_current_blog_id')) {
            $blog_id = (int) get_current_blog_id();
            if ($blog_id > 1) {
                $site_suffix = '/sites/' . $blog_id;
            }
        }
        return wp_normalize_path(rtrim($base, '/\\') . '/webcare-waf' . $site_suffix . '/' . self::SUBDIR);
    }

    /**
     * Ensure the storage directory exists and is secured against direct HTTP access.
     *
     * @return bool
     */
    public static function ensure_directory_secured(): bool {
        $dir = self::get_storage_dir();

        // phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        if (!is_dir($dir)) {
            // phpcs:ignore WordPress.WP.AlternativeFileSystem.mkdir_mkdir
            wp_mkdir_p($dir);
            @chmod($dir, 0750);
        } else {
            @chmod($dir, 0750);
        }

        if (!is_dir($dir) || !wp_is_writable($dir)) {
            return false;
        }

        // Hardening 1: Apache/LiteSpeed .htaccess deny rules with tamper-repair
        $htaccess_file = $dir . '/.htaccess';
        $htaccess_content = "# WebCare Pro Security - Protect WAF Forensic Logs\n"
            . "Options -Indexes\n"
            . "<IfModule mod_authz_core.c>\n"
            . "    AuthMerging And\n"
            . "    Require all denied\n"
            . "</IfModule>\n"
            . "<IfModule !mod_authz_core.c>\n"
            . "    Order Allow,Deny\n"
            . "    Deny from all\n"
            . "</IfModule>\n";

        $current_htaccess = file_exists($htaccess_file) ? (string) @file_get_contents($htaccess_file) : '';
        if ($current_htaccess !== $htaccess_content) {
            // phpcs:ignore WordPress.WP.AlternativeFileSystem.file_put_contents_file_put_contents
            if (@file_put_contents($htaccess_file, $htaccess_content, LOCK_EX) === false) {
                return false;
            }
            @chmod($htaccess_file, 0600);
        }

        // Hardening 2: Nginx / IIS silence index file with tamper-repair
        $index_file = $dir . '/index.php';
        $expected_index = "<?php\nhttp_response_code(403);\nexit('Direct access forbidden.');\n";
        $current_index = file_exists($index_file) ? (string) @file_get_contents($index_file) : '';
        if ($current_index !== $expected_index) {
            // phpcs:ignore WordPress.WP.AlternativeFileSystem.file_put_contents_file_put_contents
            if (@file_put_contents($index_file, $expected_index, LOCK_EX) === false) {
                return false;
            }
            @chmod($index_file, 0600);
        }

        // Hardening 3: IIS web.config deny-all authorization with tamper-repair
        $web_config_file = $dir . '/web.config';
        $canonical_web_config = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<configuration>\n  <system.webServer>\n    <directoryBrowse enabled=\"false\" />\n    <security>\n      <requestFiltering>\n        <hiddenSegments>\n          <add segment=\"logs\" />\n        </hiddenSegments>\n      </requestFiltering>\n      <authorization>\n        <clear />\n        <add accessType=\"Deny\" users=\"*\" />\n      </authorization>\n    </security>\n  </system.webServer>\n</configuration>\n";

        $current_web_config = file_exists($web_config_file) ? (string) @file_get_contents($web_config_file) : '';
        if ($current_web_config !== $canonical_web_config) {
            // phpcs:ignore WordPress.WP.AlternativeFileSystem.file_put_contents_file_put_contents
            if (@file_put_contents($web_config_file, $canonical_web_config, LOCK_EX) === false) {
                return false;
            }
            @chmod($web_config_file, 0600);
        }
        // phpcs:enable

        return true;
    }

    /**
     * Format a timestamp into the daily log filename.
     * Example: october-27-2026-waf-logs.json
     *
     * @param int|null $timestamp Optional UNIX timestamp. Defaults to current time.
     * @return string
     */
    public static function get_daily_filename(?int $timestamp = null): string {
        $ts = $timestamp ?? time();
        // Lowercase formatted date: e.g. "october-27-2026-waf-logs.json"
        return strtolower(gmdate('F-j-Y', $ts)) . '-waf-logs.json';
    }

    /**
     * Parse date from a filename like "october-27-2026-waf-logs.json".
     *
     * @param string $filename
     * @return string|null Returns ISO date YYYY-MM-DD or null if invalid format.
     */
    public static function parse_date_from_filename(string $filename): ?string {
        // Match both standard daily partitions (e.g. october-27-2026-waf-logs.json)
        // and rotated segment files (e.g. october-27-2026-waf-logs.json.1, .json.2, .json.3)
        if (!preg_match('/^([a-z]+)-(\d{1,2})-(\d{4})-waf-logs\.json(?:\.\d+)?$/i', $filename, $matches)) {
            return null;
        }

        $month_str = ucfirst(strtolower($matches[1]));
        $day       = (int) $matches[2];
        $year      = (int) $matches[3];

        $ts = strtotime("{$month_str} {$day}, {$year}");
        if ($ts === false) {
            return null;
        }

        return gmdate('Y-m-d', $ts);
    }

    /**
     * Log a firewall incident into today's JSON log file.
     *
     * @param array  $rule
     * @param string $action
     * @param string|null $incident_id
     * @return string|null Incident ID or null if skipped
     */
    public static function log_incident(array $rule, string $action, ?string $incident_id = null): ?string {
        $ip = class_exists('\\WebCareProScanner\\Firewall\\FirewallEngine')
            ? \WebCareProScanner\Firewall\FirewallEngine::get_client_ip()
            : (isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '127.0.0.1');

        // Red Team Synthetic Attack Drill probe suppression
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        $drill_token = isset($_GET['webcare_drill_token']) ? sanitize_text_field(wp_unslash($_GET['webcare_drill_token'])) : (isset($_SERVER['HTTP_X_WEBCARE_DRILL_TOKEN']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_X_WEBCARE_DRILL_TOKEN'])) : '');
        if (!empty($drill_token) && class_exists('\\WebCareProScanner\\Security\\AttackSimulationEngine') && \WebCareProScanner\Security\AttackSimulationEngine::verify_drill_token($drill_token)) {
            return null;
        }

        // Server Origin IP Safety: Never log server's own outbound IP
        $server_ip = class_exists('\\WebCareProScanner\\System\\ServerInfo')
            ? \WebCareProScanner\System\ServerInfo::get_server_ip()
            : (isset($_SERVER['SERVER_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['SERVER_ADDR'])) : '');
        if (!empty($server_ip) && $ip === $server_ip) {
            return null;
        }

        $category = sanitize_key($rule['category'] ?? 'general_defense');
        $raw_uri_dedup = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '/';

        // True Zero-SQL Deduplication Cache (APCu + /webcare-waf/ filesystem ring — zero wp_options SQL writes!):
        // Suppress rapid identical automated probes within short windows AND throttle repeat USER-CUSTOM-IP-BLOCK
        // log floods (1 entry per 60s per banned IP) while Cloudflare Edge propagates the ban.
        $rule_id_raw = (string) ($rule['id'] ?? ($rule['rule_id'] ?? ''));
        if ($rule_id_raw === 'USER-CUSTOM-IP-BLOCK') {
            $cache_key = 'webcare_dedup_ban_' . md5($ip);
            $dedup_ttl = 60;
        } elseif (strpos($category, 'auth') !== false) {
            // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Inspection of incoming authentication attempt parameter for deduplication keying
            $raw_log = isset($_POST['log']) ? sanitize_user(wp_unslash($_POST['log'])) : '';
            $dedup_username = !empty($rule['username']) ? sanitize_user($rule['username']) : $raw_log;
            $cache_key = 'webcare_dedup_' . md5($ip . '_' . $category . '_' . $dedup_username . '_' . $rule_id_raw);
            $dedup_ttl = 3;
        } elseif ($action === 'blocked') {
            $cache_key = 'webcare_dedup_' . md5($ip . '_' . $category . '_' . $rule_id_raw . '_' . $raw_uri_dedup);
            $dedup_ttl = 2;
        } else {
            $cache_key = 'webcare_dedup_' . md5($ip . '_' . $category . '_' . $rule_id_raw);
            $dedup_ttl = 30;
        }

        if (self::check_and_mark_dedup_cache($cache_key, $dedup_ttl)) {
            return $incident_id;
        }

        if (empty($incident_id)) {
            $incident_id = 'WEBCARE-' . strtoupper(substr(md5($ip . microtime(true) . wp_rand()), 0, 8));
        }

        // Determine HTTP Status Code
        $status_code = 403;
        if ($action === 'detected' || $action === 'bypassed' || $action === 'allowed' || $action === 'monitored') {
            $status_code = 200;
        } elseif ($action === 'challenged') {
            $status_code = (!empty($rule['status_code']) && is_numeric($rule['status_code'])) ? (int) $rule['status_code'] : 429;
        } elseif (isset($rule['category']) && $rule['category'] === '404 Scanner Rate Limit') {
            $status_code = 404;
        } elseif (isset($rule['category']) && (stripos($rule['category'], 'method') !== false || stripos($rule['description'] ?? '', 'method') !== false)) {
            $status_code = 405;
        } elseif (!empty($rule['status_code']) && is_numeric($rule['status_code'])) {
            $status_code = (int) $rule['status_code'];
        }

        $raw_uri    = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '/';
        $uri        = \WebCareProScanner\Security\EvidenceRedactor::request_path($raw_uri);
        $raw_method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper(sanitize_key(wp_unslash($_SERVER['REQUEST_METHOD']))) : 'GET';
        $method     = substr($raw_method, 0, 10);
        $raw_ua     = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
        $user_agent = substr($raw_ua, 0, 300);
        $raw_ref    = isset($_SERVER['HTTP_REFERER']) ? esc_url_raw(wp_unslash($_SERVER['HTTP_REFERER'])) : '';
        $referer    = \WebCareProScanner\Security\EvidenceRedactor::request_path($raw_ref);

        // Rich User Identity Detection
        $user_id          = 0;
        $username         = !empty($rule['username']) ? sanitize_user($rule['username']) : '';
        $user_role        = !empty($rule['user_role']) ? sanitize_key($rule['user_role']) : '';
        $is_authenticated = isset($rule['is_authenticated']) ? (bool) $rule['is_authenticated'] : false;

        if (empty($username) && !doing_filter('determine_current_user') && function_exists('is_user_logged_in') && is_user_logged_in()) {
            $current_user     = wp_get_current_user();
            $user_id          = (int) $current_user->ID;
            $username         = sanitize_user($current_user->user_login);
            $roles            = (array) $current_user->roles;
            $user_role        = !empty($roles) ? sanitize_key(reset($roles)) : 'subscriber';
            $is_authenticated = true;
        } elseif (empty($username)) {
            // Check for unauthenticated login attempt usernames
            // phpcs:ignore WordPress.Security.NonceVerification.Missing
            if (!empty($_POST['log'])) {
                // phpcs:ignore WordPress.Security.NonceVerification.Missing
                $username = sanitize_user(wp_unslash($_POST['log']));
            }
        }

        $payload = substr(\WebCareProScanner\Security\EvidenceRedactor::text(substr((string) ($rule['payload'] ?? ''), 0, 4096)), 0, 255);

        $incident_record = [
            'id'               => 'webcare_' . substr(md5(uniqid((string) wp_rand(), true)), 0, 12),
            'incident_id'      => sanitize_text_field($incident_id),
            'ref_code'         => !empty($rule['ref_code']) ? strtoupper(sanitize_text_field($rule['ref_code'])) : null,
            'timestamp'        => time(),
            'created_at'       => current_time('mysql'),
            'created_at_gmt'   => gmdate('Y-m-d H:i:s'),
            'ip_address'       => sanitize_text_field($ip),
            'request_uri'      => $uri,
            'request_method'   => $method,
            'http_status_code' => (int) $status_code,
            'http_referer'     => !empty($referer) ? $referer : null,
            'rule_id'          => !empty($rule['id']) ? sanitize_text_field($rule['id']) : (!empty($rule['rule_id']) ? sanitize_text_field($rule['rule_id']) : null),
            'rule_name'        => !empty($rule['name']) ? sanitize_text_field($rule['name']) : (!empty($rule['rule_name']) ? sanitize_text_field($rule['rule_name']) : (!empty($rule['category']) ? sanitize_text_field($rule['category']) : null)),
            'rule_category'    => $category,
            'rule_description' => sanitize_text_field($rule['description'] ?? $rule['name'] ?? 'Threat payload intercepted by WebCare firewall.'),
            'payload_sample'   => $payload,
            'user_agent'       => $user_agent,
            'action_taken'     => sanitize_key($action),
            'ban_reason'       => !empty($rule['ban_reason']) ? sanitize_text_field($rule['ban_reason']) : null,
            'ban_source'       => !empty($rule['ban_source']) ? sanitize_key($rule['ban_source']) : null,
            'matching_entry'   => !empty($rule['matching_entry']) ? sanitize_text_field($rule['matching_entry']) : null,
            'user_id'          => $user_id,
            'username'         => $username,
            'user_role'        => $user_role,
            'is_authenticated' => $is_authenticated,
            'hostname'         => isset($_SERVER['HTTP_HOST']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_HOST'])) : '',
            'session_hash'     => substr(hash('sha256', $ip . '|' . $user_agent . '|' . (string) (wp_salt('auth'))), 0, 16),
            'route_class'      => class_exists('\\WebCareProScanner\\Core\\RouteClassifier') ? \WebCareProScanner\Core\RouteClassifier::classify(['REQUEST_URI' => $raw_uri, 'REQUEST_METHOD' => $method])->value : 'public_get',
            'matched_param'    => !empty($rule['target_param']) ? sanitize_text_field($rule['target_param']) : (!empty($rule['param_key']) ? sanitize_text_field($rule['param_key']) : null),
            'matched_param_key'=> !empty($rule['target_param']) ? sanitize_text_field($rule['target_param']) : (!empty($rule['param_key']) ? sanitize_text_field($rule['param_key']) : null),
            'matched_value'    => null,
            'strike_count'     => ($action === 'warned' || !empty($rule['is_warning']))
                ? (isset($rule['strike_info']['strike']) ? ($rule['strike_info']['strike'] . '/4') : (\WebCareProScanner\Firewall\Core\TransientRateLimiter::get_warning_strike($ip, 4)['strike'] . '/4'))
                : null,
            'is_human_score'   => (class_exists(BotReconDefense::class) && BotReconDefense::has_valid_clearance_cookie($ip, $user_agent)) ? 95 : ($is_authenticated ? 90 : (stripos($user_agent, 'bot') !== false || stripos($user_agent, 'crawl') !== false ? 5 : 50)),
            'cf_sync_enabled'  => class_exists('\\WebCareProScanner\\System\\SettingsManager') ? (!empty(\WebCareProScanner\System\SettingsManager::get_settings()['cloudflare_enabled']) && !empty(\WebCareProScanner\System\SettingsManager::get_settings()['cloudflare_auto_sync_bans'])) : false,
            'cf_connected'     => class_exists('\\WebCareProScanner\\System\\SettingsManager') ? (!empty(\WebCareProScanner\System\SettingsManager::get_settings()['cloudflare_enabled']) && !empty(\WebCareProScanner\System\SettingsManager::get_settings()['has_cloudflare_key'])) : false,
            'decision'             => !empty($rule['decision']) ? sanitize_key($rule['decision']) : (in_array($action, ['blocked', 'block'], true) ? 'block' : ($action === 'warned' ? 'warn' : ($action === 'challenged' ? 'challenge' : ($action === 'detected' ? 'allow' : sanitize_key($action))))),
            'enforcement_outcome'  => !empty($rule['enforcement_outcome']) ? sanitize_key($rule['enforcement_outcome']) : (in_array($action, ['blocked', 'warned', 'challenged'], true) ? 'completed' : 'degraded'),
            'cf_operation_id'      => !empty($rule['cf_operation_id']) ? sanitize_text_field($rule['cf_operation_id']) : null,
            'cf_sync_state'        => !empty($rule['cf_sync_state'])
                ? sanitize_key($rule['cf_sync_state'])
                : (!empty($rule['cf_operation_id'])
                    ? 'queued'
                    : ((class_exists('\\WebCareProScanner\\System\\SettingsManager') && !empty(\WebCareProScanner\System\SettingsManager::get_settings()['cloudflare_enabled']) && !empty(\WebCareProScanner\System\SettingsManager::get_settings()['cloudflare_auto_sync_bans']))
                        ? 'not_queued'
                        : 'disabled')),
        ];

        self::append_record_to_file($incident_record);

        // Maintain atomic O(1) lifetime blocked incidents counter in Vault JSON (zero SQL overhead)
        if ($action === 'blocked') {
            \WebCareProScanner\Firewall\Core\WafVaultManager::increment_blocked_counter(1);
        }

        return $incident_id;
    }

    /**
     * Atomically append a record to today's daily JSON file.
     * Enforces rotation check BEFORE writing to guarantee file size limit (10MB) is never exceeded.
     *
     * @param array $record
     * @return bool
     */
    private static function append_record_to_file(array $record): bool {
        if (!self::ensure_directory_secured()) {
            // Fail-safe: Refuse to write sensitive payload logs into an unverified or unprotected directory
            return false;
        }
        $dir = self::get_storage_dir();

        $filename = self::get_daily_filename();
        $filepath = $dir . '/' . $filename;

        $json_line = wp_json_encode($record, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if ($json_line === false) {
            return false;
        }
        $line_payload = $json_line . "\n";
        $expected_len = strlen($line_payload);

        // Serialize rotation + append under a single exclusive lockfile so concurrent writers never split/lose lines (O2)
        $lock_path = $filepath . '.lock';
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $lock_fp = @fopen($lock_path, 'c');
        if ($lock_fp) {
            @flock($lock_fp, LOCK_EX);
        }

        try {
            clearstatcache(true, $filepath);
            // Rotation Guard: If single partition file exceeds 10MB, rotate it to .1, .2, .3 under the lock
            if (file_exists($filepath) && @filesize($filepath) >= (10 * 1024 * 1024)) {
                for ($i = 3; $i >= 1; $i--) {
                    $old_rot = $filepath . '.' . $i;
                    if ($i === 3 && file_exists($old_rot)) {
                        wp_delete_file($old_rot);
                    } elseif (file_exists($old_rot)) {
                        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Locked local log rotation
                        @rename($old_rot, $filepath . '.' . ($i + 1));
                    }
                }
                // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Locked local log rotation
                @rename($filepath, $filepath . '.1');
            }

            // phpcs:ignore WordPress.WP.AlternativeFileSystem.file_put_contents_file_put_contents
            $bytes = @file_put_contents($filepath, $line_payload, FILE_APPEND | LOCK_EX);
            $write_ok = ($bytes !== false && $bytes === $expected_len);
            if ($write_ok) {
                \WebCareProScanner\Firewall\Core\WafVaultManager::update_daily_index($record);
            }
            return $write_ok;
        } finally {
            if ($lock_fp) {
                @flock($lock_fp, LOCK_UN);
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                @fclose($lock_fp);
            }
        }
    }

    /**
     * Get a list of all available daily log files with metadata.
     *
     * @return array
     */
    public static function get_available_files(): array {
        $dir = self::get_storage_dir();
        if (!is_dir($dir)) {
            return [];
        }

        $files   = scandir($dir);
        $results = [];

        foreach ($files as $file) {
            // Match main daily log files and rotated segments (.json, .json.1, .json.2, .json.3)
            if ($file === '.' || $file === '..' || !preg_match('/-waf-logs\.json(?:\.\d+)?$/', $file)) {
                continue;
            }

            $filepath = $dir . '/' . $file;
            if (!is_file($filepath)) {
                continue;
            }

            $date_str = self::parse_date_from_filename($file);
            $size     = filesize($filepath) ?: 0;
            $mtime    = filemtime($filepath) ?: time();

            $results[] = [
                'filename'    => $file,
                'date'        => $date_str ?? gmdate('Y-m-d', $mtime),
                'size_bytes'  => $size,
                'size_human'  => size_format($size),
                'modified_at' => gmdate('Y-m-d H:i:s', $mtime),
            ];
        }

        // Sort descending by date (newest days first)
        usort($results, function ($a, $b) {
            return strcmp($b['date'], $a['date']);
        });

        return $results;
    }

    /**
     * Query WAF logs across daily files with time-window filtering, text search, sorting, and pagination.
     *
     * @param array $filters [
     *    'range'       => 'today'|'daily'|'7days'|'30days'|'6months'|'all',
     *    'date'        => 'YYYY-MM-DD' or filename (for 'daily' range),
     *    'search'      => string,
     *    'category'    => string,
     *    'action'      => string,
     *    'method'      => string,
     *    'ip'          => string,
     *    'status_code' => int|string,
     *    'sort_by'     => 'created_at'|'ip_address'|'username'|'rule_category'|'action_taken'|'http_status_code'|'request_method',
     *    'sort_order'  => 'asc'|'desc'
     * ]
     * @param int   $limit
     * @param int   $offset
     * @return array
     */
    public static function query_logs(array $filters = [], int $limit = 50, int $offset = 0): array {
        // Resolve Customer Support Reference Code / Incident transient aliases so searches like WEBCARE-ABTS
        // also match linked incident_id records and remain discoverable even if a transient-only block occurred.
        $lockout_transient = null;
        if (!empty($filters['search']) && is_string($filters['search'])) {
            $clean_search = ltrim(strtoupper((string) preg_replace('/\s+/', '', trim($filters['search']))), '#');
            if ($clean_search !== '' && !str_starts_with($clean_search, 'WEBCARE-') && (preg_match('/^[A-Z0-9]{4}$/', $clean_search) || preg_match('/^[A-F0-9]{8}$/', $clean_search))) {
                $clean_search = 'WEBCARE-' . $clean_search;
            }
            if (str_starts_with($clean_search, 'WEBCARE-')) {
                $t_data = self::lookup_lockout_index($clean_search);
                if (!is_array($t_data) && function_exists('get_transient')) {
                    $t_data = get_transient('webcareproscan_lockout_' . $clean_search);
                }
                if (is_array($t_data) && !empty($t_data['client_ip'])) {
                    $lockout_transient = $t_data;
                    $aliases = [];
                    if (!empty($t_data['ref_code'])) {
                        $aliases[] = strtolower((string) $t_data['ref_code']);
                    }
                    if (!empty($t_data['incident_id'])) {
                        $aliases[] = strtolower((string) $t_data['incident_id']);
                    }
                    $filters['_search_aliases'] = array_values(array_unique($aliases));
                }
            }
        }

        $files_to_read = self::resolve_target_files($filters);
        if (empty($files_to_read) && empty($lockout_transient)) {
            return [
                'logs'            => [],
                'total'           => 0,
                'page'            => 1,
                'total_pages'     => 1,
                'limit'           => $limit,
                'offset'          => $offset,
                'available_files' => self::get_available_files(),
            ];
        }

        $all_matched = [];
        $is_export   = !empty($filters['is_export']);
        $max_needed  = $is_export ? 25000 : ($offset + $limit + 100);
        $total_found = 0;
        $sort_by     = sanitize_key($filters['sort_by'] ?? 'created_at');
        $sort_order  = strtolower(sanitize_key($filters['sort_order'] ?? 'desc')) === 'asc' ? 'asc' : 'desc';
        $is_desc_time = ($sort_order === 'desc' && in_array($sort_by, ['created_at', 'timestamp'], true));

        foreach ($files_to_read as $filepath) {
            if (!file_exists($filepath) || !is_readable($filepath)) {
                continue;
            }

            if ($is_desc_time) {
                // Reverse-line streaming from EOF backwards for default newest-first display
                self::stream_file_reverse(
                    $filepath,
                    function (array $record) use (&$all_matched, &$total_found, $filters, $max_needed): bool {
                        if (!self::record_matches_filters($record, $filters)) {
                            return true;
                        }

                        $total_found++;
                        if (count($all_matched) < $max_needed) {
                            $all_matched[] = $record;
                        }

                        return count($all_matched) < $max_needed;
                    }
                );
            } else {
                // Forward streaming for ASC or non-timestamp custom sorting
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Low-memory progressive streaming of partitioned JSONL log files
                $handle = @fopen($filepath, 'r');
                if (!$handle) {
                    continue;
                }

                while (($line = fgets($handle)) !== false) {
                    $line = trim($line);
                    if ($line === '' || $line[0] !== '{') {
                        continue;
                    }

                    $record = json_decode($line, true);
                    if (!is_array($record)) {
                        continue;
                    }

                    // Apply in-memory stream filtering
                    if (!self::record_matches_filters($record, $filters)) {
                        continue;
                    }

                    $total_found++;
                    if (count($all_matched) < $max_needed) {
                        $all_matched[] = $record;
                    }
                }

                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Stream resource cleanup
                fclose($handle);
            }
        }

        // Fallback: if a Support Code transient exists (e.g. from a burst-deduped block page) and no disk log matched it,
        // surface the transient telemetry record cleanly so searching WEBCARE-XXXX never returns "nothing found".
        if (empty($all_matched) && is_array($lockout_transient)) {
            $ts = (int) ($lockout_transient['timestamp'] ?? time());
            $synthetic = [
                'id'               => 'webcare_t_' . substr(md5(($lockout_transient['incident_id'] ?? '') . ($lockout_transient['ref_code'] ?? '')), 0, 10),
                'incident_id'      => (string) ($lockout_transient['incident_id'] ?? 'WEBCARE-BLOCK'),
                'ref_code'         => (string) ($lockout_transient['ref_code'] ?? ''),
                'timestamp'        => $ts,
                'created_at'       => gmdate('Y-m-d H:i:s', $ts),
                'created_at_gmt'   => gmdate('Y-m-d H:i:s', $ts),
                'ip_address'       => (string) ($lockout_transient['client_ip'] ?? ''),
                'request_uri'      => (string) ($lockout_transient['request_uri'] ?? '/'),
                'request_method'   => 'get',
                'http_status_code' => 403,
                'http_referer'     => null,
                'rule_id'          => (string) ($lockout_transient['rule_id'] ?? 'WAF-BLOCK'),
                'rule_name'        => (string) ($lockout_transient['rule_name'] ?? 'Security Shield'),
                'rule_category'    => sanitize_key((string) ($lockout_transient['rule_category'] ?? 'general_defense')),
                'rule_description' => (string) ($lockout_transient['description'] ?? 'Automated defense rule triggered.'),
                'payload_sample'   => sprintf('Support Code: %s | Client IP: %s | URI: %s', (string) ($lockout_transient['ref_code'] ?? ''), (string) ($lockout_transient['client_ip'] ?? ''), (string) ($lockout_transient['request_uri'] ?? '/')),
                'user_agent'       => '',
                'action_taken'     => 'blocked',
                'ban_reason'       => null,
                'ban_source'       => null,
                'matching_entry'   => null,
                'user_id'          => 0,
                'username'         => '',
                'user_role'        => '',
                'is_authenticated' => false,
                'hostname'         => '',
            ];
            $all_matched[] = $synthetic;
            $total_found++;
        }

        $total = max($total_found, count($all_matched));

        // Preserve stream arrival sequence for deterministic tie-breaking on identical timestamps
        foreach ($all_matched as $idx => &$entry) {
            $entry['_stream_idx'] = $idx;
        }
        unset($entry);

        // Aggregate per-IP attacker activity and lifetime attribution across all matched records
        $ip_stats = [];
        foreach ($all_matched as $idx => $entry) {
            $entry_ip = (string) ($entry['ip_address'] ?? '');
            if ($entry_ip === '') {
                continue;
            }
            $entry_ts = isset($entry['timestamp']) ? (int) $entry['timestamp'] : (int) strtotime((string) ($entry['created_at'] ?? 'now'));
            $entry_id = (string) ($entry['id'] ?? (string) $idx);

            if (!isset($ip_stats[$entry_ip])) {
                $ip_stats[$entry_ip] = [
                    'total_hits'       => 0,
                    'first_seen'       => $entry_ts,
                    'last_seen'        => $entry_ts,
                    'latest_log_id'    => $entry_id,
                    'latest_timestamp' => $entry_ts,
                    'latest_stream_idx'=> $idx,
                    'categories'       => [],
                    'endpoints'        => [],
                ];
            }

            $ip_stats[$entry_ip]['total_hits']++;

            if ($entry_ts < $ip_stats[$entry_ip]['first_seen']) {
                $ip_stats[$entry_ip]['first_seen'] = $entry_ts;
            }

            if ($entry_ts > $ip_stats[$entry_ip]['latest_timestamp'] ||
               ($entry_ts === $ip_stats[$entry_ip]['latest_timestamp'] && $idx >= $ip_stats[$entry_ip]['latest_stream_idx'])) {
                $ip_stats[$entry_ip]['latest_timestamp']  = $entry_ts;
                $ip_stats[$entry_ip]['latest_stream_idx'] = $idx;
                $ip_stats[$entry_ip]['latest_log_id']     = $entry_id;
                $ip_stats[$entry_ip]['last_seen']         = $entry_ts;
            }

            if (!empty($entry['rule_category'])) {
                $ip_stats[$entry_ip]['categories'][$entry['rule_category']] = true;
            }
            if (!empty($entry['request_uri'])) {
                $clean_path = (string) wp_parse_url($entry['request_uri'], PHP_URL_PATH);
                $ip_stats[$entry_ip]['endpoints'][$clean_path !== '' ? $clean_path : $entry['request_uri']] = true;
            }
        }

        // Sorting
        $sort_by    = sanitize_key($filters['sort_by'] ?? 'created_at');
        $sort_order = strtolower(sanitize_key($filters['sort_order'] ?? 'desc')) === 'asc' ? 'asc' : 'desc';

        usort($all_matched, function ($a, $b) use ($sort_by, $sort_order) {
            $val_a = $a[$sort_by] ?? '';
            $val_b = $b[$sort_by] ?? '';

            if ($sort_by === 'created_at' || $sort_by === 'timestamp') {
                $ts_a = isset($a['timestamp']) ? (int) $a['timestamp'] : strtotime((string) $val_a);
                $ts_b = isset($b['timestamp']) ? (int) $b['timestamp'] : strtotime((string) $val_b);
                $cmp  = ($ts_a <=> $ts_b);
                if ($cmp === 0) {
                    $idx_a = (int) ($a['_stream_idx'] ?? 0);
                    $idx_b = (int) ($b['_stream_idx'] ?? 0);
                    $cmp   = ($idx_a <=> $idx_b);
                }
            } elseif ($sort_by === 'http_status_code') {
                $cmp = ((int) $val_a <=> (int) $val_b);
            } elseif ($sort_by === 'ip_address') {
                // Natural/IP sorting
                $cmp = ip2long($val_a) && ip2long($val_b)
                    ? (ip2long($val_a) <=> ip2long($val_b))
                    : strnatcasecmp((string) $val_a, (string) $val_b);
            } else {
                $cmp = strcasecmp((string) $val_a, (string) $val_b);
            }

            return $sort_order === 'asc' ? $cmp : -$cmp;
        });

        // Determine terminal (latest) hit ID per IP based on the final display sort order
        $terminal_hit_ids = [];
        if ($sort_order === 'desc') {
            foreach ($all_matched as $entry) {
                $entry_ip = (string) ($entry['ip_address'] ?? '');
                if ($entry_ip !== '' && !isset($terminal_hit_ids[$entry_ip])) {
                    $terminal_hit_ids[$entry_ip] = (string) ($entry['id'] ?? '');
                }
            }
        } else {
            foreach ($all_matched as $entry) {
                $entry_ip = (string) ($entry['ip_address'] ?? '');
                if ($entry_ip !== '') {
                    $terminal_hit_ids[$entry_ip] = (string) ($entry['id'] ?? '');
                }
            }
        }

        // Pagination
        $max_limit   = !empty($filters['is_export']) ? 25000 : 500;
        $limit       = max(1, min($max_limit, $limit));
        $offset      = max(0, $offset);
        $sliced_logs = array_slice($all_matched, $offset, $limit);
        $total_pages = max(1, (int) ceil($total / $limit));
        $page        = (int) floor($offset / $limit) + 1;

        // Correlate active blocklist and Cloudflare Edge sync state using canonical option keys
        $all_block_meta  = class_exists(FirewallEngine::class) ? FirewallEngine::get_all_block_meta() : [];
        $cf_settings     = class_exists('\WebCareProScanner\System\SettingsManager')
            ? \WebCareProScanner\System\SettingsManager::get_settings()
            : [];
        $raw_blocked_ips = is_array($cf_settings) ? (string) ($cf_settings['waf_blocked_ips'] ?? '') : '';
        $blocked_ip_set  = [];
        foreach (array_filter(array_map('trim', explode("\n", str_replace("\r", '', $raw_blocked_ips)))) as $b_line) {
            $b_ip = trim((string) (preg_split('/[\s#]+/', $b_line)[0] ?? ''));
            if ($b_ip !== '') {
                $blocked_ip_set[$b_ip] = true;
            }
        }

        $edge_option_key  = class_exists('\WebCareProScanner\Firewall\CAF\CloudflareIpListSynchronizer')
            ? \WebCareProScanner\Firewall\CAF\CloudflareIpListSynchronizer::OPTION_ACTIVE_EDGE_BANS
            : 'webcare_cf_active_edge_bans';
        $queue_option_key = class_exists('\WebCareProScanner\Firewall\CAF\CloudflareIpListSynchronizer')
            ? \WebCareProScanner\Firewall\CAF\CloudflareIpListSynchronizer::OPTION_BAN_QUEUE
            : 'webcare_cf_pending_ban_queue';

        $active_edge_bans = get_option($edge_option_key, []);
        if (!is_array($active_edge_bans)) {
            $active_edge_bans = [];
        }
        $pending_cf_queue = get_option($queue_option_key, []);
        if (!is_array($pending_cf_queue)) {
            $pending_cf_queue = [];
        }

        $cf_auto_sync_enabled = !empty($cf_settings['cloudflare_enabled']) && !empty($cf_settings['cloudflare_auto_sync_bans']);
        $cf_connected         = !empty($cf_settings['cloudflare_enabled']) && (!empty($cf_settings['has_cloudflare_key']) || !empty($cf_settings['cloudflare_api_token']));

        foreach ($sliced_logs as &$log) {
            $log['request_uri'] = \WebCareProScanner\Security\EvidenceRedactor::request_path((string) ($log['request_uri'] ?? ''));
            $log['http_referer'] = \WebCareProScanner\Security\EvidenceRedactor::request_path((string) ($log['http_referer'] ?? '')) ?: null;
            $log['matched_value'] = null;
            $log['payload_sample'] = \WebCareProScanner\Security\EvidenceRedactor::text((string) ($log['payload_sample'] ?? ''));
            $ip        = (string) ($log['ip_address'] ?? '');
            $is_banned = false;
            $cf_synced = false;
            $cf_queued = false;
            $cf_sync_status = '';
            $cf_sync_error  = '';
            $ban_scope = 'none';
            $ban_meta  = null;

            if ($ip !== '') {
                if (isset($blocked_ip_set[$ip]) || isset($all_block_meta[$ip])) {
                    $is_banned = true;
                    $ban_meta  = $all_block_meta[$ip] ?? null;
                }
                if (isset($active_edge_bans[$ip])) {
                    $edge_state = (string) ($active_edge_bans[$ip]['state'] ?? 'active');
                    if ($edge_state === 'pending_create') {
                        $cf_queued = true;
                    } else {
                        $cf_synced = true;
                    }
                } else {
                    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                        $octets = explode('.', $ip);
                        if (count($octets) === 4) {
                            $cidr24 = "{$octets[0]}.{$octets[1]}.{$octets[2]}.0/24";
                            if (isset($active_edge_bans[$cidr24]) && (($active_edge_bans[$cidr24]['state'] ?? 'active') !== 'pending_create')) {
                                $cf_synced = true;
                            }
                        }
                    } elseif (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
                        $packed = @inet_pton($ip);
                        if ($packed !== false) {
                            $cidr64 = implode(':', str_split(bin2hex(substr($packed, 0, 8)), 4)) . '::/64';
                            if (isset($active_edge_bans[$cidr64]) && (($active_edge_bans[$cidr64]['state'] ?? 'active') !== 'pending_create')) {
                                $cf_synced = true;
                            }
                        }
                    }
                }

                $pending_entry  = isset($pending_cf_queue[$ip]) && is_array($pending_cf_queue[$ip]) ? $pending_cf_queue[$ip] : null;
                $cf_sync_status = is_array($pending_entry) ? (string) ($pending_entry['status'] ?? 'pending') : '';
                $cf_sync_error  = is_array($pending_entry) ? (string) ($pending_entry['last_error'] ?? '') : '';
                if (!$cf_synced) {
                    if ($cf_sync_status === 'dead_letter') {
                        $cf_queued = false;
                    } elseif ($pending_entry !== null || (($log['cf_sync_state'] ?? '') === 'queued')) {
                        $cf_queued = true;
                    }
                }

                if ($cf_synced) {
                    $is_banned = true;
                    $ban_scope = 'edge_synced';
                } elseif ($is_banned && $cf_queued) {
                    $ban_scope = 'edge_queued';
                } elseif ($is_banned) {
                    $ban_scope = 'local';
                }
            }

            $log['is_banned']       = $is_banned;
            $log['cf_synced']       = $cf_synced;
            $log['cf_queued']       = $cf_queued;
            $log['cf_sync_failed']  = ($cf_sync_status === 'dead_letter');
            $log['cf_sync_error']   = $cf_sync_error;
            $log['ban_scope']       = $ban_scope;
            $log['cf_sync_enabled'] = $cf_auto_sync_enabled;
            $log['cf_connected']    = $cf_connected;
            if ($ban_meta) {
                $log['ban_meta'] = $ban_meta;
            }

            // Attacker activity timeline & terminal hit correlation
            $log_id                     = (string) ($log['id'] ?? '');
            $is_last_hit                = ($ip !== '' && ($terminal_hit_ids[$ip] ?? '') === $log_id);
            $log['is_last_hit_for_ip']  = $is_last_hit;
            $log['ip_total_hits']       = isset($ip_stats[$ip]) ? (int) $ip_stats[$ip]['total_hits'] : 1;
            $log['ip_first_seen']       = isset($ip_stats[$ip]) ? (int) $ip_stats[$ip]['first_seen'] : (isset($log['timestamp']) ? (int) $log['timestamp'] : time());
            $log['ip_last_seen']        = isset($ip_stats[$ip]) ? (int) $ip_stats[$ip]['last_seen'] : (isset($log['timestamp']) ? (int) $log['timestamp'] : time());
            $log['ip_distinct_vectors'] = isset($ip_stats[$ip]) ? array_values(array_keys($ip_stats[$ip]['categories'])) : [];
            $log['ip_distinct_targets'] = isset($ip_stats[$ip]) ? array_values(array_keys($ip_stats[$ip]['endpoints'])) : [];
            unset($log['_stream_idx']);
        }
        unset($log);

        return [
            'logs'            => $sliced_logs,
            'total'           => $total,
            'page'            => $page,
            'total_pages'     => $total_pages,
            'limit'           => $limit,
            'offset'          => $offset,
            'available_files' => self::get_available_files(),
        ];
    }

    /**
     * Check if a log record satisfies the search and facet filters.
     *
     * @param array $record
     * @param array $filters
     * @return bool
     */
    private static function record_matches_filters(array $record, array $filters): bool {
        // Keyword Search
        if (!empty($filters['search'])) {
            $needle = ltrim(strtolower(trim((string) $filters['search'])), '#');
            $haystack = strtolower(
                ($record['incident_id'] ?? '') . ' ' .
                ($record['ref_code'] ?? '') . ' ' .
                ($record['rule_id'] ?? '') . ' ' .
                ($record['rule_name'] ?? '') . ' ' .
                ($record['rule_category'] ?? '') . ' ' .
                ($record['ip_address'] ?? '') . ' ' .
                ($record['request_uri'] ?? '') . ' ' .
                ($record['rule_description'] ?? '') . ' ' .
                ($record['payload_sample'] ?? '') . ' ' .
                ($record['user_agent'] ?? '') . ' ' .
                ($record['username'] ?? '') . ' ' .
                ($record['http_referer'] ?? '')
            );
            $matched_search = ($needle === '' || strpos($haystack, $needle) !== false);
            if (!$matched_search && !empty($filters['_search_aliases']) && is_array($filters['_search_aliases'])) {
                foreach ($filters['_search_aliases'] as $alias) {
                    if ($alias !== '' && strpos($haystack, $alias) !== false) {
                        $matched_search = true;
                        break;
                    }
                }
            }
            if (!$matched_search) {
                return false;
            }
        }

        // Status code filter
        if (!empty($filters['status_code']) && $filters['status_code'] !== 'all') {
            if ((int) ($record['http_status_code'] ?? 0) !== (int) $filters['status_code']) {
                return false;
            }
        }

        // Category filter
        if (!empty($filters['category']) && $filters['category'] !== 'all') {
            $cat = sanitize_key($filters['category']);
            $record_cat = sanitize_key($record['rule_category'] ?? '');

            // Grouped auth category matching
            if ($cat === 'authentication' || $cat === 'auth_all') {
                if ($record_cat !== 'authentication' && strpos($record_cat, 'auth') === false) {
                    return false;
                }
            } elseif ($cat === 'auth_failed') {
                if ($record_cat !== 'authentication' && $record_cat !== 'auth_failed' && strpos($record_cat, 'auth') === false) {
                    return false;
                }
                if (($record['action_taken'] ?? '') !== 'blocked' && ($record['http_status_code'] ?? 0) !== 401 && ($record['http_status_code'] ?? 0) !== 403) {
                    return false;
                }
            } elseif ($cat === 'auth_success') {
                if ($record_cat !== 'authentication' && $record_cat !== 'auth_success' && strpos($record_cat, 'auth') === false) {
                    return false;
                }
                if (($record['action_taken'] ?? '') !== 'allowed' && ($record['http_status_code'] ?? 0) !== 200) {
                    return false;
                }
            } elseif ($record_cat !== $cat) {
                return false;
            }
        }

        // Action filter (blocked vs detected)
        if (!empty($filters['action']) && $filters['action'] !== 'all') {
            if (($record['action_taken'] ?? '') !== $filters['action']) {
                return false;
            }
        }

        // Method filter
        if (!empty($filters['method']) && $filters['method'] !== 'all') {
            if (strcasecmp((string) ($record['request_method'] ?? ''), (string) $filters['method']) !== 0) {
                return false;
            }
        }

        // IP filter
        if (!empty($filters['ip'])) {
            if (stripos((string) ($record['ip_address'] ?? ''), trim($filters['ip'])) === false) {
                return false;
            }
        }

        return true;
    }

    /**
     * Stream a JSONL file in reverse line-by-line order from EOF backwards.
     * Uses bounded 64 KB sliding window chunks to guarantee zero memory bloat while
     * delivering newest log events immediately.
     *
     * @param string   $filepath Target JSONL file path.
     * @param callable $callback Function receiving parsed array, returns false to stop early.
     * @param int      $chunk_size Window buffer size in bytes (default 64 KB).
     */
    public static function stream_file_reverse(string $filepath, callable $callback, int $chunk_size = 65536): void {
        $file_size = filesize($filepath);
        if ($file_size === false || $file_size <= 0) {
            return;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fp = @fopen($filepath, 'rb');
        if (!$fp) {
            return;
        }

        $pos = $file_size;
        $remainder = '';

        while ($pos > 0) {
            $read_size = min($pos, $chunk_size);
            $pos -= $read_size;
            fseek($fp, $pos);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
            $chunk = fread($fp, $read_size);
            if ($chunk === false) {
                break;
            }

            $content = $chunk . $remainder;
            $lines   = explode("\n", $content);

            // The first element might be an incomplete line; hold it as remainder for the previous chunk
            $remainder = ($pos > 0) ? (string) array_shift($lines) : '';

            // Process lines in reverse order (bottom to top)
            for ($i = count($lines) - 1; $i >= 0; $i--) {
                $line = trim($lines[$i]);
                if ($line === '' || $line[0] !== '{') {
                    continue;
                }

                $record = json_decode($line, true);
                if (!is_array($record)) {
                    continue;
                }

                $continue = $callback($record);
                if ($continue === false) {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                    fclose($fp);
                    return;
                }
            }
        }

        // Process any leftover first line at the very beginning of the file
        if ($remainder !== '') {
            $line = trim($remainder);
            if ($line !== '' && $line[0] === '{') {
                $record = json_decode($line, true);
                if (is_array($record)) {
                    $callback($record);
                }
            }
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
        fclose($fp);
    }

    /**
     * Resolve target filepaths based on range and date filter.
     *
     * @param array $filters
     * @return array
     */
    private static function resolve_target_files(array $filters): array {
        $dir   = self::get_storage_dir();
        $range = $filters['range'] ?? 'today';

        if ($range === 'today' || $range === 'recent') {
            $today_file = $dir . '/' . self::get_daily_filename();
            if (file_exists($today_file)) {
                return [$today_file];
            }
            // Seamless fallback: If no attacks have arrived today yet, display the most recent partition file
            $available = self::get_available_files();
            if (!empty($available)) {
                $latest = $dir . '/' . $available[0]['filename'];
                return file_exists($latest) ? [$latest] : [];
            }
            return [];
        }

        if ($range === 'daily') {
            $date_input = trim($filters['date'] ?? '');
            if (!empty($date_input)) {
                // Check if user passed full filename or ISO date
                if (preg_match('/-waf-logs\.json$/', $date_input)) {
                    $target = $dir . '/' . basename($date_input);
                    return file_exists($target) ? [$target] : [];
                }
                $ts = strtotime($date_input);
                if ($ts !== false) {
                    $target = $dir . '/' . self::get_daily_filename($ts);
                    return file_exists($target) ? [$target] : [];
                }
            }
            // Fallback to today if no date provided
            $today_file = $dir . '/' . self::get_daily_filename();
            return file_exists($today_file) ? [$today_file] : [];
        }

        // Multi-day ranges
        $days_cutoff = 0;
        if ($range === '7days') {
            $days_cutoff = 7;
        } elseif ($range === '30days' || $range === '1month') {
            $days_cutoff = 30;
        } elseif ($range === '6months' || $range === '180days') {
            $days_cutoff = 180;
        }

        $available = self::get_available_files();
        $matched   = [];
        $cutoff_ts = $days_cutoff > 0 ? (time() - ($days_cutoff * 86400)) : 0;

        foreach ($available as $finfo) {
            $file_ts = strtotime($finfo['date']);
            if ($days_cutoff === 0 || ($file_ts !== false && $file_ts >= $cutoff_ts)) {
                $matched[] = $dir . '/' . $finfo['filename'];
            }
        }

        return $matched;
    }

    /**
     * Compute aggregate metrics and statistics from daily JSON files.
     *
     * @param string $range 'today'|'7days'|'30days'|'6months'|'all'
     * @return array
     */
    public static function get_log_stats(string $range = 'today'): array {
        $files = self::resolve_target_files(['range' => $range]);

        $total_intercepted = 0;
        $blocked_count     = 0;
        $detected_count    = 0;
        $unique_ips        = [];
        $categories        = [];
        $top_ips           = [];
        $targets           = [];
        $methods           = [];
        $hourly_buckets    = [];

        $one_day_ago = time() - 86400;

        foreach ($files as $filepath) {
            if (!file_exists($filepath) || !is_readable($filepath)) {
                continue;
            }

            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Low-memory progressive streaming of partitioned JSONL log files
            $handle = @fopen($filepath, 'r');
            if (!$handle) {
                continue;
            }

            while (($line = fgets($handle)) !== false) {
                $line = trim($line);
                if ($line === '' || $line[0] !== '{') {
                    continue;
                }

                $rec = json_decode($line, true);
                if (!is_array($rec)) {
                    continue;
                }

                $total_intercepted++;
                $action = $rec['action_taken'] ?? 'blocked';
                $ip     = $rec['ip_address'] ?? 'unknown';
                $cat    = $rec['rule_category'] ?? 'general';
                $uri    = $rec['request_uri'] ?? '/';
                $method = $rec['request_method'] ?? 'GET';
                $ts     = (int) ($rec['timestamp'] ?? (isset($rec['created_at']) ? strtotime($rec['created_at']) : 0));

                if ($action === 'blocked') {
                    $blocked_count++;
                } else {
                    $detected_count++;
                }

                $unique_ips[$ip] = true;

                $categories[$cat]  = ($categories[$cat] ?? 0) + 1;
                $targets[$uri]     = ($targets[$uri] ?? 0) + 1;
                $methods[$method]  = ($methods[$method] ?? 0) + 1;

                if (!isset($top_ips[$ip])) {
                    $top_ips[$ip] = [
                        'count'          => 0,
                        'last_seen'      => $rec['created_at'] ?? '',
                        'primary_reason' => $cat,
                    ];
                }
                $top_ips[$ip]['count']++;

                if ($ts >= $one_day_ago) {
                    $slot = gmdate('Y-m-d H:00', $ts);
                    $hourly_buckets[$slot] = ($hourly_buckets[$slot] ?? 0) + 1;
                }
            }

            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Stream resource cleanup
            fclose($handle);
        }

        // Sort Top Categories
        arsort($categories);
        $top_categories = [];
        foreach (array_slice($categories, 0, 8, true) as $k => $v) {
            $top_categories[] = ['rule_category' => $k, 'count' => $v];
        }

        // Sort Top IPs
        uasort($top_ips, function ($a, $b) {
            return $b['count'] <=> $a['count'];
        });
        $formatted_top_ips = [];
        foreach (array_slice($top_ips, 0, 10, true) as $ip_str => $data) {
            $formatted_top_ips[] = [
                'ip_address'     => $ip_str,
                'count'          => $data['count'],
                'last_seen'      => $data['last_seen'],
                'primary_reason' => $data['primary_reason'],
            ];
        }

        // Sort Top Targets
        arsort($targets);
        $top_targets = [];
        foreach (array_slice($targets, 0, 8, true) as $k => $v) {
            $top_targets[] = ['request_uri' => $k, 'count' => $v];
        }

        // Sort Methods
        arsort($methods);
        $methods_breakdown = [];
        foreach ($methods as $k => $v) {
            $methods_breakdown[] = ['request_method' => $k, 'count' => $v];
        }

        // Format Hourly Trend
        ksort($hourly_buckets);
        $hourly_trend = [];
        foreach ($hourly_buckets as $slot => $count) {
            $hourly_trend[] = ['hour_slot' => $slot, 'count' => $count];
        }

        return [
            'total_intercepted' => $total_intercepted,
            'blocked_24h'       => $blocked_count,
            'detected_learning' => $detected_count,
            'unique_attack_ips' => count($unique_ips),
            'top_categories'    => $top_categories,
            'top_ips'           => $formatted_top_ips,
            'top_targets'       => $top_targets,
            'methods_breakdown' => $methods_breakdown,
            'hourly_trend'      => $hourly_trend,
        ];
    }

    /**
     * Get the configured log retention period in days.
     *
     * @return int
     */
    public static function get_retention_days(): int {
        $settings = \WebCareProScanner\System\SettingsManager::get_settings();
        if (isset($settings['waf_log_retention_days'])) {
            return (int) $settings['waf_log_retention_days'];
        }
        return (int) get_option(self::RETENTION_OPTION, self::DEFAULT_RETENTION_DAYS);
    }

    /**
     * Set the log retention period in days.
     *
     * @param int $days
     * @return bool
     */
    public static function set_retention_days(int $days): bool {
        $valid_options = [7, 14, 30, 60, 90, 180, 365, 0]; // 0 = keep forever
        if (!in_array($days, $valid_options, true)) {
            $days = self::DEFAULT_RETENTION_DAYS;
        }
        $updated = update_option(self::RETENTION_OPTION, $days, false);
        $settings = \WebCareProScanner\System\SettingsManager::get_settings();
        $settings['waf_log_retention_days'] = $days;
        \WebCareProScanner\System\SettingsManager::save_settings($settings);
        return $updated || true;
    }

    /**
     * Prune expired daily WAF JSON files older than retention policy.
     * Can be invoked via WP-Cron or manually by an administrator.
     *
     * @return int Number of pruned files.
     */
    public static function prune_expired_logs(?int $custom_retention_days = null): int {
        $retention_days = $custom_retention_days ?? self::get_retention_days();
        if ($retention_days <= 0) {
            return 0; // Keep forever
        }

        $dir = self::get_storage_dir();
        if (!is_dir($dir)) {
            return 0;
        }

        $cutoff_time = time() - ($retention_days * 86400);
        $files       = scandir($dir);
        $pruned      = 0;

        foreach ($files as $file) {
            if (!preg_match('/-waf-logs\.json(?:\.\d+)?$/', $file)) {
                continue;
            }

            $date_str = self::parse_date_from_filename($file);
            $filepath = $dir . '/' . $file;

            if ($date_str) {
                $file_time = strtotime($date_str);
            } else {
                $file_time = filemtime($filepath);
            }

            if ($file_time !== false && $file_time < $cutoff_time) {
                wp_delete_file($filepath);
                $pruned++;
            }
        }

        return $pruned;
    }

    /**
     * Delete a single incident from log files by its ID or incident_id.
     *
     * @param string|int $id
     * @return bool
     */
    /**
     * Delete log entry (Disallowed for Forensic Immutability).
     *
     * Invariant:
     * Raw WAF forensic logs are write-once and immutable.
     * In-place destructive rewriting of raw forensic partitions is prohibited to prevent evidence tampering.
     * Storage volume is governed exclusively through explicit retention/archival pruning.
     *
     * @param string|int $id
     * @return bool
     */
    public static function delete_log($id): bool {
        // Individual raw event mutation is prohibited to preserve cryptographic forensic immutability
        return false;
    }

    /**
     * Clear all filesystem WAF logs (removes all daily JSON files).
     *
     * Invariants:
     * - Records and verifies an administrator `waf_logs_purge_intent` audit event BEFORE deleting any files or tables.
     * - Verifies file deletion and DB cleanup results, recording a `waf_logs_purged` or `waf_logs_purge_failed` event afterward.
     * - Never returns true if cleanup failed.
     * - Individual raw record deletion via delete_log() remains strictly disabled (immutability preserved).
     *
     * @return bool
     */
    public static function clear_all_logs(): bool {
        // Phase 1: Record and verify administrator intent audit event BEFORE touching storage
        // Fail-closed invariant: If AuditLogger is unavailable or intent logging fails, strictly refuse to purge
        if (!class_exists('\\WebCareProScanner\\System\\AuditLogger')) {
            return false;
        }

        $intent_recorded = \WebCareProScanner\System\AuditLogger::log(
            'waf_logs_purge_intent',
            'Administrator initiated intent to purge all WAF forensic log files.'
        );
        if (!$intent_recorded) {
            // Refuse to proceed with purge if intent record cannot be confirmed
            return false;
        }

        $dir = self::get_storage_dir();
        $files_deleted = 0;
        $files_failed = 0;

        if (is_dir($dir)) {
            $files = scandir($dir);
            if (is_array($files)) {
                foreach ($files as $file) {
                    if (preg_match('/-waf-logs\.json(?:\.\d+)?$/', $file)) {
                        $filepath = $dir . '/' . $file;
                        wp_delete_file($filepath);
                        if (file_exists($filepath)) {
                            $files_failed++;
                        } else {
                            $files_deleted++;
                        }
                    }
                }
            }
        }

        // Reset fast O(1) lifetime and daily counters in Vault
        if (class_exists('\\WebCareProScanner\\Firewall\\Core\\WafVaultManager')) {
            \WebCareProScanner\Firewall\Core\WafVaultManager::reset_stats_summary();
        }

        update_option('webcareproscan_lifetime_blocked_counter', 0, false);

        // Clear legacy database table if it exists
        $db_cleared = true;
        global $wpdb;
        if ($wpdb !== null && is_object($wpdb) && method_exists($wpdb, 'get_var')) {
            $table = $wpdb->prefix . 'webcareproscan_firewall_logs';
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            $table_exists = $wpdb->get_var($wpdb->prepare("SHOW TABLES LIKE %s", $table));
            if ($table_exists === $table) {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
                $res = $wpdb->query("TRUNCATE TABLE `{$table}`");
                if ($res === false) {
                    $db_cleared = false;
                }
            }
        }

        $cleanup_success = ($files_failed === 0 && $db_cleared);

        // Phase 2: Record separate completion or failure audit event
        if (class_exists('\\WebCareProScanner\\System\\AuditLogger')) {
            if ($cleanup_success) {
                \WebCareProScanner\System\AuditLogger::log(
                    'waf_logs_purged',
                    sprintf('Administrator retention purge completed successfully. %d file(s) removed.', $files_deleted)
                );
            } else {
                \WebCareProScanner\System\AuditLogger::log(
                    'waf_logs_purge_failed',
                    sprintf('Administrator retention purge failed: %d file(s) failed deletion, DB truncate status: %s.', $files_failed, $db_cleared ? 'ok' : 'failed')
                );
            }
        }

        return $cleanup_success;
    }

    /**
     * Build non-destructive campaign correlation and burst summaries.
     *
     * Invariants:
     * - Original raw WAF records remain 100% byte-for-byte immutable and recoverable.
     * - Segments bursts per IP using a rolling inactivity gap (default 300s / 5 minutes starts a new burst segment).
     * - Returns a separate aggregated read-view with unique campaign_id, burst_count, distinct_target_count, and sample_uris.
     *
     * @param int $lookback_seconds Window to inspect (default 86400s / 24h)
     * @param int $max_records Max raw records to evaluate (default 5000)
     * @param int $burst_gap_seconds Inactivity threshold to segment bursts (default 300s)
     * @return array<array<string, mixed>>
     */
    public static function get_campaign_summaries(int $lookback_seconds = 86400, int $max_records = 5000, int $burst_gap_seconds = 300): array {
        $logs = self::query_logs(['range' => '24h'], $max_records, 0);
        $records = $logs['logs'] ?? [];

        $cutoff = time() - $lookback_seconds;

        // Group records by IP sorted chronologically
        $by_ip = [];
        foreach ($records as $entry) {
            $ts = (int) ($entry['timestamp'] ?? 0);
            if ($ts < $cutoff) {
                continue;
            }
            $ip = (string) ($entry['ip_address'] ?? '');
            if ($ip === '') {
                continue;
            }
            $by_ip[$ip][] = $entry;
        }

        $campaigns = [];

        foreach ($by_ip as $ip => $ip_records) {
            // Sort records chronologically ascending
            usort($ip_records, static function ($a, $b) {
                return ((int) ($a['timestamp'] ?? 0)) <=> ((int) ($b['timestamp'] ?? 0));
            });

            $current_burst = null;

            foreach ($ip_records as $rec) {
                $ts = (int) ($rec['timestamp'] ?? 0);
                $uri = (string) ($rec['request_uri'] ?? '/');
                $rule_id = (string) ($rec['rule_id'] ?? 'WAF-GENERIC');

                if ($current_burst === null || ($ts - $current_burst['last_seen']) > $burst_gap_seconds) {
                    // Finalize preceding burst if exists
                    if ($current_burst !== null) {
                        $current_burst['distinct_target_count'] = count($current_burst['distinct_targets']);
                        unset($current_burst['distinct_targets']);
                        $campaigns[] = $current_burst;
                    }

                    // Start new burst segment with deterministic campaign_id
                    $current_burst = [
                        'campaign_id'      => 'camp_' . substr(hash('xxh128', $ip . '|' . $ts), 0, 12),
                        'ip'               => $ip,
                        'ip_address'       => $ip,
                        'burst_count'      => 1,
                        'distinct_targets' => [$uri],
                        'rule_ids'         => [$rule_id],
                        'first_seen'       => $ts,
                        'last_seen'        => $ts,
                        'sample_uris'      => [$uri],
                    ];
                } else {
                    $current_burst['burst_count']++;
                    $current_burst['last_seen'] = max($current_burst['last_seen'], $ts);

                    if (!in_array($uri, $current_burst['distinct_targets'], true)) {
                        $current_burst['distinct_targets'][] = $uri;
                    }
                    if (!in_array($rule_id, $current_burst['rule_ids'], true)) {
                        $current_burst['rule_ids'][] = $rule_id;
                    }
                    if (count($current_burst['sample_uris']) < 10 && !in_array($uri, $current_burst['sample_uris'], true)) {
                        $current_burst['sample_uris'][] = $uri;
                    }
                }
            }

            if ($current_burst !== null) {
                $current_burst['distinct_target_count'] = count($current_burst['distinct_targets']);
                unset($current_burst['distinct_targets']);
                $campaigns[] = $current_burst;
            }
        }

        return $campaigns;
    }

    /**
     * Zero-SQL deduplication cache backed by APCu or /webcare-waf/ filesystem ring file.
     * Eliminates wp_options transient INSERT/UPDATE floods during high-velocity botnet attacks on shared hosting.
     */
    public static function check_and_mark_dedup_cache(string $cache_key, int $ttl): bool {
        if ($ttl <= 0 || $cache_key === '') {
            return false;
        }

        // Unit-test isolation compatibility when running under WEBCAREPROSCAN_TESTING
        if (defined('WEBCAREPROSCAN_TESTING') && WEBCAREPROSCAN_TESTING) {
            if (function_exists('get_transient') && function_exists('set_transient')) {
                if (get_transient($cache_key)) {
                    return true;
                }
                set_transient($cache_key, 1, $ttl);
                return false;
            }
        }

        $now = time();
        if (function_exists('apcu_fetch') && function_exists('apcu_store') && filter_var(ini_get('apc.enabled'), FILTER_VALIDATE_BOOL)) {
            $ok = false;
            $exp = apcu_fetch($cache_key, $ok);
            if ($ok && is_int($exp) && $exp > $now) {
                return true;
            }
            apcu_store($cache_key, $now + $ttl, $ttl + 2);
            return false;
        }

        $dir = self::get_storage_dir();
        if (!is_dir($dir) && !self::ensure_directory_secured()) {
            return false;
        }
        $file = $dir . '/dedup-cache.json';
        $map  = [];
        if (is_file($file) && is_readable($file)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
            $raw = @file_get_contents($file);
            if (is_string($raw) && $raw !== '' && json_validate($raw)) {
                $decoded = json_decode($raw, true);
                if (is_array($decoded)) {
                    $map = $decoded;
                }
            }
        }

        if (isset($map[$cache_key]) && (int) $map[$cache_key] > $now) {
            return true;
        }

        foreach ($map as $k => $exp_ts) {
            if ((int) $exp_ts <= $now) {
                unset($map[$k]);
            }
        }
        $map[$cache_key] = $now + $ttl;
        if (count($map) > 500) {
            $map = array_slice($map, -350, null, true);
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
        @file_put_contents($file, wp_json_encode($map), LOCK_EX);
        return false;
    }

    /**
     * Persist lockout support-code & IP lookup metadata in bounded /webcare-waf/ JSON file (zero MySQL writes).
     *
     * @param string               $ref_code
     * @param string               $incident_id
     * @param string               $client_ip
     * @param array<string, mixed> $data
     */
    public static function record_lockout_index(string $ref_code, string $incident_id, string $client_ip, array $data): void {
        $dir = self::get_storage_dir();
        if (!is_dir($dir) && !self::ensure_directory_secured()) {
            return;
        }

        $file = $dir . '/lockout-index.json';
        $now  = time();
        $ttl  = 2 * DAY_IN_SECONDS;
        $map  = [];

        if (is_file($file) && is_readable($file)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
            $raw = @file_get_contents($file);
            if (is_string($raw) && $raw !== '' && json_validate($raw)) {
                $decoded = json_decode($raw, true);
                if (is_array($decoded)) {
                    $map = $decoded;
                }
            }
        }

        foreach ($map as $k => $entry) {
            if (!is_array($entry) || ($now - (int) ($entry['timestamp'] ?? 0)) > $ttl) {
                unset($map[$k]);
            }
        }

        $ref_upper = strtoupper(trim($ref_code));
        if ($ref_upper !== '') {
            $map[$ref_upper] = $data;
        }
        $inc_upper = strtoupper(trim($incident_id));
        if ($inc_upper !== '' && $inc_upper !== $ref_upper) {
            $map[$inc_upper] = $data;
        }
        if ($client_ip !== '') {
            $map['IP_' . md5($client_ip)] = $data;
        }

        if (count($map) > 300) {
            $map = array_slice($map, -220, null, true);
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
        @file_put_contents($file, wp_json_encode($map), LOCK_EX);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($file, 0600);
    }

    /**
     * Look up lockout metadata from the /webcare-waf/ filesystem index by Support Reference Code, Incident ID, or IP.
     *
     * @param string $key_or_ip
     * @return array<string, mixed>|null
     */
    public static function lookup_lockout_index(string $key_or_ip): ?array {
        $dir  = self::get_storage_dir();
        $file = $dir . '/lockout-index.json';
        if (!is_file($file) || !is_readable($file)) {
            return null;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
        $raw = @file_get_contents($file);
        if (!is_string($raw) || $raw === '' || !json_validate($raw)) {
            return null;
        }
        $map = json_decode($raw, true);
        if (!is_array($map)) {
            return null;
        }

        $trimmed = trim($key_or_ip);
        foreach ([strtoupper($trimmed), 'IP_' . md5($trimmed)] as $key) {
            $entry = $map[$key] ?? null;
            if (is_array($entry) && (int) ($entry['timestamp'] ?? 0) >= time() - 2 * DAY_IN_SECONDS) {
                return $entry;
            }
        }

        return null;
    }

    /**
     * Increment rolling surge counter in APCu / vault filesystem (zero MySQL queries).
     */
    public static function increment_surge_counter(int $window_seconds = 60): int {
        $now = time();
        $key = 'wcp_waf_surge_60s';

        if (function_exists('apcu_fetch') && function_exists('apcu_store') && filter_var(ini_get('apc.enabled'), FILTER_VALIDATE_BOOL)) {
            $ok   = false;
            $data = apcu_fetch($key, $ok);
            if (!$ok || !is_array($data) || ($now - (int) ($data['start'] ?? 0)) >= $window_seconds) {
                $data = ['start' => $now, 'count' => 1];
            } else {
                $data['count'] = ((int) ($data['count'] ?? 0)) + 1;
            }
            apcu_store($key, $data, $window_seconds + 5);
            return (int) $data['count'];
        }

        $dir = self::get_storage_dir();
        if (!is_dir($dir) && !self::ensure_directory_secured()) {
            return 1;
        }
        $file  = $dir . '/surge-window.json';
        $state = ['start' => $now, 'count' => 0];
        if (is_file($file) && is_readable($file)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
            $raw = @file_get_contents($file);
            if (is_string($raw) && $raw !== '' && json_validate($raw)) {
                $decoded = json_decode($raw, true);
                if (is_array($decoded) && ($now - (int) ($decoded['start'] ?? 0)) < $window_seconds) {
                    $state = $decoded;
                }
            }
        }
        $state['count'] = ((int) ($state['count'] ?? 0)) + 1;
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
        @file_put_contents($file, wp_json_encode($state), LOCK_EX);
        return (int) $state['count'];
    }
}
