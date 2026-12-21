<?php
declare(strict_types=1);

namespace WebCareProScanner\Backup;

if (!defined('ABSPATH')) {
    exit;
}

class DatabaseBackup {

    const OPTION_ACTIVE_SESSION = 'webcareproscan_active_backup_session';
    private const string OPTION_LAST_SESSION = 'webcareproscan_last_backup_session';
    const CRON_STEP_HOOK = \WebCareProScanner\System\Scheduler::BACKUP_STEP_HOOK;

    private $backup_dir;

    private static function table_is_in_backup_scope(string $table, string $site_prefix, array $site_tables): bool {
        $approved_tables = defined('WEBCAREPROSCAN_BACKUP_EXTRA_TABLES') ? WEBCAREPROSCAN_BACKUP_EXTRA_TABLES : [];
        return (defined('WEBCAREPROSCAN_BACKUP_ALL_SCHEMA_TABLES') && WEBCAREPROSCAN_BACKUP_ALL_SCHEMA_TABLES === true)
            || in_array($table, $site_tables, true)
            || ($site_prefix !== '' && str_starts_with($table, $site_prefix . 'webcareproscan_'))
            || (is_array($approved_tables) && in_array($table, $approved_tables, true));
    }

    private static function quote_identifier(string $identifier): string {
        return '`' . str_replace('`', '``', $identifier) . '`';
    }

    public function __construct() {
        if (class_exists('\\WebCareProScanner\\Firewall\\Core\\WafVaultManager')) {
            $resolved = \WebCareProScanner\Firewall\Core\WafVaultManager::resolve_isolated_subdir('db-backups');
            $this->backup_dir = $resolved['dir'];
        } else {
            $base = untrailingslashit(WP_CONTENT_DIR);
            $this->backup_dir = wp_normalize_path($base . '/webcare-waf/db-backups');
        }

        $this->ensure_directory();
    }

    /**
     * Get the active backup directory.
     *
     * @return string
     */
    public function get_backup_dir(): string {
        return $this->backup_dir;
    }

    /**
     * Ensure the backup directory exists and is strictly blocked from public web access.
     */
    private function ensure_directory() {
        if ($this->backup_dir === '') {
            return;
        }
        if (class_exists('\\WebCareProScanner\\Firewall\\Core\\WafVaultManager')) {
            \WebCareProScanner\Firewall\Core\WafVaultManager::ensure_subdir_secured($this->backup_dir);
            return;
        }

        global $wp_filesystem;
        if (empty($wp_filesystem)) {
            if (!function_exists('WP_Filesystem')) {
                require_once ABSPATH . 'wp-admin/includes/file.php';
            }
            WP_Filesystem();
        }

        if (!is_dir($this->backup_dir)) {
            wp_mkdir_p($this->backup_dir);
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($this->backup_dir, 0750);

        $htaccess = $this->backup_dir . '/.htaccess';
        if (!file_exists($htaccess) && wp_is_writable($this->backup_dir)) {
            $rules = "# Block all public access to database backups\nOptions -Indexes\n<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n";
            @file_put_contents($htaccess, $rules);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($htaccess, 0600);
        }

        $index = $this->backup_dir . '/index.html';
        if (!file_exists($index) && wp_is_writable($this->backup_dir)) {
            @file_put_contents($index, "<!-- Directory listing disabled. -->");
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($index, 0600);
        }
    }

    /**
     * Compute system-wide RAM metrics (Total, Free, Used RAM, Usage %).
     *
     * @return array
     */
    public static function get_system_ram_metrics(): array {
        $res = [
            'total_ram_mb'     => null,
            'free_ram_mb'      => null,
            'used_ram_mb'      => null,
            'ram_used_percent' => null,
            'source'           => 'php_fallback',
        ];

        // 1. Linux /proc/meminfo
        if (is_readable('/proc/meminfo')) {
            $meminfo = @file_get_contents('/proc/meminfo');
            if ($meminfo) {
                preg_match('/MemTotal:\s+(\d+)\s+kB/i', $meminfo, $tot_m);
                preg_match('/MemAvailable:\s+(\d+)\s+kB/i', $meminfo, $avail_m);
                if (empty($avail_m)) {
                    preg_match('/MemFree:\s+(\d+)\s+kB/i', $meminfo, $avail_m);
                }
                if (!empty($tot_m[1])) {
                    $total_kb = (float) $tot_m[1];
                    $avail_kb = !empty($avail_m[1]) ? (float) $avail_m[1] : 0;
                    $used_kb = max(0, $total_kb - $avail_kb);
                    $res['total_ram_mb']     = round($total_kb / 1024, 1);
                    $res['free_ram_mb']      = round($avail_kb / 1024, 1);
                    $res['used_mb']          = round($used_kb / 1024, 1);
                    $res['used_ram_mb']      = round($used_kb / 1024, 1);
                    $res['ram_used_percent'] = round(($used_kb / $total_kb) * 100, 1);
                    $res['source']           = '/proc/meminfo';
                    return $res;
                }
            }
        }

        // 2. Fallback based on PHP memory limit & /proc/meminfo (zero shell_exec usage)
        $limit_raw = ini_get('memory_limit') ?: '256M';
        $bytes = 256 * 1024 * 1024;
        if (preg_match('/^(\d+)(.)/i', $limit_raw, $m)) {
            $val = (int) $m[1];
            $u = strtoupper($m[2]);
            if ($u === 'G') $bytes = $val * 1024 * 1024 * 1024;
            elseif ($u === 'M') $bytes = $val * 1024 * 1024;
            elseif ($u === 'K') $bytes = $val * 1024;
        }
        $php_used = memory_get_usage(true);
        $res['total_ram_mb']     = round($bytes / (1024 * 1024), 1);
        $res['used_ram_mb']      = round($php_used / (1024 * 1024), 1);
        $res['free_ram_mb']      = max(0, round(($bytes - $php_used) / (1024 * 1024), 1));
        $res['ram_used_percent'] = $bytes > 0 ? round(($php_used / $bytes) * 100, 1) : 0;
        return $res;
    }

    /**
     * wpdb updates last_error as a side effect of each query.
     * @phpstan-impure
     */
    private static function query_failed(\wpdb $db): bool {
        return $db->last_error !== '';
    }

    /**
     * Compute CPU utilization metrics.
     *
     * @param float|null $step_start
     * @param array|false|null $step_ru_start
     * @return array
     */
    public static function get_cpu_metrics($step_start = null, array|false|null $step_ru_start = null): array {
        $cpu_percent = null;
        if ($step_start && $step_ru_start && function_exists('getrusage')) {
            $wall_time = max(0.001, microtime(true) - $step_start);
            $ru_end = @getrusage();
            if (is_array($ru_end)) {
                $user_start = ($step_ru_start['ru_utime.tv_sec'] ?? 0) + (($step_ru_start['ru_utime.tv_usec'] ?? 0) / 1000000);
                $sys_start  = ($step_ru_start['ru_stime.tv_sec'] ?? 0) + (($step_ru_start['ru_stime.tv_usec'] ?? 0) / 1000000);
                $user_end   = ($ru_end['ru_utime.tv_sec'] ?? 0) + (($ru_end['ru_utime.tv_usec'] ?? 0) / 1000000);
                $sys_end    = ($ru_end['ru_stime.tv_sec'] ?? 0) + (($ru_end['ru_stime.tv_usec'] ?? 0) / 1000000);
                $cpu_time_used = max(0, ($user_end + $sys_end) - ($user_start + $sys_start));
                $cpu_percent = min(100.0, round(($cpu_time_used / $wall_time) * 100, 1));
            }
        }

        $load_avg = null;
        if (function_exists('sys_getloadavg')) {
            $load = @sys_getloadavg();
            if (is_array($load)) {
                $load_avg = [
                    '1m'  => round($load[0], 2),
                    '5m'  => round($load[1], 2),
                    '15m' => round($load[2], 2),
                ];
            }
        }

        return [
            'process_cpu_percent' => $cpu_percent,
            'load_average'        => $load_avg,
        ];
    }

    /**
     * Inspect database size, table count, estimated rows, and disk safety before backup.
     *
     * @return array
     */
    public function get_preflight_info(): array {
        global $wpdb;

        $db_name = DB_NAME;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $tables_raw = $wpdb->get_results(
            $wpdb->prepare(
                "SELECT TABLE_NAME, ENGINE, TABLE_ROWS, DATA_LENGTH, INDEX_LENGTH, (DATA_LENGTH + INDEX_LENGTH) AS TOTAL_BYTES 
                 FROM information_schema.TABLES 
                 WHERE TABLE_SCHEMA = %s AND TABLE_TYPE = 'BASE TABLE'
                 ORDER BY TOTAL_BYTES DESC",
                $db_name
            ),
            ARRAY_A
        );

        $total_size_bytes = 0;
        $total_rows = 0;
        $tables_breakdown = [];
        $site_tables = array_values($wpdb->tables());

        if (is_array($tables_raw)) {
            foreach ($tables_raw as $t) {
                if (!self::table_is_in_backup_scope((string) $t['TABLE_NAME'], (string) $wpdb->prefix, $site_tables)) {
                    continue;
                }
                $size = (int) ($t['TOTAL_BYTES'] ?? 0);
                $rows = (int) ($t['TABLE_ROWS'] ?? 0);
                $total_size_bytes += $size;
                $total_rows += $rows;

                $tables_breakdown[] = [
                    'name'          => $t['TABLE_NAME'],
                    'engine'        => $t['ENGINE'] ?? 'InnoDB',
                    'rows'          => $rows,
                    'size_bytes'    => $size,
                    'size_mb'       => round($size / (1024 * 1024), 2),
                    'data_size_mb'  => round(((int) ($t['DATA_LENGTH'] ?? 0)) / (1024 * 1024), 2),
                    'index_size_mb' => round(((int) ($t['INDEX_LENGTH'] ?? 0)) / (1024 * 1024), 2),
                ];
            }
        }

        $total_size_mb = round($total_size_bytes / (1024 * 1024), 2);
        $total_size_gb = round($total_size_bytes / (1024 * 1024 * 1024), 3);
        $total_tables = count($tables_breakdown);

        // Scale tier
        $scale_tier = 'normal';
        if ($total_size_bytes >= 5 * 1024 * 1024 * 1024) {
            $scale_tier = 'massive'; // > 5GB
        } elseif ($total_size_bytes >= 1024 * 1024 * 1024) {
            $scale_tier = 'large';   // 1GB - 5GB
        } elseif ($total_size_bytes >= 500 * 1024 * 1024) {
            $scale_tier = 'moderate'; // 500MB - 1GB
        }

        // Free disk space check
        $free_disk_bytes = $this->backup_dir === '' ? false : @disk_free_space($this->backup_dir);
        $free_disk_mb = $free_disk_bytes !== false ? round($free_disk_bytes / (1024 * 1024), 1) : null;
        $free_disk_gb = $free_disk_bytes !== false ? round($free_disk_bytes / (1024 * 1024 * 1024), 2) : null;

        $disk_safety = 'safe';
        $disk_safety_message = 'Vault storage capacity is optimal for backup generation.';

        if ($free_disk_bytes !== false) {
            $required_est_bytes = max(50 * 1024 * 1024, $total_size_bytes * 0.4); // compressed est ~40% of uncompressed
            if ($free_disk_bytes < $total_size_bytes) {
                $disk_safety = 'critical';
                $disk_safety_message = sprintf(
                    'Critical: Vault partition free disk space (%s GB) is smaller than total database size (%s GB). Please clear disk space before starting.',
                    $free_disk_gb,
                    $total_size_gb
                );
            } elseif ($free_disk_bytes < ($total_size_bytes * 2)) {
                $disk_safety = 'warning';
                $disk_safety_message = sprintf(
                    'Warning: Free disk space (%s GB) is tight. Ensure at least 2x database size (%s GB) is free for safe temporary spooling.',
                    $free_disk_gb,
                    $total_size_gb * 2
                );
            }
        }

        // Recommended server pacing based on database size
        $recommended_throttle_ms = 40;
        if ($scale_tier === 'massive') {
            $recommended_throttle_ms = 60; // 60ms pause per chunk to protect server CPU
        } elseif ($scale_tier === 'large') {
            $recommended_throttle_ms = 45;
        }

        $system_ram = self::get_system_ram_metrics();
        $cpu_metrics = self::get_cpu_metrics();

        $php_mem = memory_get_usage(true);
        $php_peak = memory_get_peak_usage(true);
        $php_limit = ini_get('memory_limit') ?: '256M';

        return [
            'database' => [
                'name'               => DB_NAME,
                'host'               => DB_HOST,
                'mysql_version'      => $wpdb->db_version(),
                'charset'            => $wpdb->charset ?: 'utf8mb4',
                'collate'            => $wpdb->collate ?: 'utf8mb4_unicode_ci',
                'total_size_bytes'   => $total_size_bytes,
                'total_size_mb'      => $total_size_mb,
                'total_size_gb'      => $total_size_gb,
                'total_tables'       => $total_tables,
                'total_rows'         => $total_rows,
                'scale_tier'         => $scale_tier,
                'is_large'           => $scale_tier === 'large' || $scale_tier === 'massive',
                'is_massive'         => $scale_tier === 'massive',
                'included_tables'    => $tables_breakdown,
            ],
            'storage' => [
                'backup_dir'          => $this->backup_dir,
                'is_outside_docroot'  => class_exists('\\WebCareProScanner\\Firewall\\Core\\WafVaultManager') ? \WebCareProScanner\Firewall\Core\WafVaultManager::is_path_outside_docroot($this->backup_dir) : false,
                'is_writable'         => wp_is_writable($this->backup_dir),
                'free_disk_bytes'     => $free_disk_bytes,
                'free_disk_mb'        => $free_disk_mb,
                'free_disk_gb'        => $free_disk_gb,
                'disk_safety'         => $disk_safety,
                'disk_safety_message' => $disk_safety_message,
            ],
            'server_environment' => [
                'php_version'             => PHP_VERSION,
                'php_sapi'                => php_sapi_name(),
                'php_memory_limit'        => $php_limit,
                'php_memory_usage_mb'     => round($php_mem / (1024 * 1024), 2),
                'php_peak_memory_mb'      => round($php_peak / (1024 * 1024), 2),
                'max_execution_time'      => (int) ini_get('max_execution_time'),
                'gzip_compression'        => function_exists('gzopen'),
                'system_ram'              => $system_ram,
                'cpu_load'                => $cpu_metrics['load_average'],
                'server_time'             => current_time('mysql'),
                'recommended_throttle_ms' => $recommended_throttle_ms,
            ],
        ];
    }

    /**
     * Start a progressive, chunked database backup session.
     *
     * @param array $options
     * @return array
     */
    public function start_session(array $options = []): array {
        if ($this->backup_dir === '' || !wp_is_writable($this->backup_dir)) {
            return [
                'success' => false,
                'message' => 'Backup vault directory is not writable. Check folder permissions: ' . $this->backup_dir,
                'error'   => 'permission_denied',
            ];
        }

        // Fail closed before dumping plaintext/gzip SQL archives into a web-accessible directory without verified denial
        if (class_exists('\\WebCareProScanner\\Firewall\\Core\\WafVaultManager')) {
            $isolation = \WebCareProScanner\Firewall\Core\WafVaultManager::verify_directory_web_isolation($this->backup_dir);
            if (empty($isolation['protected'])) {
                return [
                    'success' => false,
                    'error'   => 'backup_storage_web_exposed',
                    'reason'  => $isolation['reason'],
                    'message' => sprintf(
                        /* translators: %s: resolved backup storage directory path */
                        __('Database backup aborted (fail-closed): storage directory (%s) is potentially web-accessible without verified HTTP denial. Define WEBCARE_WAF_STORAGE_DIR above webroot or configure Nginx `location ^~ /wp-content/webcare-waf/ { deny all; return 403; }` and `location ^~ /wp-content/uploads/webcare-pro-security/ { deny all; return 403; }`.', 'webcare-pro-security'),
                        $this->backup_dir
                    ),
                ];
            }
        }

        // Serialize starts before any table enumeration or archive write. Workers use their own writer lock.
        $lock = $this->session_lock();
        if (!$lock) {
            return ['success' => false, 'message' => __('A backup is being started. Check progress again.', 'webcare-pro-security'), 'error' => 'backup_busy'];
        }
        try {
            $existing = $this->get_active_session();
            if ($existing && $existing['status'] === 'unavailable') {
                return ['success' => false, 'message' => __('The saved backup progress is unreadable. Check storage permissions before retrying.', 'webcare-pro-security'), 'error' => 'backup_checkpoint_unavailable'];
            }
            if ($existing && $existing['status'] === 'running') {
                return ['success' => false, 'message' => __('Another backup is running. Follow its progress here.', 'webcare-pro-security'), 'error' => 'backup_busy'];
            }
            if ($existing) {
                // A previous worker may have stopped after committing its terminal state.
                update_option(self::OPTION_LAST_SESSION, $existing['session_id'], false);
                delete_option(self::OPTION_ACTIVE_SESSION);
                wp_clear_scheduled_hook(self::CRON_STEP_HOOK);
            }
            return $this->initialize_session($options);
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Release the short-lived start lock.
            fclose($lock);
        }
    }

    /** @return resource|false */
    private function session_lock() {
        $path = $this->backup_dir . '/.session.lock';
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- A stable inode coordinates local writers.
        $lock = @fopen($path, 'c');
        if (!$lock) {
            return false;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Private, non-blocking coordination.
        if (!@chmod($path, 0600) || !flock($lock, LOCK_EX | LOCK_NB)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- A competing writer owns this lock.
            fclose($lock);
            return false;
        }
        return $lock;
    }

    private function finish_session(string $session_id): void {
        $lock = $this->session_lock();
        if (!$lock) {
            // The durable checkpoint already records the outcome. The next start can also finish this transition.
            return;
        }
        try {
            if (get_option(self::OPTION_ACTIVE_SESSION) === $session_id) {
                update_option(self::OPTION_LAST_SESSION, $session_id, false);
                delete_option(self::OPTION_ACTIVE_SESSION);
                wp_clear_scheduled_hook(self::CRON_STEP_HOOK);
            }
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Release the session lock.
            fclose($lock);
        }
    }

    private function initialize_session(array $options): array {
        global $wpdb;
        $preflight = $this->get_preflight_info();
        if ($preflight['storage']['disk_safety'] === 'critical') {
            return [
                'success' => false,
                'message' => $preflight['storage']['disk_safety_message'],
                'error'   => 'disk_space_critical',
            ];
        }

        $throttle_ms = isset($options['throttle_ms']) ? max(5, min(300, (int) $options['throttle_ms'])) : (int) $preflight['server_environment']['recommended_throttle_ms'];
        $batch_size = isset($options['batch_size']) ? max(100, min(2500, (int) $options['batch_size'])) : 1000;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $all_tables = $wpdb->get_col("SHOW FULL TABLES WHERE Table_type = 'BASE TABLE'");
        $site_prefix = (string) ($wpdb->prefix ?? '');
        $site_tables = array_values($wpdb->tables());
        $tables = array_values(array_filter((array) $all_tables, static fn($table) =>
            is_string($table) && self::table_is_in_backup_scope($table, $site_prefix, $site_tables)
        ));
        if (empty($tables)) {
            return [
                'success' => false,
                'message' => 'No database tables found to back up.',
                'error'   => 'no_tables_found',
            ];
        }

        $session_id = 'webcareproscan_bak_' . wp_generate_password(12, false, false);
        $date_str = gmdate('Y-m-d_H-i-s');
        $use_gzip = function_exists('gzopen');
        $ext = $use_gzip ? 'sql.gz' : 'sql';
        $filename = "db_backup_{$date_str}_" . wp_generate_password(32, false) . ".{$ext}";
        $filepath = $this->backup_dir . '/.' . $filename . '.partial';

        // Inspect each table's row count and primary key for optimized cursor pagination
        $table_metadata = [];
        $total_est_rows = 0;
        foreach ($tables as $t) {
            $pk_col = null;
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
            $keys = $wpdb->get_results($wpdb->prepare("SHOW KEYS FROM %i WHERE Key_name = 'PRIMARY'", $t), ARRAY_A);
            if (self::query_failed($wpdb) || !is_array($keys)) {
                return ['success' => false, 'message' => 'Unable to inspect the primary key of a backup table.', 'error' => 'table_key_metadata_failed'];
            }
            usort($keys, static fn(array $a, array $b): int => (int) $a['Seq_in_index'] <=> (int) $b['Seq_in_index']);
            $primary_columns = array_column($keys, 'Column_name');
            if (!empty($keys) && count($keys) === 1 && !empty($keys[0]['Column_name'])) {
                // Verify column is numeric
                $col_name = $keys[0]['Column_name'];
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
                $col_type = $wpdb->get_var($wpdb->prepare("SELECT DATA_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s AND COLUMN_NAME = %s", DB_NAME, $t, $col_name));
                if (in_array(strtolower((string) $col_type), ['int', 'bigint', 'mediumint', 'smallint', 'tinyint'], true)) {
                    $pk_col = $col_name;
                }
            }

            $order_by = array_map(self::quote_identifier(...), $primary_columns);
            if ($order_by === []) {
                // Binary ordering distinguishes distinct values even under case-insensitive collations.
                // Exact duplicate rows are interchangeable in an unchanged table.
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
                $columns = $wpdb->get_col($wpdb->prepare('SHOW FULL COLUMNS FROM %i', $t));
                if (self::query_failed($wpdb) || empty($columns)) {
                    return ['success' => false, 'message' => 'Unable to inspect the columns of a backup table.', 'error' => 'table_column_metadata_failed'];
                }
                $order_by = array_map(static fn(string $column): string => 'CAST(' . self::quote_identifier($column) . ' AS BINARY)', $columns);
            }

            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
            $count = (int) $wpdb->get_var($wpdb->prepare('SELECT COUNT(*) FROM %i', $t));
            if (self::query_failed($wpdb)) {
                return ['success' => false, 'message' => 'Unable to count the rows of a backup table.', 'error' => 'table_count_failed'];
            }
            $total_est_rows += $count;

            $table_metadata[] = [
                'name'        => $t,
                'total_rows'  => $count,
                'pk_column'   => $pk_col,
                'order_by'    => implode(', ', $order_by),
            ];
        }

        // Initialize file and write SQL header
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Low-memory streaming required for large database dumps
        $fp = $use_gzip ? @gzopen($filepath, 'w9') : @fopen($filepath, 'w');
        if (!$fp) {
            return [
                'success' => false,
                'message' => 'Failed to initialize database backup file: ' . $filename,
                'error'   => 'file_init_failed',
            ];
        }

        $header = "-- ============================================================\n"
                . "-- WebCare Pro Security & Firewall - Progressive Database Backup Vault\n"
                . "-- Generated by Mir Alamin (WebCare Pro)\n"
                . "-- Date: " . current_time('mysql') . "\n"
                . "-- WordPress Version: " . get_bloginfo('version') . "\n"
                . "-- Character Set: utf8mb4 | Compression: " . ($use_gzip ? 'Gzip (.sql.gz)' : 'Plaintext (.sql)') . "\n"
                . "-- Server Pacing: Enabled ({$throttle_ms}ms throttle pause per chunk)\n"
                . "-- ============================================================\n\n"
                . "SET FOREIGN_KEY_CHECKS = 0;\n"
                . "SET NAMES utf8mb4;\n"
                . "SET SQL_MODE = 'NO_AUTO_VALUE_ON_ZERO';\n\n";

        if ($use_gzip) {
            $written = gzwrite($fp, $header);
            $closed = gzclose($fp);
        } else {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
            $written = fwrite($fp, $header);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            $closed = fclose($fp);
        }
        $committed_bytes = $written === strlen($header) && $closed ? $this->sync_archive($filepath) : false;
        if ($committed_bytes === false || $committed_bytes === 0) {
            wp_delete_file($filepath);
            return ['success' => false, 'message' => 'Could not commit the backup header.', 'error' => 'backup_header_write_failed'];
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Private SQL archives require owner-only access.
        if (!@chmod($filepath, 0600)) {
            wp_delete_file($filepath);
            return ['success' => false, 'message' => __('Could not make the archive private.', 'webcare-pro-security'), 'error' => 'backup_permissions'];
        }

        $now_time = current_time('mysql');
        $start_micro = microtime(true);

        $state = [
            'session_id'            => $session_id,
            'filename'              => $filename,
            'filepath'              => $filepath,
            'committed_bytes'       => $committed_bytes,
            'committed_chunks'      => 0,
            'archive_ready'         => false,
            'use_gzip'              => $use_gzip,
            'status'                => 'running', // running | completed | failed | cancelled
            'throttle_ms'           => $throttle_ms,
            'batch_size'            => $batch_size,
            'tables'                => $table_metadata,
            'current_table_index'   => 0,
            'current_table_name'    => $table_metadata[0]['name'],
            'current_row_offset'    => 0,
            'last_primary_id'       => null,
            'table_rows_processed'  => 0,
            'total_rows_processed'  => 0,
            'total_estimated_rows'  => max(1, $total_est_rows),
            'total_tables'          => count($table_metadata),
            'tables_completed'      => 0,
            'table_logs'            => [],
            'start_time'            => $now_time,
            'start_micro'           => $start_micro,
            'stop_time'             => null,
            'total_time_seconds'    => 0.0,
            'peak_memory_bytes'     => memory_get_peak_usage(true),
            'error_details'         => null,
        ];

        if (!$this->save_session_state($session_id, $state)) {
            wp_delete_file($filepath);
            return ['success' => false, 'message' => 'Could not save the backup checkpoint.', 'error' => 'backup_checkpoint_failed'];
        }
        if (!update_option(self::OPTION_ACTIVE_SESSION, $session_id, false) || get_option(self::OPTION_ACTIVE_SESSION) !== $session_id) {
            wp_delete_file($filepath);
            wp_delete_file($this->backup_dir . "/.state_{$session_id}.json");
            return ['success' => false, 'message' => __('Could not record the active backup.', 'webcare-pro-security'), 'error' => 'backup_checkpoint_failed'];
        }

        // Schedule / dispatch initial background worker pulse
        self::dispatch_background_worker($session_id);

        $telemetry = $this->collect_telemetry($state, null, null);

        return [
            'success'    => true,
            'session_id' => $session_id,
            'filename'   => $filename,
            'status'     => 'running',
            'state'      => $state,
            'telemetry'  => $telemetry,
        ];
    }

    /**
     * Execute the next chunked step in an active backup session.
     *
     * @param string $session_id
     * @param int|null $custom_throttle_ms
     * @return array
     */
    public function step_session(string $session_id, ?int $custom_throttle_ms = null): array {
        global $wpdb;

        $state = $this->get_session_state($session_id);
        if (!$state) {
            return [
                'success' => false,
                'message' => 'Backup session not found or expired: ' . $session_id,
                'error'   => 'session_not_found',
            ];
        }

        if ($state['status'] !== 'running') {
            return [
                'success'   => true,
                'status'    => $state['status'],
                'state'     => $state,
                'telemetry' => $this->collect_telemetry($state),
            ];
        }

        if ($custom_throttle_ms !== null) {
            $state['throttle_ms'] = max(5, min(300, $custom_throttle_ms));
        }

        $step_start = microtime(true);
        $step_ru_start = function_exists('getrusage') ? @getrusage() : null;

        $filepath = $state['filepath'];
        $use_gzip = (bool) $state['use_gzip'];
        $throttle_ms = (int) $state['throttle_ms'];
        $batch_size = (int) $state['batch_size'];

        // Per-session exclusive writer lease so concurrent REST ticks & background workers never duplicate chunks (R2)
        $lock_path = $filepath . '.lock';
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $lock_fp = @fopen($lock_path, 'c');
        if (!$lock_fp || !@flock($lock_fp, LOCK_EX | LOCK_NB)) {
            if (is_resource($lock_fp)) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                @fclose($lock_fp);
            }
            return [
                'success'   => true,
                'busy'      => true,
                'status'    => $state['status'],
                'state'     => $state,
                'telemetry' => $this->collect_telemetry($state),
            ];
        }

        // Re-read freshest session state under the exclusive lock
        $fresh_state = $this->get_session_state($session_id);
        if (!$fresh_state || $fresh_state['status'] !== 'running') {
            @flock($lock_fp, LOCK_UN);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($lock_fp);
            return [
                'success'   => true,
                'status'    => $fresh_state['status'] ?? 'stopped',
                'state'     => $fresh_state ?: $state,
                'telemetry' => $this->collect_telemetry($fresh_state ?: $state),
            ];
        }
        $state = $fresh_state;

        $fp = null;
        try {
            if (!empty($state['archive_ready'])) {
                $this->publish_archive($session_id, $state);
                return [
                    'success' => true, 'status' => 'completed', 'state' => $state,
                    'telemetry' => $this->collect_telemetry($state, $step_start, $step_ru_start),
                ];
            }

            if (!isset($state['committed_bytes']) || $this->sync_archive($filepath, (int) $state['committed_bytes']) === false) {
                throw new \RuntimeException('The backup archive does not match its last committed checkpoint.');
            }

            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Progressive streaming append.
            $fp = $use_gzip ? @gzopen($filepath, 'a9') : @fopen($filepath, 'ab');
            if (!$fp) {
                throw new \RuntimeException('Unable to append to the backup archive.');
            }

            $write_fn = function (string $str) use ($fp, $use_gzip): void {
                $expected = strlen($str);
                if ($expected === 0) {
                    return;
                }
                if ($use_gzip) {
                    $written = @gzwrite($fp, $str);
                } else {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
                    $written = @fwrite($fp, $str);
                }
                if ($written === false || $written !== $expected) {
                    throw new \RuntimeException('Short or failed write to database backup archive. Disk quota or I/O error.');
                }
            };

            $max_step_seconds = 1.9; // Bounded time per step for high-frequency live UI feedback and zero web timeouts
            $tables = $state['tables'];
            $total_tables = count($tables);

            while ((microtime(true) - $step_start) < $max_step_seconds && $state['current_table_index'] < $total_tables) {
                $t_idx = $state['current_table_index'];
                $table_meta = $tables[$t_idx];
                $table_name = $table_meta['name'];
                $quoted_table = self::quote_identifier($table_name);
                $state['current_table_name'] = $table_name;
                $pk_col = $table_meta['pk_column'];

                // 1. If starting this table: write DROP TABLE IF EXISTS and CREATE TABLE schema
                if ($state['current_row_offset'] === 0) {
                    $write_fn("-- --------------------------------------------------------\n");
                    $write_fn("-- Structure for table `{$table_name}`\n");
                    $write_fn("DROP TABLE IF EXISTS {$quoted_table};\n");
                    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.SchemaChange
                    $create_res = $wpdb->get_row($wpdb->prepare('SHOW CREATE TABLE %i', $table_name), ARRAY_A);
                    if (self::query_failed($wpdb) || empty($create_res['Create Table'])) {
                        throw new \RuntimeException('Unable to read the table definition during backup.');
                    }
                    $write_fn($create_res['Create Table'] . ";\n\n");
                    $write_fn("-- Dumping data for `{$table_name}`\n");
                }

                // 2. Fetch rows in chunks (unset cursor on first page preserves valid 0 and negative integer PKs) (R4)
                $order_by = $table_meta['order_by'];
                if ($pk_col) {
                    if ($state['last_primary_id'] === null) {
                        $raw_query = "SELECT * FROM {$quoted_table} ORDER BY {$order_by} LIMIT %d";
                        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
                        $query = $wpdb->prepare($raw_query, $batch_size);
                    } else {
                        // Keep the full integer range, including unsigned BIGINT values above PHP_INT_MAX.
                        $raw_query = "SELECT * FROM {$quoted_table} WHERE {$order_by} > CAST(%s AS DECIMAL(65,0)) ORDER BY {$order_by} LIMIT %d";
                        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
                        $query = $wpdb->prepare($raw_query, $state['last_primary_id'], $batch_size);
                    }
                } else {
                    $raw_query = "SELECT * FROM {$quoted_table} ORDER BY {$order_by} LIMIT %d OFFSET %d";
                    // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
                    $query = $wpdb->prepare($raw_query, $batch_size, $state['current_row_offset']);
                }

                $wpdb->last_error = '';
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- The page query above binds cursor and pagination values and uses the backup table's escaped identifiers.
                $rows = $wpdb->get_results($query, ARRAY_A);
                if (self::query_failed($wpdb) || $rows === null) {
                    throw new \RuntimeException('Database query failed during backup. The current batch was not confirmed.');
                }

                if (!empty($rows)) {
                    $batch_count = count($rows);

                    // Build efficient multi-row INSERT statement chunks (e.g. 50 rows per INSERT)
                    $sub_batches = array_chunk($rows, 50);
                    foreach ($sub_batches as $chunk) {
                        $first_row = $chunk[0];
                        $cols = array_map(self::quote_identifier(...), array_keys($first_row));
                        $cols_str = implode(', ', $cols);

                        $val_lines = [];
                        foreach ($chunk as $row) {
                            $vals = array_map(function ($val) use ($wpdb) {
                                if ($val === null) return 'NULL';
                                $escaped = esc_sql((string) $val);
                                if (method_exists($wpdb, 'remove_placeholder_escape')) {
                                    $escaped = $wpdb->remove_placeholder_escape($escaped);
                                }
                                return "'" . $escaped . "'";
                            }, array_values($row));
                            $val_lines[] = "(" . implode(', ', $vals) . ")";

                        }

                        $sql = "INSERT INTO {$quoted_table} ({$cols_str}) VALUES \n" . implode(",\n", $val_lines) . ";\n";
                        $write_fn($sql);
                    }

                    if ($pk_col) {
                        $state['last_primary_id'] = (string) $rows[$batch_count - 1][$pk_col];
                    }

                    $state['current_row_offset'] += $batch_count;
                    $state['table_rows_processed'] += $batch_count;
                    $state['total_rows_processed'] += $batch_count;

                    // Pacing sleep: keep CPU cool and prevent server pressure
                    if ($throttle_ms > 0) {
                        usleep($throttle_ms * 1000);
                    }
                }

                // 3. Check if table finished (only complete when batch has fewer rows than batch_size)
                if (empty($rows) || count($rows) < $batch_size) {
                    $write_fn("\n");
                    $state['table_logs'][] = [
                        'table' => $table_name,
                        'rows'  => $state['table_rows_processed'],
                    ];

                    $state['current_table_index']++;
                    $state['current_row_offset'] = 0;
                    $state['last_primary_id'] = null;
                    $state['table_rows_processed'] = 0;
                    $state['tables_completed']++;

                    if ($state['current_table_index'] >= $total_tables) {
                        break; // Completed all tables!
                    }
                }
            }

            $ready = $state['current_table_index'] >= $total_tables;
            if ($ready) {
                $write_fn("SET FOREIGN_KEY_CHECKS = 1;\n");
                $write_fn("-- Dump fully completed on " . current_time('mysql') . "\n");
            }

            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the existing streaming handle and verify the committed archive size.
            $closed = $use_gzip ? @gzclose($fp) : @fclose($fp);
            $fp = null;
            $committed_bytes = $closed ? $this->sync_archive($filepath) : false;
            if ($committed_bytes === false || $committed_bytes < $state['committed_bytes']
                || ($ready && $committed_bytes === $state['committed_bytes'])) {
                throw new \RuntimeException('Failed to flush and sync the backup chunk.');
            }
            $state['committed_bytes'] = $committed_bytes;
            $state['committed_chunks']++;
            $state['archive_ready'] = $ready;
            if (!$this->save_session_state($session_id, $state)) {
                return [
                    'success' => false, 'status' => 'running', 'error' => 'backup_checkpoint_failed',
                    'message' => 'Could not commit the backup checkpoint. The next step will retry from the previous checkpoint.',
                ];
            }
            if ($ready) {
                $this->publish_archive($session_id, $state);
            }
        } catch (\Throwable $e) {
            if ($use_gzip && is_resource($fp)) {
                @gzclose($fp);
            } elseif (is_resource($fp)) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                @fclose($fp);
            }

            if (!empty($state['archive_ready'])) {
                return [
                    'success' => false, 'status' => 'running', 'error' => 'backup_publication_failed',
                    'message' => 'The backup is committed and publication can be retried.',
                ];
            }

            $error_details = [
                'title'                    => 'Database Backup Interrupted',
                'technical_message'        => $e->getMessage(),
                'file_and_line'            => $e->getFile() . ':' . $e->getLine(),
                'failed_at_table'          => $state['current_table_name'],
                'failed_at_row_offset'     => $state['current_row_offset'],
                'resource_state_at_failure' => [
                    'php_memory_mb'      => round(memory_get_usage(true) / (1024 * 1024), 2),
                    'php_peak_memory_mb' => round(memory_get_peak_usage(true) / (1024 * 1024), 2),
                    'memory_limit'       => ini_get('memory_limit'),
                    'free_disk_mb'       => round(@disk_free_space($this->backup_dir) / (1024 * 1024), 1),
                ],
                'recommended_action'       => 'Check MySQL connection timeouts (`wait_timeout`, `max_allowed_packet`), database permissions, or free disk space.',
            ];

            $state['status'] = 'failed';
            $state['stop_time'] = current_time('mysql');
            $state['total_time_seconds'] = round(microtime(true) - $state['start_micro'], 2);
            $state['error_details'] = $error_details;
            if (!$this->save_session_state($session_id, $state)) {
                return [
                    'success' => false, 'status' => 'running', 'error' => 'backup_checkpoint_failed',
                    'message' => 'Could not record the failed step. The backup remains at its previous checkpoint.',
                ];
            }

            if (class_exists('\\WebCareProScanner\\Notifications\\NotificationDispatcher')) {
                \WebCareProScanner\Notifications\NotificationDispatcher::trigger('backup_db_failed', [
                    'severity' => 'high',
                    'message'  => sprintf(
                        /* translators: 1: table name, 2: error message */
                        __('Database backup failed while exporting table "%1$s": %2$s', 'webcare-pro-security'),
                        $state['current_table_name'] ?? 'unknown',
                        $e->getMessage()
                    ),
                    'details'  => [
                        'table'             => $state['current_table_name'] ?? 'unknown',
                        'technical_message' => $e->getMessage(),
                    ],
                ]);
            }

            $this->finish_session($session_id);

            return [
                'success'   => false,
                'status'    => 'failed',
                'state'     => $state,
                'telemetry' => $this->collect_telemetry($state, $step_start, $step_ru_start),
                'error'     => $error_details,
            ];
        } finally {
            if (is_resource($lock_fp)) {
                @flock($lock_fp, LOCK_UN);
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                @fclose($lock_fp);
            }
        }

        // Keep background worker primed if still running
        if ($state['status'] === 'running') {
            self::dispatch_background_worker($session_id);
        }

        $telemetry = $this->collect_telemetry($state, $step_start, $step_ru_start);

        return [
            'success'   => true,
            'status'    => $state['status'],
            'state'     => $state,
            'telemetry' => $telemetry,
        ];
    }

    /**
     * Cancel an ongoing backup session and clean up its partial file.
     *
     * @param string $session_id
     * @return array
     */
    public function cancel_session(string $session_id): array {
        $state = $this->get_session_state($session_id);
        if (!$state) {
            return ['success' => false, 'message' => __('Could not confirm the backup state.', 'webcare-pro-security')];
        }
        if ($state['status'] !== 'running') {
            return ['success' => true, 'status' => $state['status']];
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Share the writer's stable lock.
        $lock = @fopen($state['filepath'] . '.lock', 'c');
        if (!$lock) {
            return ['success' => false, 'message' => 'Unable to lock the backup for cancellation.'];
        }
        try {
            if (!@flock($lock, LOCK_EX | LOCK_NB)) {
                return ['success' => false, 'message' => 'A backup step is in progress. Retry cancellation shortly.'];
            }
            $state = $this->get_session_state($session_id);
            if (!$state) {
                return ['success' => false, 'message' => __('Could not confirm the backup state.', 'webcare-pro-security')];
            }
            if ($state['status'] !== 'running') {
                return ['success' => true, 'status' => $state['status']];
            }
            if (!empty($state['archive_ready'])) {
                return ['success' => false, 'message' => 'The backup archive is committed and is awaiting publication.'];
            }
            $state['status'] = 'cancelled';
            $state['stop_time'] = current_time('mysql');
            $state['total_time_seconds'] = round(microtime(true) - $state['start_micro'], 2);
            if (!$this->save_session_state($session_id, $state)) {
                return ['success' => false, 'message' => 'Could not commit the cancellation.'];
            }
            $this->finish_session($session_id);

            // Remove partial file
            if (!empty($state['filepath']) && file_exists($state['filepath'])) {
                wp_delete_file($state['filepath']);
            }
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing releases the writer lock.
            fclose($lock);
        }

        return [
            'success' => true,
            'status'  => 'cancelled',
            'message' => 'Backup session cancelled and partial archive removed.',
        ];
    }

    /**
     * Collect live diagnostic telemetry for an active session.
     *
     * @param array $state
     * @param float|null $step_start
     * @param array|null $step_ru_start
     * @return array
     */
    private function collect_telemetry(array $state, $step_start = null, $step_ru_start = null): array {
        $php_mem = memory_get_usage(true);
        $php_peak = memory_get_peak_usage(true);
        $php_limit_raw = ini_get('memory_limit') ?: '256M';

        $limit_bytes = 256 * 1024 * 1024;
        if (preg_match('/^(\d+)(.)/i', $php_limit_raw, $m)) {
            $val = (int) $m[1];
            $u = strtoupper($m[2]);
            if ($u === 'G') $limit_bytes = $val * 1024 * 1024 * 1024;
            elseif ($u === 'M') $limit_bytes = $val * 1024 * 1024;
            elseif ($u === 'K') $limit_bytes = $val * 1024;
        }

        $php_mem_percent = $limit_bytes > 0 ? min(100.0, round(($php_mem / $limit_bytes) * 100, 1)) : 0.0;
        $php_peak_percent = $limit_bytes > 0 ? min(100.0, round(($php_peak / $limit_bytes) * 100, 1)) : 0.0;

        $system_ram = self::get_system_ram_metrics();
        $cpu_metrics = self::get_cpu_metrics($step_start, $step_ru_start);

        $now_micro = microtime(true);
        $elapsed_seconds = $state['status'] === 'running'
            ? max(0.1, round($now_micro - (float) $state['start_micro'], 1))
            : max(0.0, (float) ($state['total_time_seconds'] ?? 0));

        $total_rows_processed = (int) $state['total_rows_processed'];
        $total_est_rows = max(1, (int) $state['total_estimated_rows']);
        $overall_percent = min(100.0, round(($total_rows_processed / $total_est_rows) * 100, 1));

        $rows_per_sec = $elapsed_seconds > 0 ? round($total_rows_processed / $elapsed_seconds, 1) : 0.0;
        $remaining_rows = max(0, $total_est_rows - $total_rows_processed);
        $eta_seconds = $rows_per_sec > 0 && $remaining_rows > 0 ? (int) round($remaining_rows / $rows_per_sec) : null;

        $archive_size = 0;
        if (!empty($state['filepath']) && file_exists($state['filepath'])) {
            $archive_size = @filesize($state['filepath']) ?: 0;
        }
        if ($state['status'] === 'completed') {
            $overall_percent = 100.0;
            $archive_size = (int) ($state['committed_bytes'] ?? 0);
        }
        $archive_size_mb = round($archive_size / (1024 * 1024), 2);

        // Current table progress
        $current_table_meta = $state['tables'][$state['current_table_index']] ?? null;
        $curr_total_rows = $current_table_meta['total_rows'] ?? 0;
        $curr_rows_done = $state['table_rows_processed'] ?? 0;
        $curr_table_percent = $curr_total_rows > 0 ? min(100.0, round(($curr_rows_done / $curr_total_rows) * 100, 1)) : 100.0;

        return [
            'php_memory_mb'           => round($php_mem / (1024 * 1024), 2),
            'php_peak_memory_mb'      => round($php_peak / (1024 * 1024), 2),
            'php_memory_limit'        => $php_limit_raw,
            'php_memory_percent'      => $php_mem_percent,
            'php_peak_memory_percent' => $php_peak_percent,
            'system_ram'              => $system_ram,
            'cpu_usage_percent'       => $cpu_metrics['process_cpu_percent'],
            'cpu_load_average'        => $cpu_metrics['load_average'],
            'elapsed_seconds'         => $elapsed_seconds,
            'eta_seconds'             => $eta_seconds,
            'rows_per_second'         => $rows_per_sec,
            'overall_percent'         => $overall_percent,
            'total_rows_processed'    => $total_rows_processed,
            'total_estimated_rows'    => $total_est_rows,
            'tables_completed'        => (int) $state['tables_completed'],
            'total_tables'            => (int) $state['total_tables'],
            'current_table_name'      => $state['current_table_name'],
            'current_table_rows_done' => $curr_rows_done,
            'current_table_rows_total'=> $curr_total_rows,
            'current_table_percent'   => $curr_table_percent,
            'archive_size_mb'         => $archive_size_mb,
            'throttle_ms'             => (int) $state['throttle_ms'],
            'start_time'              => $state['start_time'],
            'stop_time'               => $state['stop_time'],
        ];
    }

    /**
     * Get session state from transient or disk state file.
     *
     * @param string $session_id
     * @return array|null
     */
    public function get_session_state(string $session_id): ?array {
        if ($this->backup_dir === '') {
            return null;
        }
        if (!preg_match('/^webcareproscan_bak_[a-zA-Z0-9]{12}$/D', $session_id)) {
            return null;
        }

        $state_file = $this->backup_dir . "/.state_{$session_id}.json";
        if (file_exists($state_file)) {
            $json = @file_get_contents($state_file);
            if ($json) {
                $decoded = json_decode($json, true);
                if (is_array($decoded) && ($decoded['session_id'] ?? '') === $session_id
                    && in_array($decoded['status'] ?? '', ['running', 'completed', 'failed', 'cancelled'], true)) {
                    return $decoded;
                }
            }
        }

        return null;
    }

    /**
     * Get the active backup session state and telemetry if currently running or recently stopped.
     *
     * @return array|null
     */
    public function get_active_session(bool $include_last = false): ?array {
        $session_id = get_option(self::OPTION_ACTIVE_SESSION);
        $running_pointer = !empty($session_id);
        if (!$running_pointer && $include_last) {
            $session_id = get_option(self::OPTION_LAST_SESSION);
        }
        if (!$session_id) {
            return null;
        }

        $state = is_string($session_id) ? $this->get_session_state($session_id) : null;
        if (!$state) {
            return $running_pointer ? ['status' => 'unavailable'] : null;
        }
        if (!$running_pointer && $state['status'] === 'running') {
            return null;
        }

        return [
            'session_id' => $session_id,
            'status'     => $state['status'],
            'state'      => $state,
            'telemetry'  => $this->collect_telemetry($state),
        ];
    }

    /**
     * Run a background worker step (triggered via WP-Cron or async loopback).
     */
    public static function run_background_step() {
        $session_id = get_option(self::OPTION_ACTIVE_SESSION);
        if (!$session_id) {
            return;
        }

        // Increase limits and ignore socket disconnects for background execution
        if (function_exists('ignore_user_abort')) {
            // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged
            @ignore_user_abort(true);
        }
        if (function_exists('set_time_limit')) {
            // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged
            @set_time_limit(0);
        }

        $backup = new self();
        $state = $backup->get_session_state($session_id);
        if (!$state || $state['status'] !== 'running') {
            if ($state) {
                $backup->finish_session($session_id);
            }
            return;
        }

        $step_start = microtime(true);
        $chunks = 0;
        $res = ['success' => true, 'status' => 'running'];
        while ($chunks < 12 && (microtime(true) - $step_start) < 18.0) {
            $chunks++;
            $res = $backup->step_session($session_id);
            if (!empty($res['busy']) || empty($res['success']) || ($res['status'] ?? '') !== 'running') {
                break;
            }
        }

        // If still running after this slice, schedule fallback and spawn next tick AFTER CronControlCenter lock releases
        if (($res['status'] ?? '') === 'running') {
            self::dispatch_background_worker($session_id);
        }
    }

    /**
     * Dispatch the background worker asynchronously so the backup continues unattended.
     *
     * @param string $session_id
     */
    public static function dispatch_background_worker(string $session_id) {
        if (class_exists('\\WebCareProScanner\\System\\Cron\\CronControlCenter') && !\WebCareProScanner\System\Cron\CronControlCenter::is_task_enabled(self::CRON_STEP_HOOK)) {
            wp_clear_scheduled_hook(self::CRON_STEP_HOOK);
            return;
        }

        // 1. Clear overdue stuck events before scheduling next WP-Cron watchdog heartbeat
        $next_ts = wp_next_scheduled(self::CRON_STEP_HOOK);
        if (is_int($next_ts) && $next_ts > 0 && $next_ts < (time() - 60)) {
            wp_unschedule_event($next_ts, self::CRON_STEP_HOOK);
            $next_ts = wp_next_scheduled(self::CRON_STEP_HOOK);
        }
        if (!$next_ts) {
            wp_schedule_single_event(time() + 5, self::CRON_STEP_HOOK);
        }

        // 2. Defer spawn_cron() until shutdown so active CronControlCenter transient mutex never skips the next chunk
        if (function_exists('spawn_cron') && !(defined('WEBCAREPROSCAN_TESTING') && WEBCAREPROSCAN_TESTING)) {
            register_shutdown_function(static function (): void {
                if (function_exists('spawn_cron') && !\WebCareProScanner\Kernel\PrivacyGateway::isStrictLocalMode()) {
                    @spawn_cron();
                }
            });
        }
    }

    private function save_session_state(string $session_id, array $state): bool {
        if ($this->backup_dir === '') {
            return false;
        }
        $state_file = $this->backup_dir . "/.state_{$session_id}.json";
        $temporary = $state_file . '.tmp';
        $json = wp_json_encode($state);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Stage a private checkpoint before replacing it.
        if (!is_string($json) || @file_put_contents($temporary, $json) !== strlen($json)
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Protect the checkpoint before publication.
            || !@chmod($temporary, 0600) || $this->sync_archive($temporary) !== strlen($json)) {
            wp_delete_file($temporary);
            return false;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Same-directory atomic checkpoint replacement.
        if (!@rename($temporary, $state_file)) {
            wp_delete_file($temporary);
            return false;
        }
        return true;
    }

    private function sync_archive(string $path, ?int $committed_bytes = null): int|false {
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Sync or truncate the original file without buffering.
        $stream = @fopen($path, 'r+b');
        if (!$stream) {
            return false;
        }
        try {
            $stat = fstat($stream);
            if ($stat === false || ($committed_bytes !== null && ($committed_bytes <= 0 || $stat['size'] < $committed_bytes))) {
                return false;
            }
            if ($committed_bytes !== null && $stat['size'] > $committed_bytes && !@ftruncate($stream, $committed_bytes)) {
                return false;
            }
            return @fsync($stream) ? ($committed_bytes ?? $stat['size']) : false;
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            fclose($stream);
        }
    }

    private function publish_archive(string $session_id, array &$state): void {
        $partial = $state['filepath'];
        $published = $this->backup_dir . '/' . $state['filename'];
        $committed_bytes = (int) $state['committed_bytes'];
        clearstatcache(true, $partial);
        clearstatcache(true, $published);
        if (is_file($partial)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Publish the committed archive atomically.
            if (@filesize($partial) !== $committed_bytes || is_file($published) || !@rename($partial, $published)) {
                throw new \RuntimeException('Could not publish the committed backup archive.');
            }
        } elseif (@filesize($published) !== $committed_bytes) {
            throw new \RuntimeException('The committed backup archive is missing or has an unexpected size.');
        }

        $state['status'] = 'completed';
        $state['stop_time'] = current_time('mysql');
        $state['total_time_seconds'] = round(microtime(true) - $state['start_micro'], 2);
        $state['final_size_mb'] = round($committed_bytes / (1024 * 1024), 2);
        $state['validation_status'] = 'created';
        if (!$this->save_session_state($session_id, $state)) {
            throw new \RuntimeException('Could not record backup completion.');
        }
        $this->finish_session($session_id);
        if (class_exists('\WebCareProScanner\Notifications\NotificationDispatcher')) {
            \WebCareProScanner\Notifications\NotificationDispatcher::trigger('backup_db_completed', [
                'severity' => 'info',
                'message' => __('Database backup created successfully.', 'webcare-pro-security'),
                'details' => [
                    'filename' => $state['filename'],
                    'size_mb' => $state['final_size_mb'],
                    'tables' => $state['tables_completed'],
                    'duration_sec' => $state['total_time_seconds'],
                ],
            ]);
        }
    }

    /**
     * Generate a one-shot synchronous database backup dump.
     *
     * @return array ['success' => bool, 'filename' => string, 'size_mb' => float, 'message' => string]
     */
    public function create_backup() {
        // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- Long-running database export requires extended execution time
        @set_time_limit(600);
        $res = $this->start_session(['throttle_ms' => 15]);
        if (!$res['success']) {
            return $res;
        }

        $session_id = $res['session_id'];
        while (true) {
            $step = $this->step_session($session_id, 15);
            if (!$step['success']) {
                return [
                    'success' => false,
                    'message' => $step['error']['technical_message'] ?? 'Backup failed during execution.',
                ];
            }
            if ($step['status'] === 'completed') {
                return [
                    'success'  => true,
                    'filename' => $step['state']['filename'],
                    'size_mb'  => $step['state']['final_size_mb'] ?? 0,
                    'created'  => $step['state']['stop_time'],
                    'message'  => "Database backup created successfully (" . ($step['state']['final_size_mb'] ?? 0) . " MB).",
                ];
            }
            if ($step['status'] !== 'running') {
                return [
                    'success' => false,
                    'message' => 'Backup session stopped unexpectedly.',
                ];
            }
        }
    }

    /**
     * List all database backups stored in the secure vault.
     *
     * @return array
     */
    public function list_backups(bool $require_readable = false): array {
        $backups = [];
        $dirs = [
            $this->backup_dir,
        ];

        $seen = [];
        foreach ($dirs as $dir) {
            if (!is_dir($dir)) {
                if ($require_readable) {
                    throw new \RuntimeException('Backup storage unavailable.');
                }
                continue;
            }

            $files = @scandir($dir, SCANDIR_SORT_DESCENDING);
            if (!$files) {
                if ($require_readable) {
                    throw new \RuntimeException('Backup list unreadable.');
                }
                continue;
            }

            foreach ($files as $file) {
                // Ignore special directory references, hidden files, and vault security lockdown files
                if ($file === '.' || $file === '..' || strpos($file, '.') === 0 || in_array(strtolower($file), ['.htaccess', 'web.config', 'index.php', 'robots.txt'], true)) {
                    continue;
                }

                // Strict validation: must be a database backup archive (.sql, .sql.gz, .gz, .zip)
                if (!preg_match('/\.(sql|sql\.gz|gz|zip)$/i', $file)) {
                    continue;
                }

                if (isset($seen[$file])) {
                    continue;
                }

                $path = $dir . '/' . $file;
                if (is_file($path)) {
                    $seen[$file] = true;
                    $size = @filesize($path) ?: 0;
                    $mtime = @filemtime($path) ?: time();
                    $backups[] = [
                        'filename'   => $file,
                        'size_mb'    => round($size / (1024 * 1024), 2),
                        'size_bytes' => $size,
                        'created'    => gmdate('Y-m-d H:i:s', $mtime),
                        'timestamp'  => $mtime,
                    ];
                }
            }
        }

        usort($backups, function ($a, $b) {
            return $b['timestamp'] - $a['timestamp'];
        });

        return $backups;
    }

    /**
     * Delete a backup file.
     *
     * @param string $filename
     * @return bool
     */
    public function delete_backup(string $filename): bool {
        $path = $this->get_backup_path($filename);
        if ($path && file_exists($path) && is_file($path) && !is_link($path)) {
            wp_delete_file($path);
            clearstatcache(true, $path);
            return !file_exists($path);
        }
        return false;
    }

    /**
     * Get path for downloading a backup.
     *
     * @param string $filename
     * @return string|null
     */
    public function get_backup_path(string $filename): ?string {
        if ($this->backup_dir === '') {
            return null;
        }
        $basename = basename($filename);

        // Security check: Never serve or touch hidden files, directory traversal, or vault security files (.htaccess, web.config, index.php)
        if (strpos($basename, '.') === 0 || in_array(strtolower($basename), ['.htaccess', 'web.config', 'index.php', 'robots.txt'], true)) {
            return null;
        }

        // Must match allowed database archive extensions
        if (!preg_match('/\.(sql|sql\.gz|gz|zip)$/i', $basename)) {
            return null;
        }

        $path = $this->backup_dir . '/' . $basename;
        if (file_exists($path) && is_file($path)) {
            return $path;
        }

        return null;
    }
}
