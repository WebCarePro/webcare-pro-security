<?php
declare(strict_types=1);

namespace WebCareProScanner\System\Cron;

use WebCareProScanner\Core\PrivacyGate;
use WebCareProScanner\System\SettingsManager;
use WebCareProScanner\System\WebCareActivityLogger;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Persists structured WP-Cron execution records into a zero-SQL, flock-synchronized
 * private vault NDJSON ring buffer (`cron-runs.ndjson`) and O(1) last-run snapshot
 * (`cron-last-runs.json`), enforces retention, and bridges critical failures into
 * the cryptographic WebCareActivityLogger.
 */
class CronExecutionLogger {

    public const string OPTION_LAST_RUNS = 'webcareproscan_cron_last_runs';
    public const int MAX_RETAINED_ROWS = 500;
    private const string RUNS_FILENAME = 'cron-runs.ndjson';
    private const string LAST_RUNS_FILENAME = 'cron-last-runs.json';

    /**
     * Optional storage directory override for deterministic unit tests.
     */
    public static ?string $custom_storage_dir = null;

    /**
     * Active running task context for graceful PHP fatal / timeout shutdown interception.
     *
     * @var array{log_id:int,task_id:string,hook:string,trigger_source:string,started_micro:float}|null
     */
    private static ?array $active_running_context = null;

    /**
     * Whether shutdown interception handler has been registered.
     */
    private static bool $shutdown_registered = false;

    /**
     * Resolve private vault directory for cron logs (`<storage_root>/vault/cron`).
     */
    public static function get_storage_dir(): string {
        if (self::$custom_storage_dir !== null && self::$custom_storage_dir !== '') {
            return rtrim(str_replace('\\', '/', self::$custom_storage_dir), '/');
        }

        $root = PrivacyGate::resolve_storage_root();
        if ($root === '') {
            return '';
        }

        return rtrim(str_replace('\\', '/', $root), '/') . '/vault/cron';
    }

    /**
     * Ensure private cron log directory exists with `0750` permissions and `.htaccess`/`index.php` guards.
     */
    private static function ensure_storage_dir(): string {
        $dir = self::get_storage_dir();
        if ($dir === '') {
            return '';
        }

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
            return '';
        }

        $htaccess = $dir . '/.htaccess';
        if (!is_file($htaccess)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
            @file_put_contents($htaccess, "Options -Indexes\n<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n", LOCK_EX);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($htaccess, 0600);
        }

        $index = $dir . '/index.php';
        if (!is_file($index)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
            @file_put_contents($index, "<?php\nhttp_response_code(403);\nexit('Direct access forbidden.');\n", LOCK_EX);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($index, 0600);
        }

        return $dir;
    }

    /**
     * Execute a read-modify-write operation on `cron-runs.ndjson` under an exclusive `flock(LOCK_EX)` lock.
     *
     * @template T
     * @param callable(array<int, array<string, mixed>>, string): array{0: array<int, array<string, mixed>>, 1: bool, 2: T} $mutator
     * @return T|null
     */
    private static function with_runs_lock(callable $mutator): mixed {
        $dir = self::ensure_storage_dir();
        if ($dir === '') {
            return null;
        }

        $path = $dir . '/' . self::RUNS_FILENAME;
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fh = @fopen($path, 'c+b');
        if (!is_resource($fh)) {
            return null;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($path, 0600);

        try {
            if (!@flock($fh, LOCK_EX)) {
                return null;
            }

            $records = self::read_ndjson_from_handle($fh);
            [$updated, $dirty, $result] = $mutator($records, $dir);

            if ($dirty) {
                self::write_ndjson_to_handle($fh, $updated);
            }

            @flock($fh, LOCK_UN);
            return $result;
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($fh);
        }
    }

    /**
     * Parse NDJSON lines from an open file handle.
     *
     * @param resource $fh
     * @return array<int, array<string, mixed>>
     */
    private static function read_ndjson_from_handle($fh): array {
        rewind($fh);
        $records = [];
        while (($line = fgets($fh)) !== false) {
            $trimmed = trim($line);
            if ($trimmed === '') {
                continue;
            }
            $decoded = json_decode($trimmed, true);
            if (is_array($decoded) && isset($decoded['id'])) {
                $records[] = $decoded;
            }
        }
        return $records;
    }

    /**
     * Rewrite bounded NDJSON records to an exclusively locked handle.
     *
     * @param resource                         $fh
     * @param array<int, array<string, mixed>> $records
     */
    private static function write_ndjson_to_handle($fh, array $records): void {
        if (count($records) > self::MAX_RETAINED_ROWS) {
            $records = array_slice($records, -self::MAX_RETAINED_ROWS);
        }

        $buf = '';
        foreach ($records as $rec) {
            $encoded = function_exists('wp_json_encode') ? wp_json_encode($rec) : json_encode($rec);
            if (is_string($encoded) && $encoded !== '') {
                $buf .= $encoded . "\n";
            }
        }

        rewind($fh);
        ftruncate($fh, 0);
        if ($buf !== '') {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
            fwrite($fh, $buf);
        }
        fflush($fh);
    }

    /**
     * Atomically write `cron-last-runs.json` (`0600`) inside the cron vault directory.
     *
     * @param array<string, array<string, mixed>> $last_runs
     */
    private static function write_last_runs_file(array $last_runs, string $dir = ''): void {
        if ($dir === '') {
            $dir = self::ensure_storage_dir();
        }
        if ($dir === '') {
            return;
        }

        $target  = $dir . '/' . self::LAST_RUNS_FILENAME;
        $encoded = function_exists('wp_json_encode') ? wp_json_encode($last_runs) : json_encode($last_runs);
        if (!is_string($encoded)) {
            return;
        }

        $tmp = $dir . '/.last-runs-' . bin2hex(random_bytes(6)) . '.tmp';
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
        $written = @file_put_contents($tmp, $encoded, LOCK_EX);
        if (!is_int($written) || $written !== strlen($encoded)) {
            if (is_file($tmp)) {
                if (function_exists('wp_delete_file')) {
                    wp_delete_file($tmp);
                } else {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
                    @unlink($tmp);
                }
            }
            return;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($tmp, 0600);

        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename
        if (!@rename($tmp, $target)) {
            @copy($tmp, $target);
            if (function_exists('wp_delete_file')) {
                wp_delete_file($tmp);
            } else {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
                @unlink($tmp);
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($target, 0600);
        }
    }

    /**
     * Insert initial running record and return monotonically increasing integer ID.
     */
    public static function start_run(string $task_id, string $hook, string $trigger_source = 'wp_cron', int $actor_id = 0): int {
        $now_local = function_exists('current_time') ? (string) current_time('mysql') : gmdate('Y-m-d H:i:s');
        $now_gmt   = gmdate('Y-m-d H:i:s');

        $log_id = (int) (self::with_runs_lock(static function (array $records) use ($task_id, $hook, $trigger_source, $actor_id, $now_local, $now_gmt): array {
            $max_id = 0;
            foreach ($records as $r) {
                $rid = (int) ($r['id'] ?? 0);
                if ($rid > $max_id) {
                    $max_id = $rid;
                }
            }
            $next_id = $max_id + 1;

            $records[] = [
                'id'             => $next_id,
                'task_id'        => sanitize_key($task_id),
                'hook_name'      => sanitize_text_field($hook),
                'trigger_source' => sanitize_key($trigger_source),
                'status'         => 'running',
                'started_at'     => $now_local,
                'completed_at'   => null,
                'duration_ms'    => 0,
                'summary'        => '',
                'metrics_json'   => null,
                'error_message'  => null,
                'actor_id'       => max(0, $actor_id),
                'created_at_gmt' => $now_gmt,
            ];

            if (count($records) > self::MAX_RETAINED_ROWS) {
                $records = array_slice($records, -self::MAX_RETAINED_ROWS);
            }

            return [$records, true, $next_id];
        }) ?? 0);

        if ($log_id > 0) {
            self::$active_running_context = [
                'log_id'         => $log_id,
                'task_id'        => $task_id,
                'hook'           => $hook,
                'trigger_source' => $trigger_source,
                'started_micro'  => microtime(true),
            ];
            if (!self::$shutdown_registered) {
                self::$shutdown_registered = true;
                register_shutdown_function([__CLASS__, 'handle_fatal_shutdown']);
            }
        }

        return $log_id;
    }

    /**
     * Finalize execution record, refresh O(1) last-run snapshot, bridge errors to Activity Log,
     * and run lightweight retention pruning.
     *
     * @param array<string, mixed> $metrics
     */
    public static function finish_run(
        int $log_id,
        string $task_id,
        string $hook,
        string $trigger_source,
        string $status,
        float $started_micro,
        string $summary = '',
        array $metrics = [],
        string $error_message = ''
    ): void {
        $valid_statuses = ['success', 'skipped', 'disabled', 'failed'];
        if (!in_array($status, $valid_statuses, true)) {
            $status = 'success';
        }

        $duration_ms   = max(1, (int) round((microtime(true) - $started_micro) * 1000));
        $completed_at  = function_exists('current_time') ? (string) current_time('mysql') : gmdate('Y-m-d H:i:s');
        $completed_gmt = gmdate('Y-m-d H:i:s');
        $metrics_json  = !empty($metrics) ? (function_exists('wp_json_encode') ? wp_json_encode($metrics) : json_encode($metrics)) : null;
        $clean_summary = sanitize_text_field(substr($summary, 0, 500));
        $clean_error   = $error_message !== '' ? sanitize_textarea_field(substr($error_message, 0, 4000)) : null;

        if ($log_id > 0) {
            self::with_runs_lock(static function (array $records) use ($log_id, $status, $completed_at, $duration_ms, $clean_summary, $metrics_json, $clean_error): array {
                $dirty = false;
                for ($i = count($records) - 1; $i >= 0; $i--) {
                    if ((int) ($records[$i]['id'] ?? 0) === $log_id) {
                        $records[$i]['status']        = $status;
                        $records[$i]['completed_at']  = $completed_at;
                        $records[$i]['duration_ms']   = $duration_ms;
                        $records[$i]['summary']       = $clean_summary;
                        $records[$i]['metrics_json']  = $metrics_json;
                        $records[$i]['error_message'] = $clean_error;
                        $dirty = true;
                        break;
                    }
                }
                return [$records, $dirty, true];
            });
        }

        // Update O(1) last-run summary per hook in private vault JSON (zero wp_options writes)
        $last_runs = self::get_last_runs_map();
        $last_runs[$hook] = [
            'log_id'           => $log_id,
            'task_id'          => $task_id,
            'status'           => $status,
            'trigger_source'   => $trigger_source,
            'duration_ms'      => $duration_ms,
            'summary'          => substr($summary, 0, 240),
            'error_message'    => substr($error_message, 0, 500),
            'completed_at'     => $completed_at,
            'completed_at_gmt' => $completed_gmt,
            'timestamp'        => time(),
        ];
        self::write_last_runs_file($last_runs);

        // Mirror completed cron execution summary to GuardedRingBuffer (rings/cron-0.ring.php, 1 MB cap)
        \WebCareProScanner\Vault\GuardedRingBuffer::append('cron', [
            'log_id'         => $log_id,
            'task_id'        => sanitize_key($task_id),
            'hook_name'      => sanitize_text_field($hook),
            'trigger_source' => sanitize_key($trigger_source),
            'status'         => $status,
            'duration_ms'    => $duration_ms,
            'summary'        => substr($clean_summary, 0, 240),
            'completed_gmt'  => $completed_gmt,
        ], 1, null, 1048576);

        // Record critical cron failures in tamper-evident WebCareActivityLogger
        if ($status === 'failed' && class_exists(WebCareActivityLogger::class)) {
            $task  = CronRegistry::get_task($hook);
            $label = $task['title'] ?? $hook;
            WebCareActivityLogger::error(
                'cron_task_failed',
                'system',
                [
                    /* translators: 1: task title, 2: error message */
                    'description' => sprintf(__('Scheduled task "%1$s" failed: %2$s', 'webcare-pro-security'), $label, $error_message ?: 'Unknown error'),
                    'hook'        => $hook,
                    'trigger'     => $trigger_source,
                    'duration_ms' => $duration_ms,
                ]
            );
        }

        self::$active_running_context = null;

        // Occasional automatic pruning (1 in 25 writes) to prevent unbounded growth
        if (function_exists('wp_rand') ? wp_rand(1, 25) === 1 : random_int(1, 25) === 1) {
            self::prune_old_logs();
        }
    }

    /**
     * Shutdown handler: catches unhandled PHP fatal errors or timeouts and finalizes orphaned 'running' records.
     */
    public static function handle_fatal_shutdown(): void {
        if (empty(self::$active_running_context)) {
            return;
        }

        $last_error  = error_get_last();
        $fatal_types = [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR];

        if ($last_error && in_array($last_error['type'], $fatal_types, true)) {
            $ctx = self::$active_running_context;
            self::$active_running_context = null;

            $error_desc = sprintf(
                'PHP Fatal Error [%d]: %s in %s on line %d',
                $last_error['type'],
                $last_error['message'],
                $last_error['file'],
                $last_error['line']
            );

            self::finish_run(
                (int) $ctx['log_id'],
                (string) $ctx['task_id'],
                (string) $ctx['hook'],
                (string) $ctx['trigger_source'],
                'failed',
                (float) $ctx['started_micro'],
                __('Execution interrupted by unhandled PHP fatal error or timeout.', 'webcare-pro-security'),
                [
                    'fatal'   => true,
                    'type'    => $last_error['type'],
                    'message' => $last_error['message'],
                    'file'    => $last_error['file'],
                    'line'    => $last_error['line'],
                ],
                $error_desc
            );
        }
    }

    /**
     * Self-healing: recover orphaned 'running' entries older than 15 minutes by marking them as timed out.
     */
    public static function recover_orphaned_running_rows(): int {
        $stale_cutoff = gmdate('Y-m-d H:i:s', time() - 900);
        $now_local    = function_exists('current_time') ? (string) current_time('mysql') : gmdate('Y-m-d H:i:s');
        $summary      = __('Execution terminated abruptly or timed out.', 'webcare-pro-security');
        $err_msg      = __('Task did not complete within the maximum runtime threshold; terminated by crash guard.', 'webcare-pro-security');

        return (int) (self::with_runs_lock(static function (array $records) use ($stale_cutoff, $now_local, $summary, $err_msg): array {
            $recovered = 0;
            foreach ($records as &$rec) {
                if (($rec['status'] ?? '') === 'running' && (string) ($rec['created_at_gmt'] ?? '') < $stale_cutoff) {
                    $rec['status']        = 'failed';
                    $rec['summary']       = $summary;
                    $rec['error_message'] = $err_msg;
                    $rec['completed_at']  = $now_local;
                    $recovered++;
                }
            }
            unset($rec);
            return [$records, $recovered > 0, $recovered];
        }) ?? 0);
    }

    /**
     * Retrieve O(1) cached last-run map keyed by hook name from vault JSON.
     *
     * @return array<string, array<string, mixed>>
     */
    public static function get_last_runs_map(): array {
        $dir = self::get_storage_dir();
        if ($dir !== '') {
            $target = $dir . '/' . self::LAST_RUNS_FILENAME;
            if (is_file($target) && is_readable($target)) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
                $raw_json = @file_get_contents($target);
                if (is_string($raw_json) && $raw_json !== '') {
                    $decoded = json_decode($raw_json, true);
                    if (is_array($decoded)) {
                        return $decoded;
                    }
                }
            }
        }
        return [];
    }

    /**
     * Read all records safely under shared/exclusive lock.
     *
     * @return array<int, array<string, mixed>>
     */
    private static function load_all_records(): array {
        $dir = self::get_storage_dir();
        if ($dir === '') {
            return [];
        }
        $path = $dir . '/' . self::RUNS_FILENAME;
        if (!is_file($path) || !is_readable($path)) {
            return [];
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fh = @fopen($path, 'rb');
        if (!is_resource($fh)) {
            return [];
        }

        try {
            if (!@flock($fh, LOCK_SH)) {
                return [];
            }
            $records = self::read_ndjson_from_handle($fh);
            @flock($fh, LOCK_UN);
            return $records;
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($fh);
        }
    }

    /**
     * Get 24-hour execution statistics from vault NDJSON storage.
     *
     * @return array{runs_24h: int, success_24h: int, skipped_24h: int, failed_24h: int}
     */
    public static function get_24h_stats(): array {
        self::recover_orphaned_running_rows();

        $cutoff  = gmdate('Y-m-d H:i:s', time() - DAY_IN_SECONDS);
        $records = self::load_all_records();

        $counts = [
            'runs_24h'    => 0,
            'success_24h' => 0,
            'skipped_24h' => 0,
            'failed_24h'  => 0,
        ];

        foreach ($records as $row) {
            if ((string) ($row['created_at_gmt'] ?? '') < $cutoff) {
                continue;
            }
            $st = (string) ($row['status'] ?? '');
            $counts['runs_24h']++;
            if ($st === 'success') {
                $counts['success_24h']++;
            } elseif ($st === 'skipped' || $st === 'disabled') {
                $counts['skipped_24h']++;
            } elseif ($st === 'failed') {
                $counts['failed_24h']++;
            }
        }

        return $counts;
    }

    /**
     * Query paginated execution logs with filters in reverse chronological order.
     *
     * @param array<string, mixed> $filters
     * @return array{items: array<int, array<string, mixed>>, total: int, page: int, per_page: int, total_pages: int}
     */
    public static function query_logs(array $filters = []): array {
        self::recover_orphaned_running_rows();

        $hook     = sanitize_text_field((string) ($filters['hook'] ?? ''));
        $status   = sanitize_key((string) ($filters['status'] ?? ''));
        $trigger  = sanitize_key((string) ($filters['trigger'] ?? ''));
        $search   = strtolower(sanitize_text_field((string) ($filters['search'] ?? '')));
        $days     = max(0, min(365, (int) ($filters['days'] ?? 30)));
        $page     = max(1, (int) ($filters['page'] ?? 1));
        $per_page = max(10, min(100, (int) ($filters['per_page'] ?? 25)));
        $offset   = ($page - 1) * $per_page;

        $hook_all    = ($hook === '' || $hook === 'all');
        $status_all  = ($status === '' || $status === 'all');
        $trigger_all = ($trigger === '' || $trigger === 'all');
        $cutoff_gmt  = ($days > 0) ? gmdate('Y-m-d H:i:s', time() - ($days * DAY_IN_SECONDS)) : '1970-01-01 00:00:00';

        $records  = self::load_all_records();
        $filtered = [];

        for ($i = count($records) - 1; $i >= 0; $i--) {
            $row = $records[$i];
            $row_hook    = (string) ($row['hook_name'] ?? '');
            $row_status  = (string) ($row['status'] ?? '');
            $row_trigger = (string) ($row['trigger_source'] ?? '');
            $row_gmt     = (string) ($row['created_at_gmt'] ?? '');

            if (!$hook_all && $row_hook !== $hook) {
                continue;
            }
            if (!$status_all && $row_status !== $status) {
                continue;
            }
            if (!$trigger_all && $row_trigger !== $trigger) {
                continue;
            }
            if ($row_gmt < $cutoff_gmt) {
                continue;
            }
            if ($search !== '') {
                $haystack = strtolower($row_hook . ' ' . (string) ($row['summary'] ?? '') . ' ' . (string) ($row['error_message'] ?? ''));
                if (!str_contains($haystack, $search)) {
                    continue;
                }
            }
            $filtered[] = $row;
        }

        $total = count($filtered);
        $slice = array_slice($filtered, $offset, $per_page);

        $tasks = CronRegistry::get_tasks();
        foreach ($slice as &$row) {
            $h = (string) ($row['hook_name'] ?? '');
            $row['id']          = (int) ($row['id'] ?? 0);
            $row['duration_ms'] = (int) ($row['duration_ms'] ?? 0);
            $row['actor_id']    = (int) ($row['actor_id'] ?? 0);
            $row['task_title']  = $tasks[$h]['title'] ?? $h;
            $row['category']    = $tasks[$h]['category'] ?? 'system';
            $row['metrics']     = !empty($row['metrics_json']) ? (json_decode((string) $row['metrics_json'], true) ?: []) : [];
            unset($row['metrics_json']);

            if ($row['actor_id'] > 0) {
                $user = function_exists('get_userdata') ? get_userdata($row['actor_id']) : null;
                $row['actor_label'] = $user ? $user->user_login : "Admin #{$row['actor_id']}";
            } else {
                $row['actor_label'] = ($row['trigger_source'] === 'wp_cli') ? 'WP-CLI' : 'System (WP-Cron)';
            }
        }
        unset($row);

        return [
            'items'       => $slice,
            'total'       => $total,
            'page'        => $page,
            'per_page'    => $per_page,
            'total_pages' => max(1, (int) ceil($total / $per_page)),
        ];
    }

    /**
     * Prune expired logs per configured retention days and maximum ring-buffer row cap.
     */
    public static function prune_old_logs(): int {
        $settings = SettingsManager::get_settings();
        $days     = max(7, min(365, (int) ($settings['cron_log_retention_days'] ?? 30)));
        $cutoff   = gmdate('Y-m-d H:i:s', time() - ($days * DAY_IN_SECONDS));

        return (int) (self::with_runs_lock(static function (array $records) use ($cutoff): array {
            $before = count($records);
            $kept   = array_values(array_filter(
                $records,
                static fn(array $r): bool => (string) ($r['created_at_gmt'] ?? '') >= $cutoff
            ));

            if (count($kept) > self::MAX_RETAINED_ROWS) {
                $kept = array_slice($kept, -self::MAX_RETAINED_ROWS);
            }

            $deleted = max(0, $before - count($kept));
            return [$kept, $deleted > 0, $deleted];
        }) ?? 0);
    }

    /**
     * Clear all stored execution logs (or only for a specific hook).
     */
    public static function clear_logs(string $hook = ''): int {
        $deleted = (int) (self::with_runs_lock(static function (array $records, string $dir) use ($hook): array {
            if ($hook !== '' && $hook !== 'all') {
                $before = count($records);
                $kept   = array_values(array_filter(
                    $records,
                    static fn(array $r): bool => (string) ($r['hook_name'] ?? '') !== $hook
                ));
                $removed = max(0, $before - count($kept));
                $last = self::get_last_runs_map();
                unset($last[$hook]);
                self::write_last_runs_file($last, $dir);
                return [$kept, $removed > 0, $removed];
            }

            $removed = count($records);
            self::write_last_runs_file([], $dir);
            return [[], $removed > 0, $removed];
        }) ?? 0);

        return $deleted;
    }
}
