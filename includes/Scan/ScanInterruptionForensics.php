<?php
declare(strict_types=1);

namespace WebCareProScanner\Scan;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * ScanInterruptionForensics
 *
 * Captures, analyzes, and formats deep forensic diagnostics whenever
 * a security scan is interrupted (timeout, memory exhaustion, fatal error,
 * process abandonment, or manual abort).
 */
class ScanInterruptionForensics {

    const OPTION_PREFIX = 'webcareproscan_interruption_';

    /**
     * Standardized reason codes
     */
    const REASON_PHP_TIMEOUT        = 'php_timeout';
    const REASON_MEMORY_EXHAUSTION  = 'memory_exhaustion';
    const REASON_FATAL_ERROR        = 'fatal_error';
    const REASON_STALE_HEARTBEAT    = 'stale_heartbeat';
    const REASON_MANUAL_ABORT       = 'manual_abort';
    const REASON_CANCELLED_CLEANUP  = 'cancelled_cleanup';
    const REASON_ORPHAN_ABORT       = 'orphan_abort';
    const REASON_LOOPBACK_BLOCKED   = 'loopback_blocked';
    const REASON_LOCK_CONTENTION    = 'lock_contention';
    const REASON_OWNERSHIP_LOST     = 'ownership_lost';
    const REASON_EXCEPTION_CAUGHT   = 'exception_caught';
    const REASON_UNKNOWN            = 'unknown';

    /**
     * Reason codes that represent an aborted transition rather than a watchdog interruption.
     *
     * @return string[]
     */
    private static function abort_reason_codes(): array {
        return [
            self::REASON_MANUAL_ABORT,
            self::REASON_CANCELLED_CLEANUP,
            self::REASON_ORPHAN_ABORT,
        ];
    }

    /**
     * Record a comprehensive interruption event for a scan.
     *
     * @param int $scan_id
     * @param string $reason_code
     * @param array $extra_context
     * @return array The recorded forensic telemetry payload
     */
    public static function record(int $scan_id, string $reason_code = self::REASON_UNKNOWN, array $extra_context = []): array {
        global $wpdb;

        $table_scans = $wpdb->prefix . 'webcareproscan_scans';
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $scan = $wpdb->get_row($wpdb->prepare("SELECT * FROM `{$table_scans}` WHERE id = %d", $scan_id), ARRAY_A);

        $require_cas = !empty($extra_context['require_cas_transition']);
        $has_expected_gen = array_key_exists('expected_generation_token', $extra_context)
            && $extra_context['expected_generation_token'] !== null;
        $expected_gen = $has_expected_gen
            ? (string) $extra_context['expected_generation_token']
            : null;

        if ($require_cas && $reason_code !== self::REASON_MANUAL_ABORT) {
            if (!$has_expected_gen) {
                return [];
            }
            if (!is_array($scan) || ($scan['status'] ?? '') !== 'running') {
                return [];
            }
            $row_gen = (string) ($scan['generation_token'] ?? '');
            if ($row_gen !== $expected_gen) {
                return [];
            }
        }

        $last_file = $extra_context['last_file'] ?? (ScanQueueManager::get_active_file((int) $scan_id) ?: (get_transient("webcareproscan_active_scan_file_{$scan_id}") ?: ''));
        $live_telemetry = get_transient("webcareproscan_scan_live_telemetry_{$scan_id}");

        $mem_peak_bytes = memory_get_peak_usage(true);
        $mem_limit_str = ini_get('memory_limit') ?: '256M';
        $mem_limit_bytes = self::parse_size_to_bytes($mem_limit_str);
        $mem_percent = $mem_limit_bytes > 0 ? round(($mem_peak_bytes / $mem_limit_bytes) * 100, 1) : 0;

        $max_exec_time = (int) ini_get('max_execution_time');
        $start_micro = get_transient("webcareproscan_scan_start_micro_{$scan_id}");
        if ($start_micro && is_numeric($start_micro)) {
            $elapsed_sec = max(0.1, round(microtime(true) - (float) $start_micro, 2));
        } elseif (!empty($scan['created_at_gmt'])) {
            $created_ts = strtotime((string) $scan['created_at_gmt'] . ' UTC');
            $elapsed_sec = $created_ts ? max(0.1, (float) (time() - $created_ts)) : (float) ($scan['duration'] ?? 0);
        } elseif (!empty($scan['started_at']) && function_exists('date_create')) {
            $tz = function_exists('wp_timezone') ? wp_timezone() : new \DateTimeZone('UTC');
            $start_dt = date_create((string) $scan['started_at'], $tz);
            $now_dt   = date_create('now', $tz);
            $elapsed_sec = ($start_dt && $now_dt) ? max(0.1, (float) ($now_dt->getTimestamp() - $start_dt->getTimestamp())) : (float) ($scan['duration'] ?? 0);
        } else {
            $elapsed_sec = (float) ($scan['duration'] ?? 0);
        }

        // Check if PHP captured a shutdown error
        $php_error = error_get_last();
        $is_fatal_php = false;
        if (!empty($php_error) && in_array($php_error['type'], [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR], true)) {
            $is_fatal_php = true;
            // Auto-detect OOM or timeout from message
            $msg_lower = strtolower($php_error['message']);
            if (str_contains($msg_lower, 'allowed memory size of') || str_contains($msg_lower, 'out of memory')) {
                $reason_code = self::REASON_MEMORY_EXHAUSTION;
            } elseif (str_contains($msg_lower, 'maximum execution time of') || str_contains($msg_lower, 'execution time exceeded')) {
                $reason_code = self::REASON_PHP_TIMEOUT;
            } else {
                $reason_code = self::REASON_FATAL_ERROR;
            }
        }

        $abort_actor = !empty($extra_context['abort_actor']) && is_array($extra_context['abort_actor'])
            ? $extra_context['abort_actor']
            : (class_exists(ScanExecutionTrace::class)
                ? ScanExecutionTrace::capture_actor_context((string) ($extra_context['trigger_source'] ?? 'system'))
                : null);

        $trace_events = class_exists(ScanExecutionTrace::class)
            ? ScanExecutionTrace::get($scan_id)
            : [];

        // Derive Human-friendly diagnostics
        $reason_meta = self::get_reason_metadata($reason_code, [
            'elapsed_sec'   => $elapsed_sec,
            'max_exec_time' => $max_exec_time,
            'mem_peak'      => round($mem_peak_bytes / 1024 / 1024, 2) . ' MB',
            'mem_limit'     => $mem_limit_str,
            'mem_percent'   => $mem_percent,
            'last_file'     => $last_file,
            'php_error'     => $php_error,
            'exception'     => $extra_context['exception'] ?? null,
            'abort_actor'   => $abort_actor,
            'trace_events'  => $trace_events,
        ]);

        $payload = [
            'scan_id'               => $scan_id,
            'interrupted_at'        => gmdate('c'),
            'interrupted_at_human'  => gmdate('F j, Y g:i:s A \U\T\C'),
            'reason_code'           => $reason_code,
            'title'                 => $reason_meta['title'],
            'severity'              => $reason_meta['severity'],
            'summary'               => $reason_meta['summary'],
            'technical_details'     => $reason_meta['technical_details'],
            'remediation'           => $reason_meta['remediation'],
            'last_active_file'      => $last_file,
            'elapsed_seconds'       => $elapsed_sec,
            'scanned_files'         => (int) ($scan['scanned_files'] ?? 0),
            'total_files'           => (int) ($scan['total_files'] ?? 0),
            'progress_percent'      => (!empty($scan['total_files']) && (int) $scan['total_files'] > 0) ? round(((int) $scan['scanned_files'] / (int) $scan['total_files']) * 100, 1) : 0,
            'peak_memory_mb'        => round($mem_peak_bytes / 1024 / 1024, 2),
            'peak_memory_formatted' => round($mem_peak_bytes / 1024 / 1024, 2) . ' MB',
            'memory_limit'          => $mem_limit_str,
            'memory_usage_percent'  => $mem_percent,
            'max_execution_time'    => $max_exec_time,
            'php_sapi'              => php_sapi_name(),
            'php_version'           => phpversion(),
            'server_os'             => php_uname('s') . ' ' . php_uname('r'),
            'abort_actor'           => $abort_actor,
            'execution_trace'       => $trace_events,
            'last_php_error'        => $php_error ?: null,
            'caught_exception'      => !empty($extra_context['exception']) ? [
                'message' => $extra_context['exception']->getMessage(),
                'file'    => $extra_context['exception']->getFile(),
                'line'    => $extra_context['exception']->getLine(),
                'trace'   => substr($extra_context['exception']->getTraceAsString(), 0, 1500),
            ] : null,
        ];

        // Perform atomic compare-and-set transition (WHERE status = 'running' and matching generation_token)
        // before persisting interruption forensics/notifications so concurrently completed scans are never overwritten.
        if (!in_array($reason_code, self::abort_reason_codes(), true) && $wpdb instanceof \wpdb) {
            $dur_int        = max(1, (int) round($elapsed_sec));
            $completed_time = \WebCareProScanner\Api\Controllers\ScanController::now_fractional_mysql();
            if ($expected_gen !== null && $expected_gen !== '') {
                $cas_sql = $wpdb->prepare(
                    // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
                    "UPDATE `{$table_scans}` SET status = 'interrupted', duration = %d, completed_at = %s WHERE id = %d AND status = 'running' AND generation_token = %s",
                    $dur_int,
                    $completed_time,
                    $scan_id,
                    $expected_gen
                );
            } elseif ($expected_gen === '') {
                $cas_sql = $wpdb->prepare(
                    // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
                    "UPDATE `{$table_scans}` SET status = 'interrupted', duration = %d, completed_at = %s WHERE id = %d AND status = 'running' AND (generation_token IS NULL OR generation_token = '')",
                    $dur_int,
                    $completed_time,
                    $scan_id
                );
            } else {
                if ($require_cas) {
                    return [];
                }
                $cas_sql = $wpdb->prepare(
                    // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
                    "UPDATE `{$table_scans}` SET status = 'interrupted', duration = %d, completed_at = %s WHERE id = %d AND status = 'running'",
                    $dur_int,
                    $completed_time,
                    $scan_id
                );
            }
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
            $cas_affected = $wpdb->query($cas_sql);
            if ($require_cas && (int) $cas_affected < 1) {
                return [];
            }
        }

        // Store persistent record in WordPress options
        update_option(self::OPTION_PREFIX . $scan_id, $payload, false);

        // Dispatch scan_aborted_timeout notification
        if (class_exists('\\WebCareProScanner\\Notifications\\NotificationDispatcher')) {
            \WebCareProScanner\Notifications\NotificationDispatcher::trigger('scan_aborted_timeout', [
                'severity' => 'warning',
                /* translators: 1: scan ID, 2: interruption title */
                'message'  => sprintf(__('Scan #%1$d was aborted or interrupted: %2$s', 'webcare-pro-security'), $scan_id, $payload['title']),
                'details'  => [
                    'Scan ID'        => $scan_id,
                    'Reason Code'    => $reason_code,
                    'Last File'      => $last_file ?: __('N/A', 'webcare-pro-security'),
                    'Files Scanned'  => number_format($payload['scanned_files']) . ' / ' . number_format($payload['total_files']),
                    'Elapsed'        => round($elapsed_sec, 1) . 's',
                ],
            ]);
        }

        return $payload;
    }

    /**
     * Retrieve the recorded interruption details for a scan.
     *
     * @param int $scan_id
     * @return array|null
     */
    public static function get(int $scan_id): ?array {
        $details = get_option(self::OPTION_PREFIX . $scan_id, null);
        if ($details && is_array($details)) {
            if (empty($details['execution_trace']) && class_exists(ScanExecutionTrace::class)) {
                $details['execution_trace'] = ScanExecutionTrace::get($scan_id);
            }
            return $details;
        }

        // If not stored explicitly, synthesize a dynamic forensic deduction based on database scan state
        global $wpdb;
        $table_scans = $wpdb->prefix . 'webcareproscan_scans';
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $scan = $wpdb->get_row($wpdb->prepare("SELECT * FROM `{$table_scans}` WHERE id = %d", $scan_id), ARRAY_A);
        if (!$scan || !in_array($scan['status'] ?? '', ['interrupted', 'aborted', 'failed'], true)) {
            return null;
        }

        $status = (string) ($scan['status'] ?? 'interrupted');
        $last_file = ScanQueueManager::get_active_file((int) $scan_id) ?: (get_transient("webcareproscan_active_scan_file_{$scan_id}") ?: '');
        $scanned = (int) ($scan['scanned_files'] ?? 0);
        $total = (int) ($scan['total_files'] ?? 0);
        $dur = (int) ($scan['duration'] ?? 0);
        $trace_events = class_exists(ScanExecutionTrace::class) ? ScanExecutionTrace::get($scan_id) : [];

        if ($status === 'aborted') {
            $last_trace = !empty($trace_events) ? end($trace_events) : null;
            $last_hint = is_array($last_trace)
                ? sprintf(' Last trace event: [%1$s] %2$s (%3$s).', (string) ($last_trace['event'] ?? 'unknown'), (string) ($last_trace['detail'] ?? ''), (string) ($last_trace['ts'] ?? ''))
                : '';

            return [
                'scan_id'               => $scan_id,
                'interrupted_at'        => $scan['completed_at'] ?? $scan['created_at'],
                'interrupted_at_human'  => !empty($scan['completed_at']) ? gmdate('F j, Y g:i:s A \U\T\C', strtotime($scan['completed_at'])) : 'Unknown',
                'reason_code'           => self::REASON_ORPHAN_ABORT,
                'title'                 => __('Scan Aborted (No Explicit Stop Dossier Stored)', 'webcare-pro-security'),
                'severity'              => 'medium',
                /* translators: 1: scan ID, 2: scanned files count, 3: total files count */
                'summary'               => sprintf(__('Scan #%1$d ended in status "aborted" after inspecting %2$s of %3$s files without a manual UI dossier.', 'webcare-pro-security'), $scan_id, number_format($scanned), number_format($total)),
                'technical_details'     => __('This commonly occurs when an orphaned running row was swept during a subsequent abort, WP-CLI test/automation cleanup, or a cancelled transient transition.', 'webcare-pro-security') . $last_hint,
                'remediation'           => __('Inspect the Execution Timeline below to see every background handoff, loopback HTTP code, and caller leading up to cancellation.', 'webcare-pro-security'),
                'last_active_file'      => $last_file,
                'elapsed_seconds'       => $dur,
                'scanned_files'         => $scanned,
                'total_files'           => $total,
                'progress_percent'      => $total > 0 ? round(($scanned / $total) * 100, 1) : 0,
                'peak_memory_formatted' => 'N/A',
                'memory_limit'          => ini_get('memory_limit') ?: '256M',
                'max_execution_time'    => (int) ini_get('max_execution_time'),
                'php_sapi'              => php_sapi_name(),
                'php_version'           => phpversion(),
                'server_os'             => php_uname('s') . ' ' . php_uname('r'),
                'execution_trace'       => $trace_events,
            ];
        }

        return [
            'scan_id'               => $scan_id,
            'interrupted_at'        => $scan['completed_at'] ?? $scan['created_at'],
            'interrupted_at_human'  => !empty($scan['completed_at']) ? gmdate('F j, Y g:i:s A \U\T\C', strtotime($scan['completed_at'])) : 'Unknown',
            'reason_code'           => self::REASON_STALE_HEARTBEAT,
            'title'                 => __('Scan Execution Interrupted / Abandoned Heartbeat', 'webcare-pro-security'),
            'severity'              => 'high',
            /* translators: 1: scan ID, 2: scanned files count, 3: total files count, 4: percentage completed */
            'summary'               => sprintf(__('Scan #%1$d stopped prematurely after processing %2$s of %3$s files (%4$s%% completed).', 'webcare-pro-security'), $scan_id, number_format($scanned), number_format($total), $total > 0 ? round(($scanned / $total) * 100, 1) : 0),
            'technical_details'     => __('The scanner worker stopped receiving heartbeats. This commonly occurs if the browser window was closed, the WP-Cron execution thread was killed by the host web server, or a reverse proxy timed out the HTTP worker request.', 'webcare-pro-security'),
            'remediation'           => __('Inspect the Execution Timeline below to verify whether loopback requests were blocked or timed out, or run via WP-CLI ("wp webcare scan start").', 'webcare-pro-security'),
            'last_active_file'      => $last_file,
            'elapsed_seconds'       => $dur,
            'scanned_files'         => $scanned,
            'total_files'           => $total,
            'progress_percent'      => $total > 0 ? round(($scanned / $total) * 100, 1) : 0,
            'peak_memory_formatted' => 'N/A',
            'memory_limit'          => ini_get('memory_limit') ?: '256M',
            'max_execution_time'    => (int) ini_get('max_execution_time'),
            'php_sapi'              => php_sapi_name(),
            'php_version'           => phpversion(),
            'server_os'             => php_uname('s') . ' ' . php_uname('r'),
            'execution_trace'       => $trace_events,
        ];
    }

    /**
     * Delete interruption records for a scan (when scan is deleted or pruned).
     */
    public static function delete(int $scan_id): void {
        delete_option(self::OPTION_PREFIX . $scan_id);
        if (class_exists(ScanExecutionTrace::class)) {
            ScanExecutionTrace::delete($scan_id);
        }
    }

    /**
     * Map reason codes to detailed human & sysadmin metadata.
     */
    private static function get_reason_metadata(string $code, array $ctx): array {
        switch ($code) {
            case self::REASON_PHP_TIMEOUT:
                return [
                    'title'             => __('PHP Maximum Execution Timeout Exceeded', 'webcare-pro-security'),
                    'severity'          => 'high',
                    /* translators: %d: maximum execution time in seconds */
                    'summary'           => sprintf(__('The scanner worker batch exceeded the PHP time limit of %ds while inspecting files.', 'webcare-pro-security'), $ctx['max_exec_time']),
                    /* translators: 1: elapsed execution time in seconds, 2: last file path */
                    'technical_details' => sprintf(__('Process execution was halted by the server after %1$.2fs. The last active file inspected was: "%2$s".', 'webcare-pro-security'), $ctx['elapsed_sec'], $ctx['last_file'] ?: 'unknown'),
                    'remediation'       => __('Increase "max_execution_time = 300" in your php.ini or wp-config.php ("set_time_limit(300)"), or reduce batch size in WebCare Pro Settings.', 'webcare-pro-security'),
                ];

            case self::REASON_MEMORY_EXHAUSTION:
                return [
                    'title'             => __('PHP Memory Allocation Limit Exhausted (OOM)', 'webcare-pro-security'),
                    'severity'          => 'critical',
                    /* translators: 1: memory limit, 2: peak memory consumed, 3: memory consumption percentage */
                    'summary'           => sprintf(__('The scan exceeded the allowed memory limit of %1$s (consumed %2$s, %3$s%%).', 'webcare-pro-security'), $ctx['mem_limit'], $ctx['mem_peak'], $ctx['mem_percent']),
                    /* translators: %s: last active file path */
                    'technical_details' => sprintf(__('PHP ran out of memory while allocating buffers for file inspection. Last file loaded: "%s".', 'webcare-pro-security'), $ctx['last_file'] ?: 'unknown'),
                    'remediation'       => __('Increase the WordPress memory limit in wp-config.php: define(\'WP_MEMORY_LIMIT\', \'512M\'); define(\'WP_MAX_MEMORY_LIMIT\', \'512M\');', 'webcare-pro-security'),
                ];

            case self::REASON_FATAL_ERROR:
                $err_msg = !empty($ctx['php_error']['message']) ? $ctx['php_error']['message'] : __('Fatal engine failure', 'webcare-pro-security');
                return [
                    'title'             => __('Fatal PHP Execution Error', 'webcare-pro-security'),
                    'severity'          => 'critical',
                    /* translators: %s: fatal error message */
                    'summary'           => sprintf(__('A fatal PHP engine error terminated the scanner: %s', 'webcare-pro-security'), $err_msg),
                    /* translators: 1: source file name, 2: line number, 3: last target file audited */
                    'technical_details' => sprintf(__('Error in file: %1$s on line %2$d. Last audited target file: "%3$s".', 'webcare-pro-security'), $ctx['php_error']['file'] ?? 'unknown', $ctx['php_error']['line'] ?? 0, $ctx['last_file'] ?: 'unknown'),
                    'remediation'       => __('Inspect server error logs or run PHP syntax validation. Ensure file system read permissions allow access to all directories.', 'webcare-pro-security'),
                ];

            case self::REASON_MANUAL_ABORT:
                $actor_login = (string) ($ctx['abort_actor']['user_login'] ?? 'administrator');
                $actor_src   = (string) ($ctx['abort_actor']['source'] ?? 'rest_api');
                $actor_uri   = (string) ($ctx['abort_actor']['request_uri'] ?? '');
                return [
                    'title'             => __('Scan Manually Aborted by Administrator', 'webcare-pro-security'),
                    'severity'          => 'medium',
                    /* translators: 1: user login, 2: request source */
                    'summary'           => sprintf(__('The security audit was stopped by %1$s via %2$s.', 'webcare-pro-security'), $actor_login, $actor_src),
                    /* translators: 1: elapsed seconds, 2: last file processed, 3: actor login, 4: request URI */
                    'technical_details' => sprintf(__('Scan aborted after %1$.2fs elapsed (last file: "%2$s"). Actor: %3$s (%4$s).', 'webcare-pro-security'), $ctx['elapsed_sec'], $ctx['last_file'] ?: 'none', $actor_login, $actor_uri ?: $actor_src),
                    'remediation'       => __('If you did not click Stop Scan, inspect the Execution Timeline below to see which session, CLI script, or API caller invoked /scan/abort.', 'webcare-pro-security'),
                ];

            case self::REASON_CANCELLED_CLEANUP:
                return [
                    'title'             => __('Scan Transitioned to Aborted (Cancelled Flag Active)', 'webcare-pro-security'),
                    'severity'          => 'medium',
                    'summary'           => __('The scan status watchdog found an active cancellation transient and finalized the scan as aborted.', 'webcare-pro-security'),
                    /* translators: 1: elapsed seconds, 2: last file processed */
                    'technical_details' => sprintf(__('Marked aborted during status reconciliation after %1$.2fs (last file: "%2$s").', 'webcare-pro-security'), $ctx['elapsed_sec'], $ctx['last_file'] ?: 'none'),
                    'remediation'       => __('Inspect the Execution Timeline below for the original cancellation caller and preceding background worker ticks.', 'webcare-pro-security'),
                ];

            case self::REASON_ORPHAN_ABORT:
                $actor_login = (string) ($ctx['abort_actor']['user_login'] ?? 'system');
                $actor_src   = (string) ($ctx['abort_actor']['source'] ?? 'abort_sweep');
                return [
                    'title'             => __('Orphaned Running Scan Swept to Aborted', 'webcare-pro-security'),
                    'severity'          => 'high',
                    /* translators: 1: actor login, 2: source */
                    'summary'           => sprintf(__('Marked aborted when an abort sweep (%1$s via %2$s) cleared running scan rows.', 'webcare-pro-security'), $actor_login, $actor_src),
                    /* translators: 1: elapsed seconds, 2: last file processed */
                    'technical_details' => sprintf(__('Swept after %1$.2fs elapsed with "%2$s" as the last inspected file.', 'webcare-pro-security'), $ctx['elapsed_sec'], $ctx['last_file'] ?: 'none'),
                    'remediation'       => __('Review the Execution Timeline below to see whether the scan was swept by a new scan cleanup or manual abort request.', 'webcare-pro-security'),
                ];

            case self::REASON_LOOPBACK_BLOCKED:
                return [
                    'title'             => __('Background Loopback Request Blocked or Failed', 'webcare-pro-security'),
                    'severity'          => 'high',
                    'summary'           => __('The server could not deliver background continuation ticks to admin-ajax.php after the browser closed.', 'webcare-pro-security'),
                    /* translators: 1: elapsed seconds, 2: last file processed */
                    'technical_details' => sprintf(__('Loopback continuation failed after %1$.2fs elapsed near "%2$s". Check Execution Timeline for exact HTTP status or cURL error.', 'webcare-pro-security'), $ctx['elapsed_sec'], $ctx['last_file'] ?: 'none'),
                    'remediation'       => __('Allow server self-loopback POST requests to /wp-admin/admin-ajax.php (bypass Cloudflare Bot Fight Mode / WAF challenges for internal server IP or loopback header).', 'webcare-pro-security'),
                ];

            case self::REASON_LOCK_CONTENTION:
                return [
                    'title'             => __('Batch Mutex Lock Contention / Hung Worker', 'webcare-pro-security'),
                    'severity'          => 'high',
                    'summary'           => __('Workers repeatedly hit batch lock contention without advancing the file queue.', 'webcare-pro-security'),
                    /* translators: 1: elapsed seconds, 2: last file processed */
                    'technical_details' => sprintf(__('Contention observed after %1$.2fs elapsed near "%2$s". Check Execution Timeline for lock holder age and overlapping workers.', 'webcare-pro-security'), $ctx['elapsed_sec'], $ctx['last_file'] ?: 'none'),
                    'remediation'       => __('Wait for the 45s batch lease expiry or click Stop Scan before starting a fresh audit.', 'webcare-pro-security'),
                ];

            case self::REASON_OWNERSHIP_LOST:
                return [
                    'title'             => __('Scan Lease Ownership Lost / Schema Mismatch', 'webcare-pro-security'),
                    'severity'          => 'critical',
                    'summary'           => __('Batch execution stopped because the scan generation token did not match the database row.', 'webcare-pro-security'),
                    /* translators: 1: elapsed seconds, 2: last file processed */
                    'technical_details' => sprintf(__('Ownership validation failed after %1$.2fs elapsed near "%2$s".', 'webcare-pro-security'), $ctx['elapsed_sec'], $ctx['last_file'] ?: 'none'),
                    'remediation'       => __('Ensure WebCare Pro database schema is current (Settings -> System Doctor) and start a fresh scan.', 'webcare-pro-security'),
                ];

            case self::REASON_EXCEPTION_CAUGHT:
                $ex_msg = !empty($ctx['exception']) ? $ctx['exception']->getMessage() : 'Exception thrown';
                return [
                    'title'             => __('Unhandled Engine Exception', 'webcare-pro-security'),
                    'severity'          => 'high',
                    /* translators: %s: exception message */
                    'summary'           => sprintf(__('A subsystem exception halted the scan worker: %s', 'webcare-pro-security'), $ex_msg),
                    /* translators: 1: source file, 2: line number, 3: last target file */
                    'technical_details' => sprintf(__('Exception in %1$s:%2$d while scanning "%3$s".', 'webcare-pro-security'), !empty($ctx['exception']) ? $ctx['exception']->getFile() : 'unknown', !empty($ctx['exception']) ? $ctx['exception']->getLine() : 0, $ctx['last_file'] ?: 'unknown'),
                    'remediation'       => __('Review the exception stack trace. If inspecting a corrupted or non-standard file, exclude its folder from Custom Scan targets.', 'webcare-pro-security'),
                ];

            case self::REASON_STALE_HEARTBEAT:
            default:
                return [
                    'title'             => __('Scan Worker Heartbeat Lost / Request Abandoned', 'webcare-pro-security'),
                    'severity'          => 'high',
                    'summary'           => __('The scanner stopped receiving background pulse heartbeats and was marked interrupted after a 10-minute timeout.', 'webcare-pro-security'),
                    /* translators: %s: last active file path */
                    'technical_details' => sprintf(__('No AJAX or Cron progress was logged for > 10 minutes. Last registered active file was: "%s".', 'webcare-pro-security'), $ctx['last_file'] ?: 'unknown'),
                    'remediation'       => __('Ensure your browser tab remains open during manual scans, verify HTTP keep-alive settings, or execute via WP-CLI on large sites.', 'webcare-pro-security'),
                ];
        }
    }

    /**
     * Helper to parse size string (e.g. 256M, 1G) to integer bytes.
     */
    private static function parse_size_to_bytes(string $size): int {
        $size = trim($size);
        if ($size === '' || $size === '-1') {
            return -1;
        }
        $unit = strtolower(substr($size, -1));
        $val = (int) substr($size, 0, -1);
        switch ($unit) {
            case 'g':
                return $val * 1024 * 1024 * 1024;
            case 'm':
                return $val * 1024 * 1024;
            case 'k':
                return $val * 1024;
            default:
                return (int) $size;
        }
    }
}
