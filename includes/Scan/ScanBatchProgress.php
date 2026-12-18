<?php
declare(strict_types=1);

namespace WebCareProScanner\Scan;

if (!defined('ABSPATH')) {
    exit;
}

/** Mutable state shared by a single batch and its shutdown handler. */
final class ScanBatchProgress {
    public bool $batch_finished_cleanly = false;
    public int $processed_count = 0;
    public int $checkpointed_count = 0;
    public int $bytes_consumed = 0;
    public int $checkpointed_bytes = 0;
    public array $batch_files_records = [];
    public string $in_progress_filepath = '';
    public int $in_progress_bytes = 0;

    /** @phpstan-impure The cancellation flag can change during a batch. */
    public static function is_cancelled(int $scan_id): bool {
        return (bool) get_transient("webcareproscan_scan_cancelled_{$scan_id}");
    }

    /** Only publish the portion still owned by this worker, and only after the manifest append. */
    public function recover(int $scan_id, string $lease_token, ?string $batch_worker_token, bool $is_from_browser): void {
        if ($this->batch_finished_cleanly) {
            return;
        }
        $this->batch_finished_cleanly = true;

        if (self::is_cancelled($scan_id) || !\WebCareProScanner\Vault\SqliteVault::isScanOwnedAndRunning($scan_id, $lease_token)) {
            if ($batch_worker_token !== null) {
                ScanLock::release_batch_lock($batch_worker_token);
            }
            return;
        }

        // Recover progress up to the fatal/timed-out file and skip a single poison-pill file
        $uncommitted_files = max(0, $this->processed_count - $this->checkpointed_count);
        $uncommitted_bytes = max(0, $this->bytes_consumed - $this->checkpointed_bytes);
        if ($this->in_progress_filepath !== '' && $this->in_progress_bytes > 0) {
            $uncommitted_files++;
            $uncommitted_bytes += $this->in_progress_bytes;
            set_transient("webcareproscan_active_scan_file_{$scan_id}", 'Skipped timed-out/heavy file: ' . basename($this->in_progress_filepath), 120);
            $this->batch_files_records[] = [
                'full_path' => $this->in_progress_filepath,
                'coverage_status' => 'engine_error',
                'status' => 'engine_error',
                'threat_count' => 0,
            ];
            if (class_exists('\\WebCareProScanner\\System\\AuditLogger')) {
                \WebCareProScanner\System\AuditLogger::log_operational('scan_file_skipped_recovery', [
                    'message'  => sprintf('Skipped heavy/timed-out file during batch recovery (Scan #%d): %s', $scan_id, basename($this->in_progress_filepath)),
                    'severity' => 'warning',
                ]);
            }
        }

        $committed = 0;
        $owned = \WebCareProScanner\Vault\SqliteVault::isScanOwnedAndRunning((int) $scan_id, (string) $lease_token);
        if ($owned && !self::is_cancelled($scan_id) && $uncommitted_files > 0
            && count($this->batch_files_records) === $uncommitted_files
            && ScanVaultManager::append_batch($scan_id, $this->batch_files_records)) {
            $rem = ScanQueueManager::advance($scan_id, $uncommitted_files, $uncommitted_bytes, false);
            $committed = $uncommitted_files;
            if ($rem === 0 && ScanQueueManager::is_exhausted_with_eof($scan_id)) {
                set_transient("webcareproscan_file_phase_done_{$scan_id}", 1, 12 * HOUR_IN_SECONDS);
            }
            $scan_rec    = \WebCareProScanner\Vault\SqliteVault::getScan((int) $scan_id);
            $tot_val     = is_array($scan_rec) ? (int) ($scan_rec['total_files'] ?? 0) : 0;
            $iss_val     = \WebCareProScanner\Vault\SqliteVault::countFindings((int) $scan_id, 'open');
            $done_so_far = max(0, $tot_val - $rem);
            \WebCareProScanner\Vault\SqliteVault::updateScanIfOwned((int) $scan_id, (string) $lease_token, [
                'scanned_files' => $done_so_far,
                'issues_found'  => $iss_val,
            ], 'running');
        }

        if ($batch_worker_token !== null) {
            ScanLock::release_batch_lock($batch_worker_token);
        }

        if (class_exists('\\WebCareProScanner\\Scan\\ScanExecutionTrace')) {
            $last_err = error_get_last();
            $aborted_conn = function_exists('connection_aborted') ? (bool) connection_aborted() : false;
            $err_detail = !empty($last_err['message']) ? substr((string) $last_err['message'], 0, 140) : ($aborted_conn ? 'client connection aborted' : 'abnormal shutdown');
            ScanExecutionTrace::log($scan_id, 'batch_shutdown_recovery', "Shutdown recovery committed {$committed} files ({$err_detail}).", [
                'from_browser'   => $is_from_browser ? 1 : 0,
                'conn_aborted'   => $aborted_conn ? 1 : 0,
                'skipped_file'   => $this->in_progress_filepath !== '' ? basename($this->in_progress_filepath) : '',
            ]);
        }

        if (class_exists('\\WebCareProScanner\\Scan\\ScanBackgroundWorker')) {
            $conn_aborted = function_exists('connection_aborted') && connection_aborted();
            if ($conn_aborted && $is_from_browser) {
                set_transient("webcareproscan_bg_handoff_at_{$scan_id}", microtime(true), 300);
                delete_transient("webcareproscan_active_scan_last_browser_touch_{$scan_id}");
            }
            ScanBackgroundWorker::schedule_continuation(3);
            if (!$is_from_browser || $conn_aborted) {
                ScanBackgroundWorker::trigger_loopback_tick($scan_id, true, true);
            }
        }
    }
}
