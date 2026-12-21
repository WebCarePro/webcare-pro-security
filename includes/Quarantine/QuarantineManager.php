<?php
declare(strict_types=1);

namespace WebCareProScanner\Quarantine;

if (!defined('ABSPATH')) {
    exit;
}

class QuarantineManager {

    private $quarantine_dir;

    public function __construct() {
        $this->quarantine_dir = self::get_quarantine_dir();
    }

    public static function get_quarantine_dir(): string {
        return \WebCareProScanner\Firewall\Core\WafVaultManager::resolve_isolated_subdir('quarantine')['dir'];
    }

    /**
     * Safely quarantine a suspicious file.
     *
     * @param string $file_path
     * @param int|null $scan_id
     * @param int|null $issue_id
     * @return array ['success' => bool, 'message' => string, 'id' => int|null]
     */
    public function quarantine_file(string $file_path, ?int $scan_id = null, ?int $issue_id = null, ?string $expected = null, ?string $watch_id = null): array {
        if (!$this->private_storage_ready()) {
            return ['success' => false, 'message' => __('Private quarantine storage is unavailable.', 'webcare-pro-security')];
        }

        // If a scan_id is provided, verify active lease ownership and ensure scan is not aborted
        if ($scan_id !== null && (int) $scan_id > 0) {
            $scan_int_id = (int) $scan_id;
            $scan_row    = \WebCareProScanner\Vault\SqliteVault::getScan($scan_int_id);
            if (get_transient("webcareproscan_scan_cancelled_{$scan_int_id}") || ($scan_row !== null && ($scan_row['status'] ?? '') === 'aborted')) {
                return [
                    'success' => false,
                    'message' => 'Action Blocked: Scan was cancelled or aborted. Quarantine mutations are prohibited.',
                ];
            }
            if (class_exists('\\WebCareProScanner\\Scan\\ScanLock')) {
                $locked_scan = \WebCareProScanner\Scan\ScanLock::get_locked_scan_id();
                if ($locked_scan !== null && $locked_scan !== $scan_int_id) {
                    return [
                        'success' => false,
                        'message' => 'Action Blocked: Scan lease ownership lost or superseded by another active scan.',
                    ];
                }
            }
        }

        // Ensure path is normalized, exists, and is not a symlink
        if (is_link($file_path)) {
            return ['success' => false, 'message' => 'Security violation: Symlinks cannot be quarantined.'];
        }
        $real_path = realpath($file_path);
        if (!$real_path || !file_exists($real_path) || is_dir($real_path) || is_link($real_path)) {
            return ['success' => false, 'message' => 'Target file does not exist, is a directory, or is a symbolic link.'];
        }

        // Security check: Must reside within WordPress installation root with directory boundary check
        if (!\WebCareProScanner\Filesystem\PathValidator::is_inside_root($file_path, ABSPATH)) {
            return ['success' => false, 'message' => 'Security violation: File resides outside ABSPATH.'];
        }
        // Offer only changes that the same private recovery workflow can reverse.
        if (!\WebCareProScanner\Filesystem\PathValidator::allows_direct_remediation($real_path)) {
            return ['success' => false, 'message' => __('Use WordPress or your host for managed or executable files. No file was moved.', 'webcare-pro-security')];
        }

        // Critical system protection: Never allow quarantining essential bootstrap or config files
        $protected_basenames = [
            'wp-config.php',
            '.htaccess',
            'index.php',
            'wp-settings.php',
            'wp-load.php',
            'wp-blog-header.php',
            'wp-login.php',
            'xmlrpc.php'
        ];

        $basename = strtolower(basename($real_path));

        if (in_array($basename, $protected_basenames, true)) {
            return [
                'success' => false,
                'message' => "Action Blocked: '{$basename}' is a critical WordPress core bootstrap file and cannot be quarantined to prevent fatal website outages."
            ];
        }

        // Prohibit quarantining modified official files (which must be repaired/restored, not isolated)
        if ($issue_id) {
            $issue = \WebCareProScanner\Vault\SqliteVault::getFinding((int) $issue_id);
            $itype = (string) ($issue['type'] ?? '');
            if ($issue && (strpos($itype, 'modified_') === 0 || strpos($itype, 'wp_config_') === 0 || $itype === 'injected_wp_config')) {
                return [
                    'success' => false,
                    'message' => __('Action Blocked: This is an official component file that was modified. Please use Auto-Cure or code restoration rather than quarantine to avoid breaking website functionality.', 'webcare-pro-security')
                ];
            }
        }
        return $this->with_file_lock($real_path, function (string $journal) use ($real_path, $scan_id, $issue_id, $expected, $watch_id): array {
            if (is_file($journal) || ($watch_id !== null && !ReinfectionWatchdog::still_watched($watch_id, $real_path))) {
                return ['success' => false, 'message' => __('This file is being recovered or its watch has ended.', 'webcare-pro-security')];
            }
            return $this->isolate_checked_file($real_path, $scan_id, $issue_id, $expected);
        });
    }

    private function isolate_checked_file(string $real_path, ?int $scan_id, ?int $issue_id, ?string $expected): array {

        $src_stat = @lstat($real_path);
        if (!$src_stat) {
            return ['success' => false, 'message' => 'Failed to obtain filesystem stat for target file.'];
        }

        $file_size = $src_stat['size'];
        $file_perms = substr(sprintf('%o', $src_stat['mode']), -4);
        $sha256 = hash_file('sha256', $real_path);
        $free = function_exists('disk_free_space') ? @disk_free_space($this->quarantine_dir) : false;
        $private = @stat($this->quarantine_dir);
        if ($expected !== null && $sha256 !== $expected) {
            return ['success' => false, 'message' => __('The file changed. Review its current details before trying again.', 'webcare-pro-security')];
        }
        if (!$sha256 || !$private || $private['dev'] !== $src_stat['dev'] || $free === false
            || $free < 2 * $file_size + 2097152 || !function_exists('link')) {
            return ['success' => false, 'message' => __('Confirm the file fingerprint, private space and same-filesystem recovery before moving this file.', 'webcare-pro-security')];
        }

        // Generate quarantined file destination with .quarantine extension
        $safe_filename = bin2hex(random_bytes(16)) . '_' . time() . '.quarantine';
        $dest_path = $this->quarantine_dir . '/' . $safe_filename;

        // Unified 1 MB Chunked Streaming AEAD Encryption (Q-02, Q-03):
        // 100% of files from 1 byte to 500 MB+ are authenticated and encrypted via AES-256-GCM.
        $vault_res = \WebCareProScanner\Security\SecretVault::encrypt_file_to_vault($real_path, $dest_path);
        if (empty($vault_res['success'])) {
            return [
                'success' => false,
                'message' => 'Quarantine encryption failed: ' . ($vault_res['error'] ?? 'Unknown vault error'),
            ];
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- The private archive must be owner-only before the live file is touched.
        if (!@chmod($dest_path, 0600) || ($vault_res['orig_sha256'] ?? '') !== $sha256
            || ($vault_res['file_size'] ?? -1) !== $file_size) {
            wp_delete_file($dest_path);
            return ['success' => false, 'message' => __('The private copy could not be confirmed. The original file is unchanged.', 'webcare-pro-security')];
        }

        // Record in Zero-MySQL vault BEFORE unlinking original file (WCP-01, Q-01)
        // We preserve any older quarantine rows until the new file deletion commits!
        $quarantine_id = \WebCareProScanner\Vault\SqliteVault::insertQuarantine([
            'scan_id'             => $scan_id !== null ? (int) $scan_id : null,
            'issue_id'            => $issue_id !== null ? (int) $issue_id : null,
            'original_path'       => $real_path,
            'quarantine_filename' => $safe_filename,
            'sha256'              => $sha256,
            'file_size'           => $file_size,
            'file_perms'          => $file_perms,
            'status'              => 'quarantined',
            'quarantined_at'      => current_time('mysql'),
            'quarantined_at_gmt'  => gmdate('Y-m-d H:i:s'),
        ]);

        if ($quarantine_id <= 0) {
            wp_delete_file($dest_path);
            return [
                'success' => false,
                'message' => 'Vault error: Could not record quarantine entry. Original file was left untouched.',
            ];
        }

        $observed = \WebCareProScanner\Vault\SqliteVault::getQuarantine($quarantine_id);
        if (($observed['sha256'] ?? '') !== $sha256 || ($observed['original_path'] ?? null) !== $real_path
            || ($observed['quarantine_filename'] ?? null) !== $safe_filename || ($observed['status'] ?? '') !== 'quarantined') {
            return ['success' => false, 'message' => __('Check private storage. The original file was left in place because the vault record could not be confirmed.', 'webcare-pro-security')];
        }

        // Re-read the source after encryption and before removing the live file.
        clearstatcache(true, $real_path);
        $pre_del_stat = @lstat($real_path);

        if (
            is_link($real_path)
            || !$pre_del_stat
            || $pre_del_stat['dev'] !== $src_stat['dev']
            || $pre_del_stat['ino'] !== $src_stat['ino']
            || $pre_del_stat['size'] !== $src_stat['size']
            || $pre_del_stat['mtime'] !== $src_stat['mtime']
            || @hash_file('sha256', $real_path) !== $sha256
        ) {
            // Roll back the new vault record and remove newly created vault copy
            \WebCareProScanner\Vault\SqliteVault::deleteQuarantine($quarantine_id);
            wp_delete_file($dest_path);
            return [
                'success' => false,
                'message' => 'Security violation: File attributes or inode changed between encryption and deletion (possible TOCTOU race); operation safely aborted.',
            ];
        }

        // Unlink original infected/suspicious file and verify removal
        wp_delete_file($real_path);
        clearstatcache(true, $real_path);
        if (file_exists($real_path)) {
            \WebCareProScanner\Vault\SqliteVault::deleteQuarantine($quarantine_id);
            wp_delete_file($dest_path);
            return [
                'success' => false,
                'message' => 'Failed to remove original file from filesystem; quarantine record rolled back.',
            ];
        }

        // Now that deletion is 100% committed, prune any superseded older quarantine rows for this path (Q-01)
        $existing = \WebCareProScanner\Vault\SqliteVault::listQuarantine(null, $real_path, $quarantine_id);

        if (!empty($existing)) {
            foreach ($existing as $old_rec) {
                $old_file = $this->resolve_quarantine_file((string) ($old_rec['quarantine_filename'] ?? ''));
                if ($old_file !== null && file_exists($old_file)) {
                    wp_delete_file($old_file);
                }
            }
            \WebCareProScanner\Vault\SqliteVault::deleteQuarantineWhere(null, $real_path, $quarantine_id);
        }

        // Flush bytecode caches ONLY after original file is confirmed deleted
        if (function_exists('opcache_invalidate')) {
            @opcache_invalidate($real_path, true);
        }
        if (function_exists('apc_delete_file')) {
            @apc_delete_file($real_path);
        }

        // Update issue status
        if ($issue_id) {
            \WebCareProScanner\Vault\SqliteVault::updateFinding((int) $issue_id, ['status' => 'quarantined']);
        }
        \WebCareProScanner\Vault\SqliteVault::updateFindingsWhere(['file_path' => $real_path], ['status' => 'quarantined']);

        // Trigger 72-Hour Reinfection Watchdog post-remediation surveillance
        do_action('webcareproscan_file_quarantined', $real_path, $sha256);

        // Dispatch scan_auto_quarantine notification event
        if (class_exists('\\WebCareProScanner\\Notifications\\NotificationDispatcher')) {
            \WebCareProScanner\Notifications\NotificationDispatcher::trigger('scan_auto_quarantine', [
                'severity' => 'high',
                /* translators: 1: original file basename */
                'message'  => sprintf(__('The file "%1$s" was moved to private quarantine.', 'webcare-pro-security'), basename($real_path)),
                'details'  => [
                    'File Path'      => $real_path,
                    'SHA-256'        => $sha256,
                    'File Size'      => size_format($file_size),
                    'Quarantine ID'  => $quarantine_id,
                ],
            ]);
        }

        return [
            'success'       => true,
            'message'       => 'File successfully quarantined and encrypted in vault.',
            'quarantine_id' => $quarantine_id,
            'sha256'        => $sha256
        ];
    }

    public function preview_restore(int $id): array {
        $record = \WebCareProScanner\Vault\SqliteVault::getQuarantine($id);
        if (!$record || !$this->private_storage_ready()) {
            return ['success' => false, 'message' => __('This file or its private vault is unavailable. Refresh the records and check private storage.', 'webcare-pro-security')];
        }
        $archive = $this->resolve_quarantine_file((string) $record['quarantine_filename']);
        return RestoreReview::inspect($record, $this->quarantine_dir, $archive);
    }

    private function private_storage_ready(): bool {
        return \WebCareProScanner\Firewall\Core\WafVaultManager::is_path_outside_docroot($this->quarantine_dir)
            && \WebCareProScanner\Firewall\Core\WafVaultManager::require_private_subdir('quarantine') === $this->quarantine_dir;
    }

    /** REST restores bind confirmation to a preview and never replace an existing file. */
    public function restore_file(int $quarantine_id, bool $overwrite = false, ?string $revision = null): array {
        if ($revision !== null && $overwrite) {
            return ['success' => false, 'message' => __('Previewed restores cannot replace another file.', 'webcare-pro-security')];
        }
        return $this->with_record_lock($quarantine_id, function (array $record, string $journal_path) use ($quarantine_id, $overwrite, $revision): array {
            if ($revision !== null && $record['status'] !== 'quarantined') {
                return ['success' => false, 'message' => __('The vault record changed. Refresh the list before restoring.', 'webcare-pro-security')];
            }

            if ($record['status'] === 'restored') {
                if (is_file($journal_path)) {
                    $journal = $this->read_overwrite_journal($journal_path);
                    if (($journal === null || $journal['id'] === (int) $quarantine_id)
                        && !$this->finish_committed_overwrite($record, $journal_path)) {
                        return ['success' => false, 'message' => __('The restore committed, but its recovery files could not be reconciled. They have been preserved.', 'webcare-pro-security')];
                    }
                }
                return ['success' => true, 'message' => __('The file was already restored.', 'webcare-pro-security')];
            }
            if ($record['status'] !== 'quarantined') {
                return ['success' => false, 'message' => __('The quarantine record is unavailable for restore.', 'webcare-pro-security')];
            }
            if (is_file($journal_path)) {
                $journal = $this->read_overwrite_journal($journal_path);
                if ($journal !== null && $journal['id'] !== (int) $quarantine_id) {
                    $prior = \WebCareProScanner\Vault\SqliteVault::getQuarantine((int) $journal['id']);
                    if (!$prior || $prior['status'] !== 'restored' || $prior['original_path'] !== $record['original_path']
                        || !$this->finish_committed_overwrite($prior, $journal_path)) {
                        return ['success' => false, 'message' => __('An earlier restore for this destination needs reconciliation.', 'webcare-pro-security')];
                    }
                }
            }
            return $this->restore_locked_record($record, $quarantine_id, $overwrite, $revision, $journal_path);
        });
    }

    private function with_record_lock(int $quarantine_id, callable $operation): array {
        if (!$this->private_storage_ready()) {
            return ['success' => false, 'message' => __('The private vault could not be verified. Check storage before trying again.', 'webcare-pro-security')];
        }
        $record = \WebCareProScanner\Vault\SqliteVault::getQuarantine((int) $quarantine_id);

        if (!$record) {
            return ['success' => false, 'message' => 'Quarantine record not found or already restored.'];
        }

        // Bound lockfile count and keep the lock inode stable across concurrent requests.
        $destination = (string) $record['original_path'];
        if (!\WebCareProScanner\Filesystem\PathValidator::allows_direct_remediation($destination)) {
            return ['success' => false, 'message' => __('Restore managed or executable files through WordPress or your host. The quarantine copy has been preserved.', 'webcare-pro-security')];
        }
        if (!\WebCareProScanner\Filesystem\PathValidator::is_safe_write_target($destination, ABSPATH)) {
            return ['success' => false, 'message' => 'Security violation: Restore destination resides outside ABSPATH.'];
        }
        return $this->with_file_lock($destination, static function (string $journal_path) use ($quarantine_id, $destination, $operation): array {
            $record = \WebCareProScanner\Vault\SqliteVault::getQuarantine((int) $quarantine_id);
            if (!$record || ($record['original_path'] ?? null) !== $destination) {
                return ['success' => false, 'message' => 'Quarantine record not found or already restored.'];
            }
            return $operation($record, $journal_path);
        });
    }

    private function with_file_lock(string $destination, callable $operation): array {
        $canonical_parent = realpath(dirname($destination));
        $lock_key = $canonical_parent === false ? $destination : $canonical_parent . '/' . basename($destination);
        $lock_slot = substr(hash('sha256', wp_normalize_path($lock_key)), 0, 2);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Stable advisory lock in the private quarantine vault.
        $lock = @fopen($this->quarantine_dir . '/.restore-lock-' . $lock_slot, 'c');
        if ($lock === false) {
            return ['success' => false, 'message' => __('Unable to lock the quarantine restore.', 'webcare-pro-security')];
        }
        try {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Owner-only private coordination file.
            if (!@chmod($this->quarantine_dir . '/.restore-lock-' . $lock_slot, 0600) || !flock($lock, LOCK_EX | LOCK_NB)) {
                return ['success' => false, 'message' => __('Another restore is in progress. Try again shortly.', 'webcare-pro-security')];
            }
            $journal_path = $this->quarantine_dir . '/.restore-' . hash('sha256', wp_normalize_path($lock_key)) . '.json';
            return $operation($journal_path);
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing the handle releases the advisory lock.
            fclose($lock);
        }
    }

    private function remove_private_file(string $file): bool {
        wp_delete_file($file);
        clearstatcache(true, $file);
        return !file_exists($file) && !is_link($file);
    }

    private function resolve_quarantine_file(string $filename): ?string {
        if ($filename === '' || basename($filename) !== $filename || str_contains($filename, '\\') || str_contains($filename, "\0") || $filename === '.' || $filename === '..') {
            return null;
        }
        $candidate = rtrim($this->quarantine_dir, '/\\') . '/' . $filename;
        if (is_link($candidate)) {
            return null;
        }
        $real_dir = realpath($this->quarantine_dir);
        $real_cand = realpath($candidate);
        if ($real_dir !== false && $real_cand !== false) {
            return \WebCareProScanner\Filesystem\PathValidator::is_inside_root($real_cand, $real_dir) ? $real_cand : null;
        }
        return $candidate;
    }

    private function restore_locked_record(array $record, int $quarantine_id, bool $overwrite, ?string $revision, string $journal_path): array {
        $source_path = $this->resolve_quarantine_file((string) ($record['quarantine_filename'] ?? ''));
        if ($source_path === null || !file_exists($source_path)) {
            return ['success' => false, 'message' => 'Quarantined backup file is missing from archive storage.'];
        }

        $dest_path = $record['original_path'];

        if ($revision !== null && is_file($journal_path)) {
            return ['success' => false, 'message' => __('An earlier restore needs reconciliation. The recovery files have been preserved.', 'webcare-pro-security')];
        }
        if (is_file($journal_path) && !$this->rollback_interrupted_overwrite($journal_path, $dest_path, $quarantine_id)) {
            return ['success' => false, 'message' => __('An interrupted overwrite needs manual recovery. The recovery files have been preserved.', 'webcare-pro-security')];
        }

        $review = RestoreReview::inspect($record, $this->quarantine_dir, $source_path, $overwrite);
        if (!$review['success']) {
            return $review;
        }
        if ($revision !== null && !hash_equals($review['revision'], $revision)) {
            return ['success' => false, 'message' => __('The file changed since the preview. Check the new details before restoring.', 'webcare-pro-security')];
        }
        $expected_hash = $review['sha256'];
        $size = $review['file_size'];
        $perms = octdec((string) ($record['file_perms'] ?? '0600')) & 0644;
        if (($perms & 0400) === 0) {
            $perms = 0600;
        }

        // No plaintext stages or rollback copies in the served tree.
        $staging_path = $this->quarantine_dir . '/.restore-stage-' . bin2hex(random_bytes(16));
        $decoded = \WebCareProScanner\Security\SecretVault::decrypt_vault_to_file($source_path, $staging_path);
        if (empty($decoded['success']) || !RestoreReview::matches($staging_path, $expected_hash, $size)
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Set final permissions before the atomic publish.
            || !@chmod($staging_path, $perms)
            || !\WebCareProScanner\Filesystem\PathValidator::is_safe_write_target($dest_path, ABSPATH)
            || !\WebCareProScanner\Filesystem\PathValidator::allows_direct_remediation($dest_path)) {
            if (is_file($staging_path)) {
                wp_delete_file($staging_path);
            }
            return ['success' => false, 'message' => __('The private copy or destination could not be verified. No file was restored.', 'webcare-pro-security')];
        }

        // Apply genuinely atomic no-clobber commit (Finding 1.3)
        $committed = false;
        $prior_live_backup = null;
        if (!$overwrite) {
            if (file_exists($dest_path)) {
                wp_delete_file($staging_path);
                return [
                    'success'  => false,
                    'conflict' => true,
                    'message'  => __('Restore aborted: A file already exists at the destination path.', 'webcare-pro-security'),
                ];
            }

            // Atomic commit via link(): fails with EEXIST if destination exists, preventing race-condition overwrite
            if (function_exists('link') && @link($staging_path, $dest_path)) {
                wp_delete_file($staging_path);
                $committed = true;
            } else {
                if (file_exists($dest_path) || is_link($dest_path)) {
                    wp_delete_file($staging_path);
                    return [
                        'success'  => false,
                        'conflict' => true,
                        'message'  => __('Restore aborted: A file already exists at the destination path.', 'webcare-pro-security'),
                    ];
                }
            }
        } else {
            // Overwrite allowed: journal/preserve existing live file before swapping so a DB failure never loses it (R1)
            if (file_exists($dest_path)) {
                $prior_live_backup = $this->quarantine_dir . '/.webcare-prior-live-' . bin2hex(random_bytes(8)) . '.tmp';
                $prior_hash = @hash_file('sha256', $dest_path);
                if ($prior_hash === false || !@copy($dest_path, $prior_live_backup)
                    || @hash_file('sha256', $prior_live_backup) !== $prior_hash) {
                    wp_delete_file($staging_path);
                    if (is_file($prior_live_backup)) {
                        wp_delete_file($prior_live_backup);
                    }
                    return [
                        'success' => false,
                        'message' => __('Unable to create safety backup of existing destination file prior to overwrite restore.', 'webcare-pro-security'),
                    ];
                }
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Owner-only copy before the swap.
                if (!@chmod($prior_live_backup, 0600)) {
                    wp_delete_file($staging_path);
                    wp_delete_file($prior_live_backup);
                    return ['success' => false, 'message' => __('Unable to secure the rollback copy.', 'webcare-pro-security')];
                }

                $new_hash = @hash_file('sha256', $staging_path);
                $journal = $new_hash === false ? false : wp_json_encode([
                    'id' => $quarantine_id,
                    'backup' => basename($prior_live_backup),
                    'before' => $prior_hash,
                    'after' => $new_hash,
                ]);
                $journal_stage = $journal_path . '.tmp';
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Commit recovery journal exclusively before replacing live bytes.
                $jfh = @fopen($journal_stage, 'xb');
                $j_ok = false;
                if (is_string($journal) && is_resource($jfh)) {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Restrict recovery journal to owner-only permissions.
                    @chmod($journal_stage, 0600);
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Atomic recovery journal write under exclusive handle.
                    $j_ok = (@fwrite($jfh, $journal) === strlen($journal)) && @fflush($jfh);
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close exclusive recovery journal handle before rename.
                    @fclose($jfh);
                }
                // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic publish of committed recovery journal.
                if (!$j_ok || !@rename($journal_stage, $journal_path)) {
                    wp_delete_file($journal_stage);
                    wp_delete_file($prior_live_backup);
                    wp_delete_file($staging_path);
                    return ['success' => false, 'message' => __('Unable to commit the overwrite recovery journal.', 'webcare-pro-security')];
                }
            }

            // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename
            if (@rename($staging_path, $dest_path)) {
                $committed = true;
            }
        }

        if (!$committed) {
            wp_delete_file($staging_path);
            if (!empty($prior_live_backup) && file_exists($prior_live_backup)) {
                wp_delete_file($prior_live_backup);
                wp_delete_file($journal_path);
            }
            return [
                'success' => false,
                'message' => __('Failed to commit restored file into destination path. Check filesystem permissions.', 'webcare-pro-security'),
            ];
        }

        if (!RestoreReview::matches($dest_path, $expected_hash, $size)) {
            return ['success' => false, 'message' => __('Verification incomplete. Check the destination and private copy before taking further action.', 'webcare-pro-security')];
        }

        \WebCareProScanner\Vault\SqliteVault::updateQuarantine($quarantine_id, [
            'status' => 'restored',
            'restored_at' => current_time('mysql'),
            'restored_at_gmt' => gmdate('Y-m-d H:i:s'),
        ]);
        $observed = \WebCareProScanner\Vault\SqliteVault::getQuarantine($quarantine_id);
        $observed_status = $observed['status'] ?? null;
        if (!in_array($observed_status, ['restored', 'quarantined'], true)
            || ($observed['original_path'] ?? '') !== $dest_path || ($observed['sha256'] ?? '') !== $expected_hash) {
            return ['success' => false, 'message' => __('Verification incomplete. Check the vault record and destination. The private copy has been preserved.', 'webcare-pro-security')];
        }
        if ($observed_status === 'quarantined') {
            // Roll back restored file without destroying a pre-existing overwritten live file (R1)
            $rollback_ok = true;
            if ($prior_live_backup !== null) {
                $rollback_ok = $this->rollback_interrupted_overwrite($journal_path, $dest_path, $quarantine_id);
            } elseif (RestoreReview::matches($dest_path, $expected_hash, $size)) {
                wp_delete_file($dest_path);
                clearstatcache(true, $dest_path);
                $rollback_ok = !file_exists($dest_path) && !is_link($dest_path);
            } else {
                $rollback_ok = false;
            }

            if (!$rollback_ok) {
                return [
                    'success'       => false,
                    'rollback_ok'   => false,
                    'message' => __('Verification incomplete. Check the destination before recovery. The private copy has been preserved.', 'webcare-pro-security'),
                ];
            }

            return [
                'success'     => false,
                'rollback_ok' => true,
                'message'     => __('Database update failed during restore. Previous destination state restored and quarantine vault preserved.', 'webcare-pro-security'),
            ];
        }

        if (!ReinfectionWatchdog::acknowledge_restore($dest_path, $expected_hash)) {
            return ['success' => false, 'message' => __('The file was restored but its monitoring state is unconfirmed. Check the file watch before removing the private copy.', 'webcare-pro-security')];
        }
        if ($prior_live_backup !== null && !$this->finish_committed_overwrite($record, $journal_path)) {
            return ['success' => false, 'message' => __('The restore committed. Retry to finish recovery-file cleanup.', 'webcare-pro-security')];
        }
        if ($prior_live_backup === null) {
            $this->reopen_restored_issues($record);
        }
        if (is_file($source_path) && !$this->remove_private_file($source_path)) {
            return ['success' => false, 'message' => __('The file was restored but the private copy could not be removed. Review the vault.', 'webcare-pro-security')];
        }

        if (class_exists('\\WebCareProScanner\\Notifications\\NotificationDispatcher')) {
            \WebCareProScanner\Notifications\NotificationDispatcher::trigger('vault_quarantine_restored', [
                'severity' => 'warning',
                'message'  => sprintf(
                    /* translators: %s: file path */
                    __('A file in security quarantine was restored back to the active filesystem: "%s".', 'webcare-pro-security'),
                    $dest_path
                ),
                'details'  => [
                    'original_path' => $dest_path,
                    'restored_by'   => wp_get_current_user()->user_login ?: 'admin',
                    'quarantine_id' => $quarantine_id,
                ],
            ]);
        }

        return [
            'success' => true,
            'id' => $quarantine_id,
            'verification' => 'verified',
            'checked_at' => gmdate('c'),
            'sha256' => $expected_hash,
            'message' => __('File fingerprint and vault record verified. Check the affected page separately.', 'webcare-pro-security'),
        ];
    }

    private function read_overwrite_journal(string $journal_path): ?array {
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- A bounded private transaction record.
        $raw = @file_get_contents($journal_path, false, null, 0, 4096);
        $journal = is_string($raw) ? json_decode($raw, true) : null;
        if (!is_array($journal) || !is_int($journal['id'] ?? null)
            || !preg_match('/^\.webcare-prior-live-[a-f0-9]{16}\.tmp$/D', (string) ($journal['backup'] ?? ''))
            || !preg_match('/^[a-f0-9]{64}$/D', (string) ($journal['before'] ?? ''))
            || !preg_match('/^[a-f0-9]{64}$/D', (string) ($journal['after'] ?? ''))) {
            return null;
        }
        return $journal;
    }

    private function finish_committed_overwrite(array $record, string $journal_path): bool {
        $journal = $this->read_overwrite_journal($journal_path);
        $destination = $record['original_path'];
        if ($journal === null || $journal['id'] !== (int) $record['id'] || is_link($destination)
            || @hash_file('sha256', $destination) !== $journal['after']) {
            return false;
        }
        $filename = (string) $record['quarantine_filename'];
        if ($filename === '' || basename($filename) !== $filename || str_contains($filename, '\\')) {
            return false;
        }
        $backup = dirname($journal_path) . '/' . $journal['backup'];
        $vault_file = $this->quarantine_dir . '/' . $filename;
        if (is_link($backup) || is_link($vault_file)
            || (is_file($backup) && @hash_file('sha256', $backup) !== $journal['before'])) {
            return false;
        }

        $this->reopen_restored_issues($record);
        foreach ([$vault_file, $backup, $journal_path] as $file) {
            if (is_file($file) && !$this->remove_private_file($file)) {
                return false;
            }
        }
        return true;
    }

    private function reopen_restored_issues(array $record): void {
        if (!empty($record['issue_id'])) {
            \WebCareProScanner\Vault\SqliteVault::updateFinding((int) $record['issue_id'], ['status' => 'open']);
        }
        if (!empty($record['original_path'])) {
            \WebCareProScanner\Vault\SqliteVault::updateFindingsWhere(['file_path' => (string) $record['original_path']], ['status' => 'open']);
        }
    }

    private function rollback_interrupted_overwrite(string $journal_path, string $destination, int $quarantine_id): bool {
        $journal = $this->read_overwrite_journal($journal_path);
        if ($journal === null || $journal['id'] !== $quarantine_id || is_link($destination)) {
            return false;
        }

        $backup = dirname($journal_path) . '/' . $journal['backup'];
        $live_hash = @hash_file('sha256', $destination);
        if ($live_hash !== $journal['before']) {
            if ($live_hash !== $journal['after'] || is_link($backup) || @hash_file('sha256', $backup) !== $journal['before']) {
                return false;
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Replace the matching restored bytes atomically.
            if (!@rename($backup, $destination)) {
                return false;
            }
        }
        if (is_file($backup)) {
            wp_delete_file($backup);
        }
        wp_delete_file($journal_path);
        return !is_file($journal_path);
    }

    /**
     * Retrieve all quarantine records with automatic deduplication per file path.
     * Prunes obsolete duplicate history rows so each file path has one authoritative record.
     *
     * @return array
     */
    public function list_records() {
        $results = \WebCareProScanner\Vault\SqliteVault::listQuarantine();

        $seen = [];
        $unique_records = [];

        foreach ($results as $r) {
            $path = $r['original_path'];
            if (!isset($seen[$path])) {
                $seen[$path] = true;
                $unique_records[] = $r;
            }
        }

        foreach ($unique_records as &$ur) {
            if (!empty($ur['quarantined_at_gmt'])) {
                $ur['quarantined_at_gmt'] = gmdate('Y-m-d\TH:i:s\Z', strtotime($ur['quarantined_at_gmt']));
            } elseif (!empty($ur['quarantined_at'])) {
                $ur['quarantined_at_gmt'] = get_gmt_from_date($ur['quarantined_at'], 'Y-m-d\TH:i:s\Z');
            }
            if (!empty($ur['restored_at_gmt'])) {
                $ur['restored_at_gmt'] = gmdate('Y-m-d\TH:i:s\Z', strtotime($ur['restored_at_gmt']));
            } elseif (!empty($ur['restored_at'])) {
                $ur['restored_at_gmt'] = get_gmt_from_date($ur['restored_at'], 'Y-m-d\TH:i:s\Z');
            }
        }
        unset($ur);

        return $unique_records;
    }

    /**
     * Static alias for list_records()
     *
     * @return array
     */
    public static function get_all(): array {
        $instance = new self();
        return $instance->list_records();
    }

    /** Limit removal to the restored history entries the owner just reviewed. */
    public function clear_restored_records(array $ids): array {
        $count = 0;
        foreach ($ids as $id) {
            $result = $this->delete_record($id, 'restored');
            if (!$result['success']) {
                return ['success' => false, 'removed' => $count, 'message' => __('History removal stopped. Refresh the records to check which entries remain.', 'webcare-pro-security')];
            }
            ++$count;
        }
        return ['success' => true, 'removed' => $count, 'message' => __('Restored history entries removed. Live files are unchanged.', 'webcare-pro-security')];
    }

    public function delete_record(int $quarantine_id, ?string $status = null, ?string $digest = null): array {
        return $this->with_record_lock($quarantine_id, function (array $record, string $journal_path) use ($status, $digest): array {
            if (is_file($journal_path) || ($status !== null && $record['status'] !== $status)
                || ($digest !== null && $record['sha256'] !== $digest)) {
                return ['success' => false, 'message' => __('The record changed or needs recovery. Refresh the list before removing anything.', 'webcare-pro-security')];
            }
            return $this->remove_locked_record($record);
        });
    }

    private function remove_locked_record(array $record): array {
        $quarantine_id = (int) $record['id'];
        $was_restored = ($record['status'] === 'restored');
        $cand = $this->resolve_quarantine_file((string) ($record['quarantine_filename'] ?? ''));
        if ($cand === null || ($was_restored && file_exists($cand))) {
            return ['success' => false, 'message' => __('Review the private copy before removing this record.', 'webcare-pro-security')];
        }
        if (!$was_restored && is_file($cand)) {
            wp_delete_file($cand);
        }
        if (file_exists($cand) || !\WebCareProScanner\Vault\SqliteVault::deleteQuarantine($quarantine_id)
            || \WebCareProScanner\Vault\SqliteVault::getQuarantine($quarantine_id) !== null) {
            return ['success' => false, 'message' => __('Removal could not be verified. Refresh the vault before trying again.', 'webcare-pro-security')];
        }

        // Removing a private copy cannot establish that the live site was repaired.
        if (!$was_restored) {

            if (class_exists('\\WebCareProScanner\\Notifications\\NotificationDispatcher')) {
                \WebCareProScanner\Notifications\NotificationDispatcher::trigger('vault_quarantine_deleted', [
                    'severity' => 'info',
                    /* translators: %s: file path */
                    'message'  => sprintf(__('Quarantined file was permanently purged from vault storage: "%s".', 'webcare-pro-security'), $record['original_path'] ?? 'unknown'),
                    'details'  => [
                        'file_path'     => $record['original_path'] ?? 'unknown',
                        'purged_by'     => wp_get_current_user()->user_login ?: 'admin',
                        'quarantine_id' => $quarantine_id,
                    ],
                ]);
            }

            return ['success' => true, 'message' => __('Quarantine copy and record removed.', 'webcare-pro-security')];
        }

        return ['success' => true, 'message' => __('History entry removed. The restored file is unchanged.', 'webcare-pro-security')];
    }
}
