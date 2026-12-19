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
    public function quarantine_file($file_path, $scan_id = null, $issue_id = null) {
        if (\WebCareProScanner\Firewall\Core\WafVaultManager::require_private_subdir('quarantine') === null) {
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
        $real_root = rtrim(wp_normalize_path(realpath(ABSPATH) ?: ABSPATH), '/') . '/';
        $normalized_real = wp_normalize_path($real_path);

        // Prohibit quarantining genuine core files inside core directories (wp-admin, wp-includes).
        // Unknown, extraneous, or rogue files injected by attackers CAN and should be quarantined.
        $wp_includes_dir = wp_normalize_path(untrailingslashit(ABSPATH . WPINC)) . '/';
        $wp_admin_dir = wp_normalize_path(untrailingslashit(ABSPATH . 'wp-admin')) . '/';
        if (strpos($normalized_real, $wp_includes_dir) === 0 || strpos($normalized_real, $wp_admin_dir) === 0) {
            $provider = new \WebCareProScanner\Integrity\ChecksumProvider();
            $core_checksums = $provider->get_core_checksums();
            $rel_file = ltrim(str_replace($real_root, '', $normalized_real), '/');

            // Fail closed when core checksums cannot be retrieved (never quarantine files in wp-admin/wp-includes unverified)
            if (empty($core_checksums) || !is_array($core_checksums) || isset($core_checksums[$rel_file])) {
                return [
                    'success' => false,
                    'message' => "Action Blocked: '{$rel_file}' is inside WordPress core directories and cannot be quarantined without verified absence from official core checksums. Navigate to Dashboard -> Updates -> Re-install Core or use WP-CLI."
                ];
            }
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

        if (strpos($normalized_real, '/plugins/webcare-pro-security/') !== false) {
            return [
                'success' => false,
                'message' => "Action Blocked: Cannot quarantine security scanner plugin files."
            ];
        }

        $src_stat = @lstat($real_path);
        if (!$src_stat || !is_array($src_stat)) {
            return ['success' => false, 'message' => 'Failed to obtain filesystem stat for target file.'];
        }

        $file_size = (int) ($src_stat['size'] ?? @filesize($real_path));
        $file_perms = substr(sprintf('%o', fileperms($real_path)), -4);
        $sha256 = hash_file('sha256', $real_path) ?: '';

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

        // Lock down permissions on vault file
        global $wp_filesystem;
        if ($wp_filesystem) {
            $wp_filesystem->chmod($dest_path, 0600);
        } else {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($dest_path, 0600);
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

        // TOCTOU Symlink Replacement & Inode Attribute Verification (Q-01):
        // Re-stat target immediately before deletion and verify dev, ino, size, and mtime remain identical.
        clearstatcache(true, $real_path);
        $pre_del_stat = @lstat($real_path);

        if (
            is_link($real_path) || is_link($file_path)
            || !$pre_del_stat || !is_array($pre_del_stat)
            || ($pre_del_stat['dev'] ?? null) !== ($src_stat['dev'] ?? null)
            || ($pre_del_stat['ino'] ?? null) !== ($src_stat['ino'] ?? null)
            || ($pre_del_stat['size'] ?? null) !== ($src_stat['size'] ?? null)
            || ($pre_del_stat['mtime'] ?? null) !== ($src_stat['mtime'] ?? null)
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
                'message'  => sprintf(__('Malicious file "%1$s" was neutralized and quarantined into the encrypted WebCare Vault.', 'webcare-pro-security'), basename($real_path)),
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

    /**
     * Restore a quarantined file back to its original location.
     * Decrypts AES-256-GCM ciphertext safely in memory before writing to disk.
     *
     * @param int $quarantine_id
     * @return array ['success' => bool, 'message' => string]
     */
    /**
     * Restore a quarantined file back to its original location.
     * Decrypts authenticated vault ciphertext safely (Q-02, Q-03) and enforces no-clobber guarantees (Q-04).
     *
     * @param int $quarantine_id
     * @param bool $overwrite Whether to overwrite existing destination files
     * @param bool $allow_legacy_unverified Whether to allow restoring unencrypted legacy files
     * @return array ['success' => bool, 'message' => string, 'conflict' => bool]
     */
    public function restore_file($quarantine_id, bool $overwrite = false, bool $allow_legacy_unverified = false) {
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
        $canonical_parent = realpath(dirname($destination));
        $lock_key = $canonical_parent === false ? $destination : $canonical_parent . '/' . basename($destination);
        $lock_slot = substr(hash('sha256', wp_normalize_path($lock_key)), 0, 2);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Stable advisory lock in the private quarantine vault.
        $lock = @fopen($this->quarantine_dir . '/.restore-lock-' . $lock_slot, 'c');
        if ($lock === false) {
            return ['success' => false, 'message' => __('Unable to lock the quarantine restore.', 'webcare-pro-security')];
        }
        try {
            if (!flock($lock, LOCK_EX | LOCK_NB)) {
                return ['success' => false, 'message' => __('Another restore is in progress. Try again shortly.', 'webcare-pro-security')];
            }
            $record = \WebCareProScanner\Vault\SqliteVault::getQuarantine((int) $quarantine_id);
            if (!$record) {
                return ['success' => false, 'message' => 'Quarantine record not found or already restored.'];
            }
            $journal_path = $this->quarantine_dir . '/.restore-' . hash('sha256', wp_normalize_path($lock_key)) . '.json';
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
            return $this->restore_locked_record($record, (int) $quarantine_id, $overwrite, $allow_legacy_unverified, $journal_path);
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing the handle releases the advisory lock.
            fclose($lock);
        }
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

    private function restore_locked_record(array $record, int $quarantine_id, bool $overwrite, bool $allow_legacy_unverified, string $journal_path): array {
        $source_path = $this->resolve_quarantine_file((string) ($record['quarantine_filename'] ?? ''));
        if ($source_path === null || !file_exists($source_path)) {
            return ['success' => false, 'message' => 'Quarantined backup file is missing from archive storage.'];
        }

        $dest_path = $record['original_path'];

        if (is_file($journal_path) && !$this->rollback_interrupted_overwrite($journal_path, $dest_path, $quarantine_id)) {
            return ['success' => false, 'message' => __('An interrupted overwrite needs manual recovery. The recovery files have been preserved.', 'webcare-pro-security')];
        }

        // Enforce No-Clobber (Q-04): If file already exists at destination and not $overwrite, refuse to overwrite
        if ((file_exists($dest_path) || is_link($dest_path)) && !$overwrite) {
            return [
                'success'  => false,
                'conflict' => true,
                'message'  => __('Restore aborted: A file already exists at the destination path.', 'webcare-pro-security'),
            ];
        }

        // Security check: Destination must reside within ABSPATH boundary and be safe to write
        if (!\WebCareProScanner\Filesystem\PathValidator::is_safe_write_target($dest_path, ABSPATH)) {
            return ['success' => false, 'message' => 'Security violation: Restore destination resides outside ABSPATH.'];
        }
        $real_root = rtrim(wp_normalize_path(realpath(ABSPATH) ?: ABSPATH), '/') . '/';
        $normalized_dest = wp_normalize_path($dest_path);

        // Prohibit overwriting official WordPress core files inside wp-admin / wp-includes,
        // while allowing restoration of false-positive custom/unknown files that are not part of core checksums (WCP-10).
        $wp_includes_dir = wp_normalize_path(untrailingslashit(ABSPATH . WPINC)) . '/';
        $wp_admin_dir    = wp_normalize_path(untrailingslashit(ABSPATH . 'wp-admin')) . '/';
        if (strpos($normalized_dest, $wp_includes_dir) === 0 || strpos($normalized_dest, $wp_admin_dir) === 0) {
            $provider       = new \WebCareProScanner\Integrity\ChecksumProvider();
            $core_checksums = $provider->get_core_checksums();
            $rel_file       = ltrim(str_replace($real_root, '', $normalized_dest), '/');
            if ((!empty($core_checksums) && isset($core_checksums[$rel_file])) || file_exists($dest_path)) {
                return [
                    'success' => false,
                    'message' => 'Action Blocked: Cannot overwrite an existing or official WordPress core file in wp-admin/wp-includes.',
                ];
            }
        }

        // Ensure destination directory exists
        $dest_dir = dirname($dest_path);
        if (!is_dir($dest_dir)) {
            wp_mkdir_p($dest_dir);
        }

        $expected_hash = (string) ($record['sha256'] ?? $record['file_hash'] ?? '');
        $raw_perms     = $record['file_permissions'] ?? $record['file_perms'] ?? '';
        $perms         = !empty($raw_perms) ? (octdec((string) $raw_perms) & 0755) : 0644;
        if ($perms === 0) {
            $perms = 0644;
        }

        // Hash verification check: Require valid 64-character SHA-256 hex unless legacy unverified is explicitly allowed
        if (!$allow_legacy_unverified && !preg_match('/^[a-f0-9]{64}$/i', $expected_hash)) {
            return [
                'success' => false,
                'message' => 'Integrity verification failed: Missing or invalid SHA-256 fingerprint in quarantine record.',
            ];
        }

        // Decrypt authenticated vault archive to an isolated staging file in the target directory (Finding 2.1)
        $staging_path = $dest_path . '.webcare_rst_stage_' . bin2hex(random_bytes(6));
        $dec_res = \WebCareProScanner\Security\SecretVault::decrypt_vault_to_file(
            $source_path,
            $staging_path,
            null,
            $allow_legacy_unverified
        );

        if (empty($dec_res['success'])) {
            if (file_exists($staging_path)) {
                wp_delete_file($staging_path);
            }
            return [
                'success' => false,
                'message' => 'Cryptographic decryption failed: ' . ($dec_res['error'] ?? 'Corrupted or unauthenticated vault archive.'),
            ];
        }

        // Verify restored file hash against recorded SHA-256 on STAGING file BEFORE touching target destination (Finding 2.1)
        if ($expected_hash !== '') {
            $restored_hash = @hash_file('sha256', $staging_path);
            if ($restored_hash === false || !hash_equals($expected_hash, $restored_hash)) {
                wp_delete_file($staging_path);
                return [
                    'success' => false,
                    'message' => 'Integrity check failed: Restored file SHA-256 does not match quarantine record.',
                ];
            }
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
                $prior_live_backup = $dest_dir . '/.webcare-prior-live-' . bin2hex(random_bytes(8)) . '.tmp';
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
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
                @chmod($prior_live_backup, 0600);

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

        // Restore file permissions
        global $wp_filesystem;
        if ($wp_filesystem && method_exists($wp_filesystem, 'chmod')) {
            $wp_filesystem->chmod($dest_path, $perms);
        } else {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($dest_path, $perms);
        }

        // Update vault record FIRST to preserve recoverability until state commits (Finding 1.3 / R1)
        $db_updated = \WebCareProScanner\Vault\SqliteVault::updateQuarantine($quarantine_id, [
            'status'          => 'restored',
            'restored_at'     => current_time('mysql'),
            'restored_at_gmt' => gmdate('Y-m-d H:i:s'),
        ]);

        if (!$db_updated) {
            $observed        = \WebCareProScanner\Vault\SqliteVault::getQuarantine($quarantine_id);
            $observed_status = is_array($observed) ? ($observed['status'] ?? null) : null;
            if ($observed_status !== 'restored' && $observed_status !== 'quarantined') {
                return ['success' => false, 'message' => __('The vault result is uncertain. Retry the restore to reconcile it.', 'webcare-pro-security')];
            }
        } else {
            $observed_status = 'restored';
        }

        if ($observed_status === 'quarantined') {
            // Roll back restored file without destroying a pre-existing overwritten live file (R1)
            $rollback_ok = true;
            if ($prior_live_backup !== null) {
                $rollback_ok = $this->rollback_interrupted_overwrite($journal_path, $dest_path, $quarantine_id);
            } else {
                wp_delete_file($dest_path);
            }

            if (!$rollback_ok) {
                return [
                    'success'       => false,
                    'rollback_ok'   => false,
                    'recovery_path' => $prior_live_backup,
                    'message'       => __('Database update failed during restore and automatic rollback could not overwrite the destination. Both the quarantine vault and the prior live file backup have been preserved.', 'webcare-pro-security'),
                ];
            }

            return [
                'success'     => false,
                'rollback_ok' => true,
                'message'     => __('Database update failed during restore. Previous destination state restored and quarantine vault preserved.', 'webcare-pro-security'),
            ];
        }

        if ($prior_live_backup !== null && !$this->finish_committed_overwrite($record, $journal_path)) {
            return ['success' => false, 'message' => __('The restore committed. Retry to finish recovery-file cleanup.', 'webcare-pro-security')];
        }
        if ($prior_live_backup === null) {
            $this->reopen_restored_issues($record);
        }
        if (is_file($source_path)) {
            wp_delete_file($source_path);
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

        return ['success' => true, 'message' => 'File successfully restored to original location.'];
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
        $backup = dirname($destination) . '/' . $journal['backup'];
        $vault_file = $this->quarantine_dir . '/' . $filename;
        if (is_link($backup) || is_link($vault_file)
            || (is_file($backup) && @hash_file('sha256', $backup) !== $journal['before'])) {
            return false;
        }

        $this->reopen_restored_issues($record);
        foreach ([$vault_file, $backup, $journal_path] as $file) {
            if (is_file($file)) {
                wp_delete_file($file);
                if (is_file($file)) {
                    return false;
                }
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

        $backup = dirname($destination) . '/' . $journal['backup'];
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
        if (!is_array($results)) {
            return [];
        }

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

    /**
     * Clear all restored records from the quarantine history.
     * Restored files on the live website remain completely untouched.
     *
     * @return array
     */
    public function clear_restored_records() {
        $restored = \WebCareProScanner\Vault\SqliteVault::listQuarantine('restored');
        if (!empty($restored)) {
            foreach ($restored as $r) {
                $cand = $this->resolve_quarantine_file((string) ($r['quarantine_filename'] ?? ''));
                if ($cand !== null && file_exists($cand)) {
                    wp_delete_file($cand);
                }
            }
            \WebCareProScanner\Vault\SqliteVault::deleteQuarantineWhere('restored');
            return [
                'success' => true,
                'message' => sprintf(
                    /* translators: %d: count of cleared log entries */
                    __('Cleared %d restored history log entries. (Live website files remain untouched).', 'webcare-pro-security'),
                    count($restored)
                )
            ];
        }
        return [
            'success' => true,
            'message' => __('No restored records to clear.', 'webcare-pro-security')
        ];
    }

    /**
     * Delete a quarantine record.
     * For quarantined threats: Permanently purges isolated file from vault storage and marks issue repaired.
     * For restored files: Removes log record from history without touching live site file.
     *
     * @param int $quarantine_id
     * @return array
     */
    public function delete_record($quarantine_id) {
        $record = \WebCareProScanner\Vault\SqliteVault::getQuarantine((int) $quarantine_id);
        if (!$record) {
            return ['success' => false, 'message' => 'Quarantine record not found.'];
        }

        $was_restored = ($record['status'] === 'restored');

        $cand = $this->resolve_quarantine_file((string) ($record['quarantine_filename'] ?? ''));
        if ($cand !== null && file_exists($cand)) {
            wp_delete_file($cand);
        }

        \WebCareProScanner\Vault\SqliteVault::deleteQuarantine((int) $quarantine_id);

        // When permanently deleting an active quarantined threat, mark matching scan issues as repaired
        if (!$was_restored) {
            if (!empty($record['issue_id'])) {
                \WebCareProScanner\Vault\SqliteVault::updateFinding((int) $record['issue_id'], ['status' => 'repaired']);
            }
            if (!empty($record['original_path'])) {
                \WebCareProScanner\Vault\SqliteVault::updateFindingsWhere(['file_path' => (string) $record['original_path']], ['status' => 'repaired']);
            }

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

            return ['success' => true, 'message' => 'Quarantined threat permanently purged from vault storage.'];
        }

        return ['success' => true, 'message' => 'Restored log entry removed from vault history. (Live website file remains untouched).'];
    }
}
