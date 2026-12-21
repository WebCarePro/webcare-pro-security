<?php
declare(strict_types=1);
namespace WebCareProScanner\Remediation;

use WebCareProScanner\Filesystem\PathValidator;
use WebCareProScanner\Security\PrivateSnapshot;
use WebCareProScanner\Security\RotationInventory;
use WebCareProScanner\Security\SecretVault;

if (!defined('ABSPATH')) {
    exit;
}

/** Keeps encrypted recovery records for explicitly selected repairs. */
class TransactionalRemediation {

    /** @var array<string,resource> Each repair owns its writer lock until commit, cancellation or worker exit. */
    private static array $writers = [];

    private static function release_writer(string $id): void {
        if (isset(self::$writers[$id])) {
            @flock(self::$writers[$id], LOCK_UN);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Release the private coordination handle.
            fclose(self::$writers[$id]);
            unset(self::$writers[$id]);
        }
    }

    /** Use only when this worker knows it never mutated a target. */
    public static function cancel_pending(string $id): bool {
        if (!isset(self::$writers[$id])) {
            return false;
        }
        try {
            $dir = self::get_transactions_dir() . '/' . $id;
            $record = PrivateSnapshot::read($dir . '/manifest.json');
            if (($record['status'] ?? '') !== 'in_progress') {
                return false;
            }
            $record['status'] = 'cancelled';
            return self::write_manifest_atomically($dir, $record);
        } finally {
            self::release_writer($id);
        }
    }

    /**
     * Get root directory for transaction manifests and snapshots.
     *
     * @return string
     */
    public static function get_transactions_dir(): string {
        $private_dir = class_exists(\WebCareProScanner\Firewall\Core\WafVaultManager::class)
            ? \WebCareProScanner\Firewall\Core\WafVaultManager::require_private_subdir('transactions')
            : null;
        if (is_string($private_dir) && $private_dir !== '') {
            return wp_normalize_path($private_dir);
        }

        throw new \RuntimeException(esc_html__('Private transaction storage is unavailable. Check vault isolation.', 'webcare-pro-security'));
    }

    /**
     * Validate transaction ID format to prevent path traversal
     */
    public static function sanitize_tx_id(string $tx_id): string {
        return preg_match('/^tx_[0-9]{8}_[0-9]{6}_[a-zA-Z0-9]+$/D', $tx_id) ? $tx_id : '';
    }

    /**
     * Atomically write transaction manifest with byte verification, durable flush, and rename (Finding 1.4).
     *
     * @param string $tx_dir
     * @param array $manifest
     * @return bool
     */
    public static function write_manifest_atomically(string $tx_dir, array $manifest): bool {
        return self::sanitize_tx_id(basename($tx_dir)) !== ''
            && $tx_dir === self::get_transactions_dir() . '/' . basename($tx_dir)
            && PrivateSnapshot::write($tx_dir . '/manifest.json', $manifest);
    }

    /**
     * Start a new atomic remediation transaction.
     *
     * @param string $title
     * @param string $reason
     * @param array $context
     * @return string Transaction ID
     */
    public static function start_transaction(string $title, string $reason = '', array $context = []): string {
        $base_dir = self::get_transactions_dir();
        $tx_id = 'tx_' . gmdate('Ymd_His') . '_' . bin2hex(random_bytes(4));
        $tx_dir = $base_dir . '/' . $tx_id;

        if (file_exists($tx_dir) || is_link($tx_dir) || !wp_mkdir_p($tx_dir . '/files')) {
            throw new \RuntimeException(esc_html__('Unable to prepare private repair storage.', 'webcare-pro-security'));
        }
        foreach ([$tx_dir, $tx_dir . '/files'] as $dir) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Restrict the newly created, private repair directory.
            if (!@chmod($dir, 0750) || !RotationInventory::private_path($dir, true)) {
                throw new \RuntimeException(esc_html__('Cannot secure private repair storage.', 'webcare-pro-security'));
            }
        }

        $user = wp_get_current_user();
        $author = $user->exists() ? $user->user_login : 'admin';

        $manifest = [
            'tx_id'       => $tx_id,
            'title'       => sanitize_text_field($title),
            'reason'      => sanitize_textarea_field($reason),
            'status'      => 'in_progress',
            'created_at'  => current_time('mysql'),
            'timestamp'   => time(),
            'created_by'  => $author,
            'context'     => $context,
            'items'       => [],
        ];

        $lock = $tx_dir . '/manifest.lock';
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Exclusive creation avoids following an existing path.
        $handle = @fopen($lock, 'x+b');
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Private lock for this repair and subsequent rollbacks.
        if (!$handle || !@chmod($lock, 0600) || !@flock($handle, LOCK_EX | LOCK_NB)) {
            if ($handle) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- No lock acquired.
                fclose($handle);
            }
            throw new \RuntimeException(esc_html__('Could not reserve the recovery record.', 'webcare-pro-security'));
        }
        self::$writers[$tx_id] = $handle;
        if (!self::write_manifest_atomically($tx_dir, $manifest)) {
            self::release_writer($tx_id);
            throw new \RuntimeException(esc_html__('Could not save and reopen the repair record. No repair was started.', 'webcare-pro-security'));
        }

        return $tx_id;
    }

    /**
     * Record a pre-remediation file snapshot in the transaction vault.
     *
     * @param string $tx_id
     * @param string $file_path
     * @param string $action_type 'quarantine' | 'delete' | 'repair' | 'permission_fix'
     * @param int|null $issue_id
     * @return bool
     */
    public static function record_file_snapshot(string $tx_id, string $file_path, string $action_type = 'quarantine', ?int $issue_id = null): bool {
        $tx_id = self::sanitize_tx_id($tx_id);
        if (!isset(self::$writers[$tx_id])) {
            return false;
        }

        $tx_dir = self::get_transactions_dir() . '/' . $tx_id;
        $manifest_file = $tx_dir . '/manifest.json';

        if (!file_exists($manifest_file)) {
            return false;
        }

        $manifest = PrivateSnapshot::read($manifest_file);
        if (($manifest['status'] ?? '') !== 'in_progress') {
            return false;
        }

        $clean_path = wp_normalize_path($file_path);
        if (str_contains($clean_path, "\0") || preg_match('~(^|/)\.\.?(/|$)~', $clean_path)) {
            return false;
        }
        $candidate = str_starts_with($clean_path, '/') ? $clean_path : ABSPATH . $clean_path;

        if ($candidate === '' || is_link($candidate)) {
            return false;
        }

        $real_path = realpath($candidate);
        if ($real_path === false || !is_file($real_path)) {
            return false;
        }

        $full_path = wp_normalize_path($real_path);
        if (!\WebCareProScanner\Filesystem\PathValidator::is_inside_root($full_path, ABSPATH, false)) {
            return false;
        }

        $protected_basenames = ['wp-config.php', '.htaccess', '.user.ini', 'php.ini', '.env'];
        if (in_array(strtolower(basename($full_path)), $protected_basenames, true)) {
            return false;
        }

        $backup_key  = 'f_' . count($manifest['items']) . '_' . md5($full_path) . '.wcpvault';
        $backup_path = $tx_dir . '/files/' . $backup_key;

        if (is_link($backup_path) || file_exists($backup_path) || !RotationInventory::private_path(dirname($backup_path), true)) {
            return false;
        }
        $v_res = SecretVault::encrypt_file_to_vault($full_path, $backup_path);
        if (empty($v_res['success']) || empty($v_res['dir_synced']) || !RotationInventory::private_path($backup_path)
            || hash_file('sha256', $full_path) !== $v_res['sha256']) {
            return false;
        }

        $rel_path = ltrim(str_replace(wp_normalize_path(ABSPATH), '', $full_path), '/');

        $manifest['items'][] = [
            'type'            => 'file',
            'action'          => $action_type,
            'target_path'     => $rel_path,
            'original_abs'    => $full_path,
            'backup_filename' => $backup_key,
            'original_hash'   => $v_res['sha256'],
            'original_perms'  => substr(sprintf('%o', fileperms($full_path)), -4),
            'original_mtime'  => @filemtime($full_path) ?: time(),
            'issue_id'        => $issue_id,
            'timestamp'       => time(),
        ];

        if (!self::write_manifest_atomically($tx_dir, $manifest)) {
            wp_delete_file($backup_path);
            return false;
        }
        return true;
    }

    /** Save the small set of author references in the same encrypted, verified manifest. */
    public static function record_author_batch(string $id, array $items): bool {
        if (!isset(self::$writers[$id]) || !$items || count($items) > 25 || !array_is_list($items)) {
            return false;
        }
        $dir = self::get_transactions_dir() . '/' . $id;
        $record = PrivateSnapshot::read($dir . '/manifest.json');
        if (($record['status'] ?? '') !== 'in_progress' || $record['items'] !== []) {
            return false;
        }
        foreach ($items as $item) {
            if (($item['type'] ?? '') !== 'author' || empty($item['post_id'])) {
                return false;
            }
        }
        $record['items'] = $items;
        return self::write_manifest_atomically($dir, $record);
    }

    public static function undo_interrupted(string $id): array {
        if (!isset(self::$writers[$id])) {
            return self::unavailable();
        }
        self::release_writer($id);
        return self::rollback_transaction($id);
    }

    /** Link a verified, private database snapshot without duplicating the original row in the manifest. */
    public static function record_db_snapshot(string $tx_id, string $backup_id): bool {
        if (!isset(self::$writers[$tx_id]) || !preg_match('/^db_[a-f0-9]{32}$/D', $backup_id)) {
            return false;
        }
        $tx_dir = self::get_transactions_dir() . '/' . $tx_id;
        $manifest = PrivateSnapshot::read($tx_dir . '/manifest.json');
        $backup = PrivateSnapshot::read(dirname($tx_dir, 2) . '/remediation-backups/' . $backup_id . '.json');
        if (($manifest['status'] ?? '') !== 'in_progress' || !$backup) {
            return false;
        }
        $manifest['items'][] = ['type' => 'database', 'backup_id' => $backup_id, 'timestamp' => time()];
        return self::write_manifest_atomically($tx_dir, $manifest);
    }

    /**
     * Record a pre-remediation user account snapshot in the transaction vault.
     *
     * @param string $tx_id
     * @param int $user_id
     * @param string $backup_filename
     * @param string $action_type 'delete' | 'demote'
     * @return bool
     */
    public static function record_user_snapshot(string $tx_id, int $user_id, string $backup_filename, string $action_type = 'delete'): bool {
        $tx_id = self::sanitize_tx_id($tx_id);
        if (!isset(self::$writers[$tx_id])) {
            return false;
        }

        $tx_dir = self::get_transactions_dir() . '/' . $tx_id;
        $manifest_file = $tx_dir . '/manifest.json';

        if (!file_exists($manifest_file)) {
            return false;
        }

        $manifest = PrivateSnapshot::read($manifest_file);
        $backup = basename($backup_filename) === $backup_filename
            ? PrivateSnapshot::read(dirname($tx_dir, 2) . '/remediation-backups/' . $backup_filename) : null;
        if (($manifest['status'] ?? '') !== 'in_progress' || ($backup['user_id'] ?? null) !== $user_id) {
            return false;
        }

        $manifest['items'][] = [
            'type'            => 'user',
            'action_type'     => $action_type,
            'user_id'         => $user_id,
            'backup_filename' => $backup_filename,
            'target_path'     => "wp_users:user_id_{$user_id}",
            'timestamp'       => time(),
        ];

        return self::write_manifest_atomically($tx_dir, $manifest);
    }

    /**
     * Commit and finalize transaction after all steps have succeeded.
     *
     * @param string $tx_id
     * @return array
     */
    public static function commit_transaction(string $tx_id): array {
        if (!isset(self::$writers[$tx_id])) {
            return self::unavailable();
        }
        try {
            return self::complete($tx_id);
        } finally {
            self::release_writer($tx_id);
        }
    }

    private static function complete(string $tx_id): array {

        $tx_dir = self::get_transactions_dir() . '/' . $tx_id;
        $manifest_file = $tx_dir . '/manifest.json';

        if (!file_exists($manifest_file)) {
            return ['success' => false, 'message' => 'Transaction not found.'];
        }

        $manifest = PrivateSnapshot::read($manifest_file);
        if (($manifest['status'] ?? '') !== 'in_progress') {
            return ['success' => false, 'message' => 'Invalid transaction manifest.'];
        }

        $manifest['status'] = 'completed';
        $manifest['committed_at'] = current_time('mysql');
        $manifest['total_items'] = count($manifest['items']);

        if (!self::write_manifest_atomically($tx_dir, $manifest)) {
            return ['success' => false, 'message' => __('Check the saved copies. The repair record could not be confirmed.', 'webcare-pro-security')];
        }

        // Post-Fix Store & Checkout Pulse Check
        $pulse = class_exists('\\WebCareProScanner\\System\\PulseHealthCheck')
            ? \WebCareProScanner\System\PulseHealthCheck::check_store_pulse()
            : ['all_passed' => true, 'summary' => ''];

        // If any critical endpoint failed, automatically trigger safety rollback
        if (!$pulse['all_passed']) {
            self::release_writer($tx_id);
            $undo = self::rollback_transaction($tx_id);
            return [
                'success'        => false,
                'rollback'       => !empty($undo['success']),
                'tx_id'          => $tx_id,
                'items_count'    => $manifest['total_items'],
                'pulse'          => $pulse,
                'message'        => !empty($undo['success'])
                    ? __('The health check failed. The saved changes were undone. Check the site before retrying.', 'webcare-pro-security')
                    : __('The health check failed and rollback is incomplete. Review the saved recovery copies.', 'webcare-pro-security'),
            ];
        }

        return [
            'success'     => true,
            'tx_id'       => $tx_id,
            'items_count' => $manifest['total_items'],
            'pulse'       => $pulse,
            /* translators: 1: transaction ID, 2: number of items */
            'message'     => sprintf(__('Remediation transaction %1$s committed with %2$d items snapshotted.', 'webcare-pro-security'), $tx_id, $manifest['total_items']),
        ];
    }

    /**
     * 1-Click Rollback: Atomically restore all files, database states, and issues from a transaction.
     *
     * @param string $tx_id
     * @return array
     */
    public static function rollback_transaction(string $tx_id, ?string $revision = null): array {
        $tx_id = self::sanitize_tx_id($tx_id);
        if (empty($tx_id)) {
            return ['success' => false, 'message' => __('Invalid transaction ID.', 'webcare-pro-security')];
        }

        $tx_dir = self::get_transactions_dir() . '/' . $tx_id;
        $manifest_file = $tx_dir . '/manifest.json';
        $lock_file = $tx_dir . '/manifest.lock';

        if (!file_exists($manifest_file)) {
            return ['success' => false, 'message' => __('Transaction manifest not found.', 'webcare-pro-security')];
        }

        if (is_multisite() || !current_user_can('manage_options') || is_link($lock_file)
            || !RotationInventory::private_path($tx_dir, true)) {
            return self::unavailable();
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Use a stable lock inode throughout rollback.
        $lock_fp = @fopen($lock_file, 'c+');
        if (!$lock_fp) {
            return ['success' => false, 'message' => __('Cannot acquire transaction lock handle.', 'webcare-pro-security')];
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Only the vault owner may coordinate this job.
        if (!@chmod($lock_file, 0600) || !@flock($lock_fp, LOCK_EX | LOCK_NB)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            fclose($lock_fp);
            return ['success' => false, 'message' => __('Cannot acquire transaction lock.', 'webcare-pro-security')];
        }

        try {
            $manifest = PrivateSnapshot::read($manifest_file);
            if (!$manifest || ($revision !== null && !hash_equals(self::revision($manifest), $revision))) {
                return self::unavailable();
            }

            if (!in_array($manifest['status'] ?? '', ['in_progress', 'completed', 'rollback_applying', 'rollback_partial_failure'], true)) {
                return self::unavailable();
            }

            // An exclusive lock permits a retry after a lost worker. Each item verifies its live state.
            $manifest['status'] = 'rollback_applying';
            if (!self::write_manifest_atomically($tx_dir, $manifest)) {
                return ['success' => false, 'message' => __('Failed to persist transaction rollback status.', 'webcare-pro-security')];
            }

            $restored_files = 0;
            $restored_db    = 0;
            $restored_users = 0;
            $errors         = [];

            // Reverse through items so latest changes roll back first
            $items = array_reverse($manifest['items'] ?? []);

            foreach ($items as $item) {
                $type = $item['type'] ?? '';
                if ($type === 'file') {
                    if (!self::restore_file_item($tx_dir, $item)) {
                        $errors[] = __('A file could not be verified or its location is occupied. Review the retained private copy.', 'webcare-pro-security');
                        continue;
                    }
                    ++$restored_files;
                    if (!empty($item['issue_id'])) {
                        \WebCareProScanner\Vault\SqliteVault::updateFinding((int) $item['issue_id'], ['status' => 'open']);
                    }
                } elseif ($type === 'author') {
                    if (\WebCareProScanner\WordPress\PostAuthorRepair::change($item, true)) {
                        ++$restored_db;
                    } else {
                        $errors[] = __('The post or account changed. Review the author in WordPress.', 'webcare-pro-security');
                    }
                } elseif ($type === 'database') {
                    $result = (new \WebCareProScanner\Database\DatabaseRemediationManager())->restore_backup($item['backup_id'] ?? '');
                    if (!empty($result['success'])) {
                        ++$restored_db;
                    } else {
                        $errors[] = $result['message'] ?? __('The database row could not be restored.', 'webcare-pro-security');
                    }
                } elseif ($type === 'user') {
                    $backup_file = $item['backup_filename'] ?? '';
                    if ($backup_file && str_starts_with($backup_file, 'user_' . (int) ($item['user_id'] ?? 0) . '_')) {
                        $user_mgr = new \WebCareProScanner\WordPress\UserRemediationManager();
                        $u_res = $user_mgr->restore_user($backup_file);
                        if ($u_res['success']) {
                            $restored_users++;
                        } else {
                            /* translators: 1: user ID, 2: error message */
                            $errors[] = sprintf(__('Failed to restore user #%1$d: %2$s', 'webcare-pro-security'), (int) ($item['user_id'] ?? 0), $u_res['error'] ?? '');
                        }
                    } else {
                        $errors[] = __('The saved account reference could not be verified.', 'webcare-pro-security');
                    }
                } else {
                    $errors[] = __('A saved repair type is unavailable.', 'webcare-pro-security');
                }
            }

            $user = wp_get_current_user();
            $author = $user->exists() ? $user->user_login : 'admin';

            $manifest['status']         = empty($errors) ? 'rolled_back' : 'rollback_partial_failure';
            $manifest['rolled_back_at'] = current_time('mysql');
            $manifest['rolled_back_by'] = $author;
            unset($manifest['rollback_errors']);
            if (!empty($errors)) {
                $manifest['rollback_errors'] = $errors;
            }

            if (!self::write_manifest_atomically($tx_dir, $manifest)) {
                $errors[] = __('Could not confirm the saved rollback record. Check the restored items before retrying.', 'webcare-pro-security');
            }
        } finally {
            @flock($lock_fp, LOCK_UN);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($lock_fp);
        }

        $msg_parts = [];
        /* translators: %d: number of files */
        if ($restored_files > 0) $msg_parts[] = sprintf(__('%d file(s)', 'webcare-pro-security'), $restored_files);
        /* translators: %d: number of database records */
        if ($restored_db > 0)    $msg_parts[] = sprintf(__('%d database record(s)', 'webcare-pro-security'), $restored_db);
        /* translators: %d: number of user accounts */
        if ($restored_users > 0) $msg_parts[] = sprintf(__('%d user account(s)', 'webcare-pro-security'), $restored_users);

        $restored_summary = !empty($msg_parts) ? implode(', ', $msg_parts) : __('0 items', 'webcare-pro-security');

        if (empty($errors) && class_exists('\\WebCareProScanner\\Notifications\\NotificationDispatcher')) {
            \WebCareProScanner\Notifications\NotificationDispatcher::trigger('remediation_transaction_rollback', [
                'severity' => 'warning',
                /* translators: 1: transaction ID, 2: restored summary details */
                'message'  => sprintf(__('Remediation transaction %1$s reverted: restored %2$s.', 'webcare-pro-security'), $tx_id, $restored_summary),
                'details'  => [
                    'Transaction ID'  => $tx_id,
                    'Restored Files'  => $restored_files,
                    'Restored DB'     => $restored_db,
                    'Restored Users'  => $restored_users,
                    'Rolled Back By'  => $author,
                ],
            ]);
        }

        return [
            'success'        => empty($errors),
            'tx_id'          => $tx_id,
            'restored_files' => $restored_files,
            'restored_db'    => $restored_db,
            'restored_users' => $restored_users,
            'errors'         => $errors,
            'message'        => $errors ? __('Rollback is incomplete. Review the retained copies and any changed targets.', 'webcare-pro-security') : sprintf(
                /* translators: 1: transaction ID, 2: restored summary details */
                __('Transaction %1$s rolled back successfully: restored %2$s.', 'webcare-pro-security'),
                $tx_id,
                $restored_summary
            ),
        ];
    }

    /** A referenced recovery file must stay available while its transaction exists. */
    public static function references_account(string $file): bool {
        $seen = 0;
        foreach (new \FilesystemIterator(self::get_transactions_dir(), \FilesystemIterator::SKIP_DOTS) as $dir) {
            if (++$seen > 1024 || $dir->isLink()) {
                return true;
            }
            if (self::sanitize_tx_id($dir->getFilename()) === '') {
                continue;
            }
            $record = PrivateSnapshot::read($dir->getPathname() . '/manifest.json');
            if (!$record) {
                return true;
            }
            foreach ($record['items'] as $item) {
                if (($item['type'] ?? '') === 'user' && ($item['backup_filename'] ?? '') === $file) {
                    return true;
                }
            }
        }
        return false;
    }

    private static function unavailable(): array {
        $message = __('The repair record or its permissions could not be verified. Check the private copy.', 'webcare-pro-security');
        return ['success' => false, 'message' => $message, 'errors' => [$message], 'restored_files' => 0];
    }

    /** @phpstan-impure The target and permission filters can change during decryption. */
    private static function eligible_target(string $target): bool {
        return current_user_can('manage_options') && PathValidator::allows_direct_remediation($target)
            && PathValidator::is_safe_write_target($target, ABSPATH) && realpath(dirname($target)) === dirname($target);
    }

    private static function restore_file_item(string $tx_dir, array $item): bool {
        $target = (string) ($item['original_abs'] ?? '');
        $name = (string) ($item['backup_filename'] ?? '');
        $expected = (string) ($item['original_hash'] ?? '');
        $copy = $tx_dir . '/files/' . $name;
        if (!current_user_can('manage_options') || !preg_match('/^f_[0-9]+_[a-f0-9]{32}\.wcpvault$/D', $name)
            || !preg_match('/^[0-9a-f]{64}$/D', $expected) || !RotationInventory::private_path($copy)
            || $target !== trailingslashit(wp_normalize_path(ABSPATH)) . ($item['target_path'] ?? '')
            || !PathValidator::allows_direct_remediation($target) || !PathValidator::is_safe_write_target($target, ABSPATH)
            || is_link($target) || realpath(dirname($target)) !== dirname($target)) {
            return false;
        }

        if (file_exists($target)) {
            // A lost response after a successful restore is safe to retry. Never overwrite a changed file.
            return is_file($target) && @hash_file('sha256', $target) === $expected;
        }
        $stage = $tx_dir . '/.restore-' . bin2hex(random_bytes(12));
        try {
            $result = SecretVault::decrypt_vault_to_file($copy, $stage);
            if (empty($result['success']) || empty($result['dir_synced']) || @hash_file('sha256', $stage) !== $expected
                || !self::eligible_target($target)) {
                return false;
            }
            $mode = (octdec((string) ($item['original_perms'] ?? '0644')) & 0644) | 0600;
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Non-executable permissions before exclusive publication.
            if (!@chmod($stage, $mode) || !function_exists('link') || !@link($stage, $target)) {
                return false;
            }
            wp_delete_file($stage);
            clearstatcache(true, $target);
            return !file_exists($stage) && !is_link($target) && realpath($target) === $target
                && (@fileperms($target) & 0777) === $mode && @hash_file('sha256', $target) === $expected
                && SecretVault::sync_directory_metadata(dirname($target)) === true;
        } finally {
            if (is_file($stage)) {
                wp_delete_file($stage);
            }
        }
    }

    /**
     * Retrieve all remediation transactions.
     *
     * @return array
     */
    public static function list_transactions(): array {
        $base_dir = self::get_transactions_dir();
        $transactions = [];
        $seen = 0;
        foreach (new \FilesystemIterator($base_dir, \FilesystemIterator::SKIP_DOTS) as $dir) {
            if (++$seen > 1024 || $dir->isLink()) {
                throw new \RuntimeException('storage');
            }
            if (!str_starts_with($dir->getFilename(), 'tx_')) {
                continue;
            }
            $manifest = PrivateSnapshot::read($dir->getPathname() . '/manifest.json');
            if (!$manifest || count($transactions) >= RotationInventory::MAX_FILES) {
                throw new \RuntimeException('verification');
            }
            $items = $manifest['items'];
            $file_items = array_filter($items, static fn($i) => ($i['type'] ?? '') === 'file');
            $transactions[] = [
                'tx_id' => $manifest['tx_id'], 'title' => $manifest['title'] ?? '',
                'status' => $manifest['status'], 'timestamp' => $manifest['timestamp'] ?? 0,
                'files_count' => count($file_items), 'total_items' => count($items),
                'db_count' => count(array_filter($items, static fn($i) => in_array($i['type'] ?? '', ['database', 'author'], true))),
                'users_count' => count(array_filter($items, static fn($i) => ($i['type'] ?? '') === 'user')),
                'sample_targets' => array_slice(array_column($file_items, 'target_path'), 0, 3),
                'author_posts' => array_slice(array_column($items, 'post_id'), 0, 25),
                'revision' => self::revision($manifest),
            ];
        }
        usort($transactions, static fn($a, $b) => [$b['timestamp'], $b['tx_id']] <=> [$a['timestamp'], $a['tx_id']]);
        return $transactions;
    }

    private static function revision(array $manifest): string {
        return hash_hmac('sha256', 'repair/' . get_current_user_id() . '/' . json_encode($manifest, JSON_THROW_ON_ERROR), SecretVault::get_key());
    }

    /**
     * Execute surgical restoration of a compromised file with automatic CrashGuard rollback.
     * Restores modified files from their compressed FimVaultManager baseline, avoiding destructive quarantines.
     *
     * @param string $absolute_path
     * @return bool
     */
    public static function surgically_repair_file(string $absolute_path): bool {
        if (is_link($absolute_path) || !file_exists($absolute_path) || !is_file($absolute_path)) {
            return false;
        }
        if (!\WebCareProScanner\Filesystem\PathValidator::allows_direct_remediation($absolute_path)
            || !\WebCareProScanner\Filesystem\PathValidator::is_inside_root($absolute_path, ABSPATH)) {
            return false;
        }

        // 1. Snapshot current corrupted state inside private vault storage using SecretVault AEAD (never predictable /tmp path)
        $raw_content = \WebCareProScanner\Core\MemoryGuard::assert_safe_file_read($absolute_path, 2097152);
        if (!is_string($raw_content)) {
            return false;
        }
        try {
            $blob = \WebCareProScanner\Security\SecretVault::encrypt($raw_content);
            $tx_dir = self::get_transactions_dir();
        } catch (\Throwable $e) {
            return false;
        }

        $corrupted_backup = rtrim($tx_dir, '/\\') . '/repair_' . bin2hex(random_bytes(16)) . '.wcpvault';
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        $fh = @fopen($corrupted_backup, 'xb');
        if (!is_resource($fh)) {
            return false;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Restrict private encrypted rollback blob to owner-only permissions.
        @chmod($corrupted_backup, 0600);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
        $written = @fwrite($fh, $blob);
        @fflush($fh);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
        @fclose($fh);
        if ($written !== strlen($blob)) {
            wp_delete_file($corrupted_backup);
            return false;
        }

        // 2. Attempt surgical restoration from vault baseline
        $restored = false;
        if (class_exists('\\WebCareProScanner\\Integrity\\FimVaultManager')) {
            $restored = \WebCareProScanner\Integrity\FimVaultManager::restore_from_baseline($absolute_path);
        }

        if (!$restored) {
            wp_delete_file($corrupted_backup);
            return false;
        }

        // 3. Verify site stability using CrashGuard circuit breaker if available
        if (class_exists(\WebCareProScanner\System\CrashGuard::class)) {
            $healthy = \WebCareProScanner\System\CrashGuard::verify_site_health_probe();
            if (!$healthy) {
                $blob_content = !is_link($corrupted_backup) ? @file_get_contents($corrupted_backup) : false;
                if (is_string($blob_content)) {
                    $decoded = \WebCareProScanner\Security\SecretVault::decrypt_required($blob_content);
                    if (is_string($decoded)) {
                        \WebCareProScanner\Filesystem\PathValidator::safe_atomic_write($absolute_path, $decoded, ABSPATH);
                    }
                }
                wp_delete_file($corrupted_backup);
                return false;
            }
        }

        wp_delete_file($corrupted_backup);
        return true;
    }
}
