<?php
declare(strict_types=1);

namespace WebCareProScanner\Database;

use WebCareProScanner\Core\MemoryGuard;
use WebCareProScanner\Firewall\Core\WafVaultManager;
use WebCareProScanner\Remediation\TransactionalRemediation;
use WebCareProScanner\Security\EvidenceRedactor;
use WebCareProScanner\Security\PrivateSnapshot;
use WebCareProScanner\Security\SecretVault;
use WebCareProScanner\Vault\SqliteVault;

if (!defined('ABSPATH')) {
    exit;
}

/** A current finding identifies one editable core content field. The client never supplies a table or row. */
final class DatabaseRemediationManager {
    private const int MAX_FIELD = 524288;
    private const int PREVIEW_BYTES = 8192;
    private string $backup_dir;

    public function __construct() {
        $this->backup_dir = WafVaultManager::require_private_subdir('remediation-backups') ?? '';
    }

    public static function primary_key(string $table, string $field): ?string {
        global $wpdb;
        return match (true) {
            in_array($field, ['post_content', 'post_excerpt'], true) && $table === ($wpdb->posts ?? null) => 'ID',
            $field === 'comment_content' && $table === ($wpdb->comments ?? null) => 'comment_ID',
            default => null,
        };
    }

    private static function allowed(string $table, string $field, int $id): bool {
        if ($id < 1 || is_multisite() || get_current_user_id() < 1 || !current_user_can('manage_options')) {
            return false;
        }
        return match (self::primary_key($table, $field)) {
            'ID' => current_user_can('edit_post', $id),
            'comment_ID' => current_user_can('moderate_comments') && current_user_can('edit_comment', $id),
            default => false,
        };
    }

    /** Read exactly the selected field and the stable core identity used to check for concurrent changes. */
    private static function current(string $table, string $field, int $id): ?array {
        global $wpdb;
        if (MemoryGuard::get_remaining_budget_bytes(0.65) < 16 * 1048576 || !self::allowed($table, $field, $id)) {
            return null;
        }
        if ($table === $wpdb->posts) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Verify one editable core field, excluding protected and plugin-defined content.
            $row = $wpdb->get_row($wpdb->prepare(
                "SELECT ID, post_type, post_author, post_modified_gmt, %i AS content FROM %i WHERE ID = %d AND post_type IN ('post','page') AND post_password = '' AND OCTET_LENGTH(%i) <= %d",
                $field, $wpdb->posts, $id, $field, self::MAX_FIELD
            ), ARRAY_A);
        } else {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Exclude non-comment entities and never expose author contact details.
            $row = $wpdb->get_row($wpdb->prepare(
                "SELECT comment_ID, comment_post_ID, user_id, comment_date_gmt, comment_content AS content FROM %i WHERE comment_ID = %d AND comment_type IN ('','comment') AND OCTET_LENGTH(comment_content) <= %d",
                $wpdb->comments, $id, self::MAX_FIELD
            ), ARRAY_A);
        }
        $key = self::primary_key($table, $field);
        return is_array($row) && is_string($row['content'] ?? null) && (int) ($row[$key] ?? 0) === $id ? $row : null;
    }

    /** @phpstan-impure Finding status and database content can change between requests and during a backup. */
    private static function target(int $issue_id): ?array {
        $finding = $issue_id > 0 && current_user_can('manage_options') ? SqliteVault::getFinding($issue_id) : null;
        if (!$finding || ($finding['engine'] ?? '') !== 'database-table' || ($finding['status'] ?? '') !== 'open'
            || !preg_match('/^([A-Za-z0-9_]+)\.([A-Za-z0-9_]+) \[ID: ([1-9][0-9]{0,17})\]$/D', $finding['file_path'] ?? '', $match)) {
            return null;
        }
        [, $table, $field, $row_id] = $match;
        $row = self::current($table, $field, (int) $row_id);
        if (!$row || $row['content'] === '') {
            return null;
        }
        return [
            'issue_id' => $issue_id, 'table' => $table, 'column' => $field, 'row_id' => (int) $row_id,
            'primary_key' => self::primary_key($table, $field), 'data' => $row,
        ];
    }

    private static function revision(array $target): string {
        $key = hash_hkdf('sha256', SecretVault::get_key(), 32, 'webcare-pro-security:content-review');
        return hash_hmac('sha256', get_current_user_id() . '/' . json_encode($target, JSON_THROW_ON_ERROR), $key);
    }

    public function review(int $issue_id): array {
        $target = self::target($issue_id);
        if (!$target) {
            return self::unavailable();
        }
        $text = $target['data']['content'];
        $size = strlen($text);
        // Mask with a little context past the cutoff. Replacement labels may be longer than the input.
        $preview = wp_check_invalid_utf8(substr($text, 0, self::PREVIEW_BYTES + 4096), true);
        $masked = EvidenceRedactor::text($preview);
        $excerpt = substr($masked, 0, self::PREVIEW_BYTES);
        for ($i = 0; $i < 3 && !preg_match('//u', $excerpt); ++$i) {
            $excerpt = substr($excerpt, 0, -1);
        }
        return [
            'success' => true, 'issue_id' => $issue_id, 'column' => $target['column'],
            'row_id' => $target['row_id'], 'revision' => self::revision($target),
            'bytes' => $size, 'sample' => $excerpt, 'truncated' => $size > self::PREVIEW_BYTES || strlen($excerpt) < strlen($masked),
            'storage' => $this->backup_dir !== '' && WafVaultManager::is_path_outside_docroot($this->backup_dir),
        ];
    }

    public function clear_field(int $issue_id, string $revision): array {
        if ($this->backup_dir === '' || !WafVaultManager::is_path_outside_docroot($this->backup_dir)) {
            return self::unavailable();
        }
        $target = self::target($issue_id);
        if (!$target || !hash_equals(self::revision($target), $revision)) {
            return self::unavailable();
        }
        $id = 'db_' . bin2hex(random_bytes(16));
        $snapshot = $target + ['type' => 'database_row', 'action' => 'cleanse_field', 'backup_id' => $id];
        $file = $this->backup_dir . '/' . $id . '.json';
        $space = @disk_free_space($this->backup_dir);
        if (!$space || $space < 8 * 1048576 || !PrivateSnapshot::write($file, $snapshot)) {
            return self::unavailable();
        }
        $tx = TransactionalRemediation::start_transaction(__('Clear a reviewed content field', 'webcare-pro-security'));
        $ready = TransactionalRemediation::record_db_snapshot($tx, $id) && self::target($issue_id) === $target
            && PrivateSnapshot::read($file) === $snapshot;
        $changed = $ready ? self::replace($target, $target['data']['content'], '') : false;
        if ($changed === false && TransactionalRemediation::cancel_pending($tx)) {
            return self::unavailable();
        }
        if ($changed !== true) {
            return ['success' => false, 'message' => __('Could not verify the change. Check the saved copy under Recovery before retrying.', 'webcare-pro-security')];
        }
        $result = TransactionalRemediation::commit_transaction($tx);
        if (empty($result['success'])) {
            return ['success' => false, 'message' => $result['message'] ?? __('Review the saved content copy in Recovery.', 'webcare-pro-security')];
        }
        return [
            'success' => true, 'tx_id' => $tx, 'verification' => 'verified',
            'message' => __('Field cleared and checked. Review the page, then scan again. To undo, open Recovery → Undo & Rollback.', 'webcare-pro-security'),
        ];
    }

    /** A null result means the database outcome is uncertain. Keep the recovery record available. */
    private static function replace(array $target, string $before, string $after): ?bool {
        global $wpdb;
        $table = $target['table'];
        $field = $target['column'];
        $id = $target['row_id'];
        $row = $target['data'];
        if (!self::allowed($table, $field, $id)) {
            return false;
        }
        if ($table === $wpdb->posts) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Conditional content-only update prevents overwriting a newer edit.
            $written = $wpdb->query($wpdb->prepare(
                "UPDATE %i SET %i = %s WHERE ID = %d AND post_type = %s AND post_password = '' AND post_author = %d AND post_modified_gmt = %s AND BINARY %i = BINARY %s",
                $wpdb->posts, $field, $after, $id, $row['post_type'], $row['post_author'], $row['post_modified_gmt'], $field, $before
            ));
            clean_post_cache($id);
        } else {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Restore only a matching core comment on the same post.
            $written = $wpdb->query($wpdb->prepare(
                "UPDATE %i SET comment_content = %s WHERE comment_ID = %d AND comment_type IN ('','comment') AND comment_post_ID = %d AND user_id = %d AND comment_date_gmt = %s AND BINARY comment_content = BINARY %s",
                $wpdb->comments, $after, $id, $row['comment_post_ID'], $row['user_id'], $row['comment_date_gmt'], $before
            ));
            clean_comment_cache($id);
        }
        if ($written === 0) {
            return false;
        }
        return $written === 1 && self::current($table, $field, $id) === array_replace($row, ['content' => $after]) ? true : null;
    }

    public function restore_backup(string $id): array {
        if ($this->backup_dir === '' || !preg_match('/^db_[a-f0-9]{32}$/D', $id)) {
            return self::unavailable();
        }
        $saved = PrivateSnapshot::read($this->backup_dir . '/' . $id . '.json');
        if (!$saved || !is_string($saved['table'] ?? null) || !is_string($saved['column'] ?? null)
            || !is_int($saved['row_id'] ?? null) || !is_string($saved['data']['content'] ?? null)) {
            return self::unavailable();
        }
        $current = self::current($saved['table'], $saved['column'], $saved['row_id']);
        if ($current !== $saved['data'] && ($current !== array_replace($saved['data'], ['content' => ''])
            || !self::replace($saved, '', $saved['data']['content']))) {
            return self::unavailable();
        }
        return ['success' => true, 'message' => __('Saved content verified.', 'webcare-pro-security')];
    }

    private static function unavailable(): array {
        return ['success' => false, 'message' => __('This finding is unavailable or has changed. Use the owning editor for protected content, accounts, settings and third-party data.', 'webcare-pro-security')];
    }
}
