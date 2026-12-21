<?php
declare(strict_types=1);

namespace WebCareProScanner\WordPress;

use WebCareProScanner\Core\MemoryGuard;
use WebCareProScanner\Remediation\TransactionalRemediation as Transactions;

if (!defined('ABSPATH')) {
    exit;
}

/** An author repair never touches custom objects, revisions, attachments or a different account. */
final class PostAuthorRepair {
    private const int LIMIT = 25;

    private static function eligible(int $source, int $target): bool {
        if ($source < 1 || $target < 1 || $source === $target || !AccountRecovery::administrator()
            || !current_user_can('edit_others_posts') || !current_user_can('edit_others_pages') || get_userdata($source)) {
            return false;
        }
        $user = get_userdata($target);
        return $user && user_can($user, 'manage_options') && in_array('administrator', $user->roles, true);
    }

    /** Return only a bounded list of IDs to the confirmation, keeping the comparison fields private. */
    public static function selection(int $source, int $target): ?array {
        global $wpdb;
        if (!self::eligible($source, $target)) {
            return null;
        }
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Select a bounded core-only batch and one lookahead row.
        $rows = $wpdb->get_results($wpdb->prepare(
            "SELECT ID, post_type, post_date_gmt, post_modified_gmt, OCTET_LENGTH(post_content) AS bytes FROM %i
             WHERE post_author = %d AND post_type IN ('post','page') AND post_status NOT IN ('auto-draft','trash')
             ORDER BY ID LIMIT %d", $wpdb->posts, $source, self::LIMIT + 1
        ), ARRAY_A);
        if (!$rows || !empty($wpdb->last_error)) {
            return null;
        }
        $recipient = get_userdata($target);
        if (!$recipient) {
            return null;
        }
        $items = [];
        foreach (array_slice($rows, 0, self::LIMIT) as $row) {
            $id = (int) $row['ID'];
            if ($id < 1 || (int) $row['bytes'] > 524288 || MemoryGuard::get_remaining_budget_bytes(0.65) < 8388608
                || !current_user_can('edit_post', $id)) {
                return null;
            }
            $items[] = [
                'type' => 'author', 'post_id' => $id, 'source' => $source, 'recipient' => $target,
                'recipient_login' => $recipient->user_login, 'registered' => $recipient->user_registered,
                'post_type' => $row['post_type'], 'created' => $row['post_date_gmt'], 'modified' => $row['post_modified_gmt'],
            ];
        }
        return ['items' => $items, 'more' => count($rows) > self::LIMIT];
    }

    public static function apply(array $selection): array {
        $items = $selection['items'] ?? [];
        if (!$items || count($items) > self::LIMIT || $selection !== self::selection($items[0]['source'], $items[0]['recipient'])) {
            return ['success' => false];
        }
        $tx = Transactions::start_transaction(__('Reassign posts with a missing author', 'webcare-pro-security'));
        if (!Transactions::record_author_batch($tx, $items)) {
            Transactions::cancel_pending($tx);
            return ['success' => false];
        }
        foreach ($items as $item) {
            if (!self::change($item)) {
                $undo = Transactions::undo_interrupted($tx);
                return ['success' => false, 'error' => !empty($undo['success'])
                    ? __('The batch stopped and the original author references were verified. Review the affected posts.', 'webcare-pro-security')
                    : __('The change is incomplete. Review each affected post and the saved record under Recovery.', 'webcare-pro-security')];
            }
        }
        $commit = Transactions::commit_transaction($tx);
        if (empty($commit['success'])) {
            return ['success' => false, 'error' => $commit['message'] ?? ''];
        }
        return [
            'success' => true, 'tx_id' => $tx, 'reassigned_count' => count($items),
            'message' => __('Post authors checked. Open Recovery → Undo & Rollback to restore the previous author references.', 'webcare-pro-security'),
        ];
    }

    /** Recheck the post and both identities inside the conditional write. Retries accept an already verified undo. */
    public static function change(array $item, bool $undo = false): bool {
        global $wpdb;
        $source = $item['source'] ?? 0;
        $target = $item['recipient'] ?? 0;
        $id = $item['post_id'] ?? 0;
        if (!self::eligible($source, $target) || $id < 1 || !in_array($item['post_type'] ?? '', ['post','page'], true)
            || MemoryGuard::get_remaining_budget_bytes(0.65) < 8388608 || !current_user_can('edit_post', $id)) {
            return false;
        }
        [$from, $to] = $undo ? [$target, $source] : [$source, $target];
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Compare exact identities and restrict the update to the one reviewed post.
        $affected = $wpdb->query($wpdb->prepare(
            "UPDATE %i p SET p.post_author = %d
             WHERE p.ID = %d AND p.post_author = %d AND p.post_type = %s AND p.post_date_gmt = %s
               AND p.post_modified_gmt = %s AND p.post_status NOT IN ('auto-draft','trash')
               AND NOT EXISTS (SELECT 1 FROM %i WHERE ID = %d)
               AND EXISTS (SELECT 1 FROM %i WHERE ID = %d AND user_login = %s AND user_registered = %s)",
            $wpdb->posts, $to, $id, $from, $item['post_type'], $item['created'], $item['modified'],
            $wpdb->users, $source, $wpdb->users, $target, $item['recipient_login'], $item['registered']
        ));
        if ($affected !== 1 && !($undo && $affected === 0)) {
            return false;
        }
        clean_post_cache($id);
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Verify without relying on cached post state.
        $actual = $wpdb->get_var($wpdb->prepare(
            'SELECT post_author FROM %i WHERE ID = %d AND post_type = %s AND post_date_gmt = %s AND post_modified_gmt = %s',
            $wpdb->posts, $id, $item['post_type'], $item['created'], $item['modified']
        ));
        return (int) $actual === $to;
    }
}
