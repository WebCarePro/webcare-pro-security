<?php
declare(strict_types=1);

namespace WebCareProScanner\Content;

use WebCareProScanner\Resource\ResourceMonitor;

if (!defined('ABSPATH')) {
    exit;
}

/** Keyset pages shared by the resumable audit and standalone content checks. */
final class ContentPage {
    private const int INLINE_BYTES = 32768;
    private const int MAX_BODY = 1048576;

    public static function rows(bool $comments, int $batch_size, ?array &$cursor): \Generator {
        global $wpdb;
        $sliced = $cursor !== null;
        $monitor = new ResourceMonitor(65, $sliced ? 5 : 20);
        $limit = max(1, min($batch_size, 50));
        $table = $wpdb->prefix . ($comments ? 'comments' : 'posts');
        $key = $comments ? 'comment_ID' : 'ID';
        $body = $comments ? 'comment_content' : 'post_content';
        $last = (int) ($cursor['last_id'] ?? 0);
        $omitted = (int) ($cursor['omitted'] ?? 0);
        $complete = false;
        if (!empty($cursor['complete'])) {
            return;
        }

        while (!$monitor->is_nearing_limits(4 * 1048576)) {
            // Larger bodies are read separately. A page of 50 small bodies is at most 1.6 MiB.
            if ($comments) {
                $sql = $wpdb->prepare(
                    "SELECT comment_ID, comment_author, comment_author_url, OCTET_LENGTH(comment_content) AS body_size,
                        IF(OCTET_LENGTH(comment_content) <= %d, comment_content, NULL) AS comment_content
                     FROM %i WHERE comment_ID > %d AND comment_approved IN ('0', '1') ORDER BY comment_ID ASC LIMIT %d",
                    self::INLINE_BYTES, $table, $last, $limit
                );
            } else {
                $sql = $wpdb->prepare(
                    "SELECT ID, post_title, post_type, OCTET_LENGTH(post_content) AS body_size,
                        IF(OCTET_LENGTH(post_content) <= %d, post_content, NULL) AS post_content
                     FROM %i WHERE ID > %d AND post_status IN ('publish', 'future', 'draft', 'private')
                        AND post_type NOT IN ('wp_global_styles', 'nav_menu_item', 'revision', 'attachment', 'custom_css', 'oembed_cache', 'wplconsentlogs', 'action_log')
                     ORDER BY ID ASC LIMIT %d",
                    self::INLINE_BYTES, $table, $last, $limit
                );
            }
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared -- Both branches prepare a bounded page of current scan inputs.
            $rows = $wpdb->get_results($sql, ARRAY_A);
            if (!is_array($rows) || !empty($wpdb->last_error)) {
                throw new \RuntimeException('The content page could not be read.');
            }
            foreach ($rows as $row) {
                $id = (int) $row[$key];
                if ($id <= $last) {
                    throw new \RuntimeException('The content cursor did not advance.');
                }
                $size = (int) ($row['body_size'] ?? strlen((string) ($row[$body] ?? '')));
                if ($size > self::MAX_BODY) {
                    ++$omitted;
                    $last = $id;
                    continue;
                }
                if ($monitor->is_nearing_limits(1048576 + $size * 12)) {
                    break 2;
                }
                if (!isset($row[$body])) {
                    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Read one large item only if it still matches the projected length.
                    $row[$body] = $wpdb->get_var($wpdb->prepare(
                        'SELECT %i FROM %i WHERE %i = %d AND OCTET_LENGTH(%i) = %d',
                        $body, $table, $key, $id, $body, $size
                    ));
                    if (!is_string($row[$body])) {
                        throw new \RuntimeException('A content item changed or could not be read.');
                    }
                }
                yield $row;
                // The caller has finished inspecting this item. Persistence precedes the disk checkpoint.
                $last = $id;
            }
            $complete = count($rows) < $limit;
            if ($complete || $sliced) {
                break;
            }
        }
        if ($sliced) {
            $cursor['last_id'] = $last;
            $cursor['omitted'] = $omitted;
            $cursor['complete'] = $complete;
        } elseif (!$complete || $omitted) {
            throw new \RuntimeException('Content inspection was incomplete due to the resource or item size limit.');
        }
    }
}
