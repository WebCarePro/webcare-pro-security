<?php
declare(strict_types=1);

namespace WebCareProScanner\Scan;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * High-performance, zero-allocation streaming session queue manager.
 * Stores large file lists in temporary session stream files on disk
 * using cursor offsets, with seamless fallback to transients.
 */
class ScanQueueManager {

    const SESSIONS_DIR_NAME = 'webcare-pro-security/scan-sessions';
    const QUEUE_FILE_NAME = 'queue.txt';
    const META_FILE_NAME = 'meta.json';
    private const string ACTIVE_FILE_NAME = 'active-file.json';
    private const int ACTIVE_FILE_MAX_BYTES = 8192;
    const TRANSIENT_QUEUE_PREFIX = 'webcareproscan_scan_queue_';
    const TRANSIENT_META_PREFIX = 'webcareproscan_queue_meta_';

    /**
     * Get or create the base sessions directory.
     * Ensures .htaccess and index.php protection.
     *
     * @return string|false Absolute path to base sessions dir, or false if not writable
     */
    public static function get_base_sessions_dir() {
        return ScanWorkspace::directory('scan-sessions') ?? false;
    }

    /**
     * Get or create the session directory for a specific scan ID.
     *
     * @param int|string $scan_id
     * @param bool $create
     * @return string|false
     */
    public static function get_session_dir($scan_id, bool $create = false) {
        $base = self::get_base_sessions_dir();
        if (!$base) {
            return false;
        }

        $clean_id = (int) $scan_id;
        if ($clean_id <= 0) {
            return false;
        }

        $dir = $base . '/' . $clean_id;

        if ($create && !is_dir($dir)) {
            if (!wp_mkdir_p($dir)) {
                return false;
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Restrict session metadata and queue access.
            @chmod($dir, 0750);
            self::protect_directory($dir);
        }

        return is_dir($dir) && !is_link($dir) ? $dir : false;
    }

    /**
     * Protect directory with .htaccess and data-only index.html.
     *
     * @param string $dir
     */
    public static function protect_directory(string $dir): void {
        $index = $dir . '/index.html';
        if (!file_exists($index)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
            @file_put_contents($index, "<!-- Silence is golden. -->\n", LOCK_EX);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($index, 0600);
        }

        $htaccess = $dir . '/.htaccess';
        if (!file_exists($htaccess)) {
            $rules = "Options -Indexes\n<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n";
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
            @file_put_contents($htaccess, $rules, LOCK_EX);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($htaccess, 0600);
        }
    }

    /**
     * Initialize the scan queue for a scan session.
     * Streams scannable files from given directories directly to disk (or transient fallback).
     *
     * @param int|string $scan_id
     * @param array $paths Array of directory paths to scan
     * @param int $file_limit Optional file limit
     * @return int Total files enqueued
     */
    public static function init_queue($scan_id, array $paths, int $file_limit = 0): int {
        // Clean up any stale abandoned sessions older than 12 hours first
        self::cleanup_expired_sessions(12 * HOUR_IN_SECONDS);

        $session_dir = self::get_session_dir($scan_id, true);
        $use_disk = ($session_dir !== false && wp_is_writable($session_dir));

        $total_files = 0;
        $unique_paths = array_unique($paths);

        if ($use_disk) {
            $queue_file = $session_dir . '/' . self::QUEUE_FILE_NAME;
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
            $fp = @fopen($queue_file, 'wb');

            if ($fp) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Private queue containing server paths.
                @chmod($queue_file, 0600);
                // Stream files directly into file with zero RAM accumulation
                foreach ($unique_paths as $path) {
                    if (!is_dir($path)) {
                        continue;
                    }
                    $remaining_limit = $file_limit > 0 ? max(0, $file_limit - $total_files) : 0;
                    if ($file_limit > 0 && $remaining_limit <= 0) {
                        break;
                    }

                    \WebCareProScanner\Scanner\Engine::stream_scannable_files($path, function ($filepath) use ($fp, &$total_files) {
                        $line = $filepath . "\n";
                        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
                        $written = @fwrite($fp, $line);
                        if ($written === false || $written !== strlen($line)) {
                            throw new \RuntimeException('Short write while initializing scan queue.');
                        }
                        $total_files++;
                    }, $remaining_limit);
                }

                // Append explicit durable end-of-queue sentinel and verify write (S1)
                $eof_line = "__WEBCARE_QUEUE_EOF__\n";
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
                $eof_written = @fwrite($fp, $eof_line);
                if ($eof_written === false || $eof_written !== strlen($eof_line) || !@fflush($fp)) {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                    @fclose($fp);
                    throw new \RuntimeException('Failed to flush durable EOF marker to scan queue.');
                }

                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                if (!@fclose($fp)) {
                    throw new \RuntimeException('Failed to close scan queue file cleanly.');
                }

                $meta = [
                    'scan_id'         => (int) $scan_id,
                    'storage_mode'    => 'disk',
                    'total_files'     => $total_files,
                    'processed_count' => 0,
                    'cursor_offset'   => 0,
                    'eof_marker'      => true,
                    'created_at'      => time(),
                ];
                if (!self::write_meta_atomic($session_dir, $meta)) {
                    throw new \RuntimeException('Unable to atomically persist scan queue metadata.');
                }

                return $total_files;
            }
        }

        throw new \RuntimeException('Private scan queue storage is unavailable.');
    }

    /**
     * Get the next batch of files to process.
     *
     * @param int|string $scan_id
     * @param int $batch_size
     * @return array Array with ['files', 'line_bytes', 'remaining', 'total', 'storage_mode']
     */
    public static function get_batch($scan_id, int $batch_size = 50): array {
        $meta = self::get_meta($scan_id);
        if (!$meta) {
            // Check legacy transient fallback
            $legacy_queue = get_transient(self::TRANSIENT_QUEUE_PREFIX . $scan_id);
            if (is_array($legacy_queue)) {
                $files = array_slice($legacy_queue, 0, $batch_size);
                return [
                    'files'        => $files,
                    'line_bytes'   => [],
                    'remaining'    => count($legacy_queue),
                    'total'        => count($legacy_queue),
                    'storage_mode' => 'transient',
                ];
            }
            return [
                'state'        => 'unreadable',
                'files'        => [],
                'line_bytes'   => [],
                'remaining'    => 0,
                'total'        => 0,
                'storage_mode' => 'none',
            ];
        }

        if (($meta['storage_mode'] ?? 'disk') === 'disk') {
            $session_dir = self::get_session_dir($scan_id);
            if (!$session_dir) {
                return ['state' => 'unreadable', 'files' => [], 'line_bytes' => [], 'remaining' => 0, 'total' => 0, 'storage_mode' => 'none'];
            }

            $queue_file = $session_dir . '/' . self::QUEUE_FILE_NAME;
            if (!file_exists($queue_file) || !is_readable($queue_file)) {
                return ['state' => 'unreadable', 'files' => [], 'line_bytes' => [], 'remaining' => 0, 'total' => 0, 'storage_mode' => 'none'];
            }

            $cursor = (int) ($meta['cursor_offset'] ?? 0);
            $total = (int) ($meta['total_files'] ?? 0);
            $processed = (int) ($meta['processed_count'] ?? 0);
            $remaining = max(0, $total - $processed);

            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
            $fp = @fopen($queue_file, 'rb');
            if (!$fp) {
                return ['state' => 'unreadable', 'files' => [], 'line_bytes' => [], 'remaining' => 0, 'total' => 0, 'storage_mode' => 'none'];
            }

            if ($cursor > 0) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fseek
                if (@fseek($fp, $cursor) !== 0) {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                    @fclose($fp);
                    return ['state' => 'unreadable', 'files' => [], 'line_bytes' => [], 'remaining' => $remaining, 'total' => $total, 'storage_mode' => 'disk'];
                }
            }

            $files = [];
            $line_bytes = [];
            $reached_eof_marker = false;

            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_feof
            while (!feof($fp) && count($files) < $batch_size) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fgets
                $line = fgets($fp);
                if ($line === false) {
                    break;
                }
                $bytes = strlen($line);
                $trimmed = trim($line);
                if ($trimmed === '__WEBCARE_QUEUE_EOF__') {
                    $reached_eof_marker = true;
                    break;
                }
                if ($trimmed !== '') {
                    $files[] = $trimmed;
                    $line_bytes[] = $bytes;
                }
            }

            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            fclose($fp);

            if (!empty($files)) {
                $state = 'ready';
            } elseif ($remaining === 0 && ($reached_eof_marker || $total === 0 || empty($meta['eof_marker']))) {
                $state = 'exhausted';
            } else {
                $state = 'corrupted';
            }

            return [
                'state'        => $state,
                'files'        => $files,
                'line_bytes'   => $line_bytes,
                'remaining'    => $remaining,
                'total'        => $total,
                'storage_mode' => 'disk',
            ];
        }

        // Transient mode
        $queue = get_transient(self::TRANSIENT_QUEUE_PREFIX . $scan_id);
        if (!is_array($queue)) {
            return ['state' => 'unreadable', 'files' => [], 'line_bytes' => [], 'remaining' => 0, 'total' => 0, 'storage_mode' => 'transient'];
        }

        $files = array_slice($queue, 0, $batch_size);
        return [
            'state'        => empty($files) ? 'exhausted' : 'ready',
            'files'        => $files,
            'line_bytes'   => [],
            'remaining'    => count($queue),
            'total'        => (int) ($meta['total_files'] ?? count($queue)),
            'storage_mode' => 'transient',
        ];
    }

    /**
     * Confirm that a queue with remaining === 0 has genuinely reached its durable EOF marker
     * (never trusting zero remaining alone when a disk queue was truncated or lost) (S1).
     *
     * @param int|string $scan_id
     * @return bool
     * @phpstan-impure Reads queue metadata and the current EOF marker.
     */
    public static function is_exhausted_with_eof($scan_id): bool {
        if (get_transient('webcareproscan_queue_eof_verified_' . $scan_id)) {
            return true;
        }

        $meta = self::get_meta($scan_id);
        if (!$meta) {
            return false;
        }

        $total     = (int) ($meta['total_files'] ?? 0);
        $processed = (int) ($meta['processed_count'] ?? 0);
        if (max(0, $total - $processed) > 0) {
            return false;
        }

        if (($meta['storage_mode'] ?? 'disk') !== 'disk') {
            $queue = get_transient(self::TRANSIENT_QUEUE_PREFIX . $scan_id);
            return $queue === false || (is_array($queue) && empty($queue));
        }

        $session_dir = self::get_session_dir($scan_id);
        if (!$session_dir) {
            return false;
        }

        $queue_file = $session_dir . '/' . self::QUEUE_FILE_NAME;
        if (!file_exists($queue_file) || !is_readable($queue_file)) {
            return false;
        }

        $cursor = max(0, (int) ($meta['cursor_offset'] ?? 0));
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fp = @fopen($queue_file, 'rb');
        if (!$fp) {
            return false;
        }

        if ($cursor > 0) {
            fseek($fp, $cursor);
        }

        $found_eof = false;
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_feof
        while (!feof($fp)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fgets
            $line = fgets($fp);
            if ($line === false) {
                break;
            }
            $trimmed = trim($line);
            if ($trimmed === '__WEBCARE_QUEUE_EOF__') {
                $found_eof = true;
                break;
            }
            if ($trimmed !== '') {
                // Unexpected unconsumed file entry still exists after byte_offset
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                fclose($fp);
                return false;
            }
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
        fclose($fp);

        return $found_eof;
    }

    /**
     * Advance the queue cursor after processing a batch.
     *
     * @param int|string $scan_id
     * @param int $processed_count Number of files actually processed
     * @param int $bytes_consumed Byte count consumed in disk mode
     * @return int Remaining count
     */
    public static function advance($scan_id, int $processed_count, int $bytes_consumed = 0, bool $auto_cleanup = true): int {
        $meta = self::get_meta($scan_id);
        if (!$meta) {
            // Legacy transient fallback
            $queue = get_transient(self::TRANSIENT_QUEUE_PREFIX . $scan_id);
            if (is_array($queue)) {
                array_splice($queue, 0, $processed_count);
                if (empty($queue)) {
                    delete_transient(self::TRANSIENT_QUEUE_PREFIX . $scan_id);
                    return 0;
                }
                set_transient(self::TRANSIENT_QUEUE_PREFIX . $scan_id, $queue, 12 * HOUR_IN_SECONDS);
                return count($queue);
            }
            return 0;
        }

        if (($meta['storage_mode'] ?? 'disk') === 'disk') {
            $session_dir = self::get_session_dir($scan_id);
            if (!$session_dir) {
                return 0;
            }

            $meta['cursor_offset'] = (int) ($meta['cursor_offset'] ?? 0) + $bytes_consumed;
            $meta['processed_count'] = (int) ($meta['processed_count'] ?? 0) + $processed_count;
            $total = (int) ($meta['total_files'] ?? 0);
            $remaining = max(0, $total - $meta['processed_count']);

            if (!self::write_meta_atomic($session_dir, $meta)) {
                throw new \RuntimeException('Failed to atomically persist scan queue cursor update.');
            }

            if ($remaining === 0) {
                // Confirm the durable __WEBCARE_QUEUE_EOF__ marker BEFORE cleanup (S1)
                if (self::is_exhausted_with_eof($scan_id)) {
                    set_transient('webcareproscan_queue_eof_verified_' . $scan_id, 1, HOUR_IN_SECONDS);
                    if ($auto_cleanup) {
                        self::cleanup($scan_id);
                    }
                }
            }

            return $remaining;
        }

        // Transient mode
        $queue = get_transient(self::TRANSIENT_QUEUE_PREFIX . $scan_id);
        if (is_array($queue)) {
            array_splice($queue, 0, $processed_count);
            $remaining = count($queue);
            if ($remaining === 0) {
                set_transient('webcareproscan_queue_eof_verified_' . $scan_id, 1, HOUR_IN_SECONDS);
                if ($auto_cleanup) {
                    self::cleanup($scan_id);
                } else {
                    delete_transient(self::TRANSIENT_QUEUE_PREFIX . $scan_id);
                    $meta['processed_count'] = (int) ($meta['processed_count'] ?? 0) + $processed_count;
                    set_transient(self::TRANSIENT_META_PREFIX . $scan_id, $meta, 12 * HOUR_IN_SECONDS);
                }
                return 0;
            }
            set_transient(self::TRANSIENT_QUEUE_PREFIX . $scan_id, $queue, 12 * HOUR_IN_SECONDS);
            $meta['processed_count'] = (int) ($meta['processed_count'] ?? 0) + $processed_count;
            set_transient(self::TRANSIENT_META_PREFIX . $scan_id, $meta, 12 * HOUR_IN_SECONDS);
            return $remaining;
        }

        return 0;
    }

    /**
     * Get remaining file count for a scan.
     *
     * @param int|string $scan_id
     * @return int
     */
    public static function get_remaining_count($scan_id): int {
        $meta = self::get_meta($scan_id);
        if ($meta) {
            if (($meta['storage_mode'] ?? 'disk') === 'disk') {
                $total = (int) ($meta['total_files'] ?? 0);
                $processed = (int) ($meta['processed_count'] ?? 0);
                return max(0, $total - $processed);
            }
        }

        $queue = get_transient(self::TRANSIENT_QUEUE_PREFIX . $scan_id);
        return is_array($queue) ? count($queue) : 0;
    }

    /**
     * Check if a scan queue exists.
     *
     * @param int|string $scan_id
     * @return bool
     */
    public static function has_queue($scan_id): bool {
        $meta = self::get_meta($scan_id);
        if ($meta) {
            $total = (int) ($meta['total_files'] ?? 0);
            $processed = (int) ($meta['processed_count'] ?? 0);
            return ($total > $processed);
        }

        $queue = get_transient(self::TRANSIENT_QUEUE_PREFIX . $scan_id);
        return is_array($queue) && !empty($queue);
    }

    public static function record_active_file(int $scan_id, string $path): bool {
        $dir = self::get_session_dir($scan_id);
        $payload = wp_json_encode(['path' => $path]);
        if (!$dir || !is_string($payload) || strlen($payload) > self::ACTIVE_FILE_MAX_BYTES) {
            return false;
        }

        return self::write_session_file_atomic($dir . '/' . self::ACTIVE_FILE_NAME, $payload);
    }

    public static function get_active_file(int $scan_id): string {
        $dir = self::get_session_dir($scan_id);
        if (!$dir) {
            return '';
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Bound the read to one private journal record.
        $raw = @file_get_contents($dir . '/' . self::ACTIVE_FILE_NAME, false, null, 0, self::ACTIVE_FILE_MAX_BYTES + 1);
        if (!is_string($raw) || strlen($raw) > self::ACTIVE_FILE_MAX_BYTES) {
            return '';
        }
        $entry = json_decode($raw, true, 4);
        return is_string($entry['path'] ?? null) ? $entry['path'] : '';
    }

    /**
     * Read metadata for a scan queue.
     *
     * @param int|string $scan_id
     * @return array|null
     */
    public static function get_meta($scan_id): ?array {
        $session_dir = self::get_session_dir($scan_id);
        if ($session_dir && file_exists($session_dir . '/' . self::META_FILE_NAME)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_get_contents
            $raw = @file_get_contents($session_dir . '/' . self::META_FILE_NAME);
            if ($raw) {
                $decoded = json_decode($raw, true);
                if (is_array($decoded)) {
                    return $decoded;
                }
            }
        }

        $transient_meta = get_transient(self::TRANSIENT_META_PREFIX . $scan_id);
        if (is_array($transient_meta)) {
            return $transient_meta;
        }

        return null;
    }

    /**
     * Clean up session files and transients for a scan.
     *
     * @param int|string $scan_id
     */
    public static function cleanup($scan_id): void {
        delete_transient(self::TRANSIENT_QUEUE_PREFIX . $scan_id);
        delete_transient(self::TRANSIENT_META_PREFIX . $scan_id);

        $session_dir = self::get_session_dir($scan_id);
        if ($session_dir && is_dir($session_dir)) {
            self::recursive_delete_directory($session_dir);
        }
    }

    /**
     * Clean up expired sessions older than max age.
     *
     * @param int $max_age Age in seconds (default 7200 = 2 hours)
     * @return int Number of sessions cleaned
     */
    public static function cleanup_expired_sessions(int $max_age = 43200): int {
        $base = self::get_base_sessions_dir();
        if (!$base || !is_dir($base)) {
            return 0;
        }

        $active_scan_id = class_exists(ScanLock::class) ? ScanLock::get_locked_scan_id() : null;
        $cleaned = 0;
        $now = time();

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_scandir
        $entries = @scandir($base);
        if (!is_array($entries)) {
            return 0;
        }

        foreach ($entries as $entry) {
            if ($entry === '.' || $entry === '..' || $entry === '.htaccess' || $entry === 'index.php') {
                continue;
            }
            if ($active_scan_id !== null && is_numeric($entry) && (int) $entry === $active_scan_id) {
                continue;
            }
            $dir = $base . '/' . $entry;
            if (!is_link($dir) && is_dir($dir)) {
                $mtime = @filemtime($dir);
                if ($mtime && ($now - $mtime) > $max_age) {
                    self::recursive_delete_directory($dir);
                    $cleaned++;
                }
            }
        }

        return $cleaned;
    }

    /**
     * Recursively delete a directory and its contents.
     *
     * @param string $dir
     */
    private static function recursive_delete_directory(string $dir): void {
        if (!is_dir($dir)) {
            return;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_scandir
        $items = @scandir($dir);
        if (!is_array($items)) {
            return;
        }

        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $path = $dir . '/' . $item;
            if (!is_link($path) && is_dir($path)) {
                self::recursive_delete_directory($path);
            } else {
                wp_delete_file($path);
            }
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir
        @rmdir($dir);
    }

    /**
     * Atomically persist queue metadata via same-directory temp file + rename (S1).
     *
     * @param string $session_dir
     * @param array<string, mixed> $meta
     * @return bool
     */
    private static function write_meta_atomic(string $session_dir, array $meta): bool {
        $payload = (string) wp_json_encode($meta);
        if ($payload === '') {
            return false;
        }
        return self::write_session_file_atomic($session_dir . '/' . self::META_FILE_NAME, $payload);
    }

    private static function write_session_file_atomic(string $target, string $payload): bool {
        $tmp_file = $target . '.tmp.' . bin2hex(random_bytes(6));
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
        $written = @file_put_contents($tmp_file, $payload, LOCK_EX);
        if ($written === false || $written !== strlen($payload)) {
            if (file_exists($tmp_file)) {
                wp_delete_file($tmp_file);
            }
            return false;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Restrict private scan metadata.
        @chmod($tmp_file, 0600);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic same-directory replacement
        if (!@rename($tmp_file, $target)) {
            wp_delete_file($tmp_file);
            return false;
        }
        return true;
    }
}
