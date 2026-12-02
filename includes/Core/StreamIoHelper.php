<?php
declare(strict_types=1);

namespace WebCareProScanner\Core;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * StreamIoHelper
 *
 * Bounded O(1)-memory streaming file readers & chunked download helpers.
 * Replaces unbounded file() / full-file read loads across WAF logs,
 * fail2ban tails, activity journals, crash snippets, and scan manifests.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class StreamIoHelper {

    /**
     * Read at most the last $max_lines non-empty trimmed lines from the tail of a file,
     * scanning at most $max_bytes backwards from EOF so memory remains strictly O($max_bytes).
     *
     * @param string $path
     * @param int    $max_lines
     * @param int    $max_bytes
     * @return list<string> Chronological order (oldest of the tail first, newest last).
     */
    public static function read_last_lines(string $path, int $max_lines = 200, int $max_bytes = 524288): array {
        if ($path === '' || $max_lines <= 0 || $max_bytes <= 0 || !file_exists($path) || !is_readable($path)) {
            return [];
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fp = @fopen($path, 'rb');
        if (!is_resource($fp)) {
            return [];
        }

        try {
            $stat = @fstat($fp);
            $size = is_array($stat) && isset($stat['size']) ? (int) $stat['size'] : 0;
            if ($size <= 0) {
                return [];
            }

            if ($size > $max_bytes) {
                @fseek($fp, $size - $max_bytes, SEEK_SET);
                // Discard incomplete first line when seeking mid-line
                fgets($fp);
            }

            $lines = [];
            while (!feof($fp)) {
                $raw = fgets($fp);
                if ($raw === false) {
                    break;
                }
                $trimmed = trim($raw);
                if ($trimmed === '') {
                    continue;
                }
                $lines[] = $trimmed;
                if (count($lines) > ($max_lines * 2)) {
                    $lines = array_slice($lines, -$max_lines);
                }
            }

            return count($lines) > $max_lines ? array_slice($lines, -$max_lines) : $lines;
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($fp);
        }
    }

    /**
     * Read a specific 1-based inclusive line range [start_line .. end_line] in O(1) memory,
     * closing immediately after reaching $end_line.
     *
     * @param string $path
     * @param int    $start_line 1-based start line.
     * @param int    $end_line   1-based inclusive end line.
     * @return array<int, string> Map of 1-based line number => raw line without trailing CR/LF.
     */
    public static function read_line_range(string $path, int $start_line, int $end_line): array {
        if ($path === '' || $start_line < 1 || $end_line < $start_line || !file_exists($path) || !is_readable($path)) {
            return [];
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fp = @fopen($path, 'rb');
        if (!is_resource($fp)) {
            return [];
        }

        $result = [];
        try {
            $line_num = 0;
            while (!feof($fp)) {
                $raw = fgets($fp);
                if ($raw === false) {
                    break;
                }
                $line_num++;
                if ($line_num < $start_line) {
                    continue;
                }
                $result[$line_num] = rtrim($raw, "\r\n");
                if ($line_num >= $end_line) {
                    break;
                }
            }
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($fp);
        }

        return $result;
    }

    /**
     * Stream a file forward line-by-line in O(1) RAM.
     * Callback signature: fn(string $trimmedLine, int $lineNum): bool (return false to abort early).
     *
     * @return array{lines_read: int, bytes_read: int, truncated: bool}
     */
    public static function iterate_lines(string $path, callable $callback, int $max_bytes_total = 0): array {
        if ($path === '' || !file_exists($path) || !is_readable($path)) {
            return ['lines_read' => 0, 'bytes_read' => 0, 'truncated' => false];
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fp = @fopen($path, 'rb');
        if (!is_resource($fp)) {
            return ['lines_read' => 0, 'bytes_read' => 0, 'truncated' => false];
        }

        $lines_read = 0;
        $bytes_read = 0;
        $truncated  = false;
        try {
            while (!feof($fp)) {
                $raw = fgets($fp);
                if ($raw === false) {
                    break;
                }
                $bytes_read += strlen($raw);
                if ($max_bytes_total > 0 && $bytes_read > $max_bytes_total) {
                    $truncated = true;
                    break;
                }
                $trimmed = trim($raw);
                if ($trimmed === '') {
                    continue;
                }
                $lines_read++;
                if ($callback($trimmed, $lines_read) === false) {
                    break;
                }
            }
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($fp);
        }

        return ['lines_read' => $lines_read, 'bytes_read' => $bytes_read, 'truncated' => $truncated];
    }

    /**
     * Stream a file backwards from EOF in bounded $chunk_bytes windows, yielding lines newest-first.
     * Callback signature: fn(string $trimmedLine): bool (return false to stop early).
     */
    public static function reverse_iterate_lines(string $path, callable $callback, int $chunk_bytes = 65536): int {
        if ($path === '' || $chunk_bytes < 4096 || !file_exists($path) || !is_readable($path)) {
            return 0;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fp = @fopen($path, 'rb');
        if (!is_resource($fp)) {
            return 0;
        }

        $yielded = 0;
        try {
            $stat = @fstat($fp);
            $pos  = is_array($stat) && isset($stat['size']) ? (int) $stat['size'] : 0;
            if ($pos <= 0) {
                return 0;
            }

            $carry = '';
            while ($pos > 0) {
                $read_len = min($chunk_bytes, $pos);
                $pos -= $read_len;
                @fseek($fp, $pos, SEEK_SET);
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
                $buf = @fread($fp, $read_len);
                if (!is_string($buf)) {
                    break;
                }

                $combined = $buf . $carry;
                $parts    = explode("\n", str_replace("\r\n", "\n", $combined));
                // First element may be incomplete if we haven't reached byte 0 yet
                $carry = ($pos > 0) ? (string) array_shift($parts) : '';

                for ($i = count($parts) - 1; $i >= 0; $i--) {
                    $line = trim($parts[$i]);
                    if ($line === '') {
                        continue;
                    }
                    $yielded++;
                    if ($callback($line) === false) {
                        return $yielded;
                    }
                }
            }

            if ($carry !== '') {
                $line = trim($carry);
                if ($line !== '') {
                    $yielded++;
                    $callback($line);
                }
            }
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($fp);
        }

        return $yielded;
    }

    /**
     * Read at most $max_bytes using bounded chunked fread() loops (avoids filesize() TOCTOU races).
     *
     * @return array{content: string, truncated: bool, bytes_read: int, error: bool}
     */
    public static function read_bounded_prefix(string $path, int $max_bytes = 262144, int $chunk_size = 8192): array {
        if ($path === '' || $max_bytes <= 0 || !file_exists($path) || !is_readable($path)) {
            return ['content' => '', 'truncated' => false, 'bytes_read' => 0, 'error' => true];
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fp = @fopen($path, 'rb');
        if (!is_resource($fp)) {
            return ['content' => '', 'truncated' => false, 'bytes_read' => 0, 'error' => true];
        }

        $content    = '';
        $bytes_read = 0;
        $truncated  = false;
        $error      = false;

        try {
            while (!feof($fp)) {
                $remaining = ($max_bytes + 1) - $bytes_read;
                if ($remaining <= 0) {
                    $truncated = true;
                    break;
                }
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
                $chunk = @fread($fp, min($chunk_size, $remaining));
                if ($chunk === false) {
                    $error = true;
                    break;
                }
                if ($chunk === '') {
                    break;
                }
                $content    .= $chunk;
                $bytes_read += strlen($chunk);
                if ($bytes_read > $max_bytes) {
                    $content    = substr($content, 0, $max_bytes);
                    $bytes_read = $max_bytes;
                    $truncated  = true;
                    break;
                }
            }
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($fp);
        }

        return [
            'content'    => $content,
            'truncated'  => $truncated,
            'bytes_read' => $bytes_read,
            'error'      => $error,
        ];
    }

    /**
     * Stream a raw file directly to php://output in fixed $chunk_bytes (8 KB) chunks.
     */
    public static function stream_raw_download(string $path, int $chunk_bytes = 8192): bool {
        if ($path === '' || !file_exists($path) || !is_readable($path)) {
            return false;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fp = @fopen($path, 'rb');
        if (!is_resource($fp)) {
            return false;
        }

        try {
            while (!feof($fp)) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
                $chunk = @fread($fp, max(1024, $chunk_bytes));
                if ($chunk === false || $chunk === '') {
                    break;
                }
                // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Raw binary/JSONL file stream passthrough
                echo $chunk;
                if (function_exists('flush')) {
                    @flush();
                }
            }
            return true;
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($fp);
        }
    }
}
