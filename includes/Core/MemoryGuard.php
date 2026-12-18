<?php
declare(strict_types=1);

namespace WebCareProScanner\Core;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * MemoryGuard
 *
 * Enforces a strict <70% PHP memory_limit ceiling across malware scanners, AST/token engines,
 * deobfuscation passes, and background scan workers on 128M–256M shared hosting environments.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final readonly class MemoryGuard {

    public const float DEFAULT_CEILING_RATIO  = 0.65;      // Soft yield threshold (below 70% hard limit)
    public const float HARD_CEILING_RATIO     = 0.70;      // Hard stop / skip-deep-parse threshold
    public const int   TOKEN_EXPANSION_FACTOR = 96;        // Reserve space for tokens, indexes and temporary strings.
    private const int  TOKEN_SLOT_BYTES       = 384;       // Dense input can produce a distinct token for each byte.
    public const int   MAX_TOKENIZE_BYTES     = 524288;    // 512 KB cap for full AST/token_get_all()
    public const int   DEFAULT_CHUNK_BYTES    = 65536;     // 64 KB streaming chunk size
    public const int   CHUNK_OVERLAP_BYTES    = 4096;      // 4 KB overlap so signatures spanning boundaries match
    public const int   UNLIMITED_FALLBACK_BYTES = 536870912; // 512 MB safe virtual cap when memory_limit = -1

    /**
     * Parse a PHP shorthand memory limit string (e.g. '128M', '1G', '512K', '-1') into bytes.
     */
    public static function parse_memory_limit_string(string $raw): int {
        $val = trim($raw);
        if ($val === '' || $val === '-1') {
            return self::UNLIMITED_FALLBACK_BYTES;
        }

        if (is_numeric($val)) {
            $bytes = (int) $val;
            return $bytes > 0 ? $bytes : self::UNLIMITED_FALLBACK_BYTES;
        }

        $unit   = strtolower(substr($val, -1));
        $number = (float) substr($val, 0, -1);
        if ($number <= 0.0) {
            return self::UNLIMITED_FALLBACK_BYTES;
        }

        return match ($unit) {
            'g'     => (int) round($number * 1073741824),
            'm'     => (int) round($number * 1048576),
            'k'     => (int) round($number * 1024),
            default => (int) round($number),
        };
    }

    /**
     * Return the active PHP memory limit in bytes (bounded safely if -1 / unlimited).
     */
    public static function get_memory_limit_bytes(): int {
        $raw = (string) ini_get('memory_limit');
        return self::parse_memory_limit_string($raw);
    }

    /**
     * Return current PHP memory usage in bytes.
     */
    public static function get_current_usage_bytes(): int {
        return memory_get_usage(true);
    }

    /**
     * Return remaining memory headroom in bytes before hitting $ceiling_ratio of memory_limit.
     */
    public static function get_remaining_budget_bytes(float $ceiling_ratio = self::HARD_CEILING_RATIO): int {
        $ratio  = max(0.0, min(self::HARD_CEILING_RATIO, $ceiling_ratio));
        $budget = (int) floor(self::get_memory_limit_bytes() * $ratio);
        $used   = self::get_current_usage_bytes();

        return max(0, $budget - $used);
    }

    /**
     * Return true if current PHP memory usage meets or exceeds $ceiling_ratio of memory_limit.
     *
     * @phpstan-impure Allocations and garbage collection can change this between calls.
     */
    public static function is_over_budget(float $ceiling_ratio = self::DEFAULT_CEILING_RATIO): bool {
        $ratio  = max(0.0, min(self::HARD_CEILING_RATIO, $ceiling_ratio));
        $budget = (int) floor(self::get_memory_limit_bytes() * $ratio);

        return self::get_current_usage_bytes() >= $budget;
    }

    /**
     * Preflight the file before reading. Check actual content density again before tokenizing.
     */
    public static function can_safely_tokenize_file(string $file_path, int $max_bytes = self::MAX_TOKENIZE_BYTES): bool {
        if ($file_path === '' || !is_file($file_path) || !is_readable($file_path)) {
            return false;
        }

        $size = @filesize($file_path);
        if ($size === false || $size > $max_bytes) {
            return false;
        }

        return ($size * self::TOKEN_EXPANSION_FACTOR) < self::get_remaining_budget_bytes(self::DEFAULT_CEILING_RATIO);
    }

    /**
     * Determine whether an in-memory string can safely be passed to token_get_all().
     */
    public static function can_safely_tokenize_content(string $content, int $max_bytes = self::MAX_TOKENIZE_BYTES): bool {
        $len = strlen($content);
        if ($len > $max_bytes) {
            return false;
        }

        $available = self::get_remaining_budget_bytes(self::DEFAULT_CEILING_RATIO);
        if ($len * self::TOKEN_EXPANSION_FACTOR >= $available) {
            return false;
        }
        if ($len * self::TOKEN_SLOT_BYTES < $available) {
            return true;
        }

        // Count runs without allocating a matches array. Treat punctuation as individual tokens.
        $slots = preg_match_all('/[a-zA-Z_]+|[0-9]+|\s+|./s', $content);
        return $slots !== false && $slots * self::TOKEN_SLOT_BYTES < $available;
    }

    /**
     * Retry conservative size rejections only during an explicit file scan.
     * Measure PHP's real allocation with successively longer prefixes. The
     * next probe budgets a token slot for every additional byte. Never join
     * independently parsed fragments or return tokens for a prefix.
     *
     * @return list<\PhpToken>
     */
    public static function tokenize_scan_source(string $source): array {
        $length = strlen($source);
        if ($length === 0 || $length > self::MAX_TOKENIZE_BYTES) {
            return [];
        }

        $reserve = 524288 + 3 * $length;
        $tested = 0;
        $work = 0;
        for ($probe = 0; $probe < 48; ++$probe) {
            // Sample while the previous token array is still live. Only
            // release it once the next allocation has a bounded growth plan.
            $headroom = self::get_remaining_budget_bytes(self::DEFAULT_CEILING_RATIO) - $reserve;
            $step = intdiv(max(0, $headroom), self::TOKEN_SLOT_BYTES);
            unset($tokens);
            if ($step < min(1024, $length - $tested)) {
                return [];
            }
            $tested = min($length, $tested + min(65536, $step));
            $work += $tested;
            if ($work > 8 * 1024 * 1024) {
                return [];
            }

            $tokens = \PhpToken::tokenize($tested === $length ? $source : substr($source, 0, $tested));
            if (count($tokens) > 65536) {
                return [];
            }
            if ($tested === $length) {
                // Account for comment masking, callable scope indexes and
                // checkpoint work before handing the result to the scanner.
                foreach ($tokens as $token) {
                    // Allow space for a compact taint record and its list slot.
                    if (!$token->is([T_COMMENT, T_DOC_COMMENT, T_WHITESPACE])) {
                        $reserve += 176;
                    }
                    if ($token->id === T_FUNCTION || $token->id === T_FN) {
                        $reserve += 1536;
                    }
                }
                return self::get_remaining_budget_bytes(self::DEFAULT_CEILING_RATIO) > $reserve ? $tokens : [];
            }
        }
        return [];
    }

    /**
     * Read up to $max_bytes from a file safely if memory budget allows; returns null if unreadable or over budget.
     */
    public static function assert_safe_file_read(string $path, int $max_bytes = self::MAX_TOKENIZE_BYTES): ?string {
        if ($path === '' || !is_file($path) || !is_readable($path)) {
            return null;
        }

        if (self::is_over_budget(self::HARD_CEILING_RATIO)) {
            self::gc_sweep();
            if (self::is_over_budget(self::HARD_CEILING_RATIO)) {
                return null;
            }
        }

        $max_bytes = max(1, $max_bytes);
        $remaining = self::get_remaining_budget_bytes(self::HARD_CEILING_RATIO);
        if ($remaining <= 8192) {
            return null;
        }
        $max_bytes = min($max_bytes, intdiv($remaining - 1, 2));

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fh = @fopen($path, 'rb');
        if (!is_resource($fh)) {
            return null;
        }

        try {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
            $data = @fread($fh, $max_bytes);
            return is_string($data) ? $data : null;
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            fclose($fh);
        }
    }

    /**
     * Trigger PHP cyclic garbage collection and reclaim freed arenas when available.
     */
    public static function gc_sweep(): void {
        if (function_exists('gc_collect_cycles')) {
            gc_collect_cycles();
        }
        if (function_exists('gc_mem_caches')) {
            gc_mem_caches();
        }
    }

    /**
     * Stream a file in bounded overlapping chunks (default 64 KB + 4 KB rolling overlap)
     * so malware signatures spanning chunk boundaries are always detected without loading
     * multi-megabyte files into RAM.
     *
     * Callback signature: `function(string $window, int $offset, int $chunk_index): bool|void`
     * Returning `false` stops streaming early.
     *
     * @return array{bytes_read: int, chunks: int, truncated: bool, memory_yielded: bool}
     */
    public static function stream_overlapping_chunks(
        string $file_path,
        callable $callback,
        int $chunk_bytes = self::DEFAULT_CHUNK_BYTES,
        int $overlap_bytes = self::CHUNK_OVERLAP_BYTES,
        int $max_total_bytes = 4194304
    ): array {
        $result = [
            'bytes_read'     => 0,
            'chunks'         => 0,
            'truncated'      => false,
            'memory_yielded' => false,
        ];

        if ($file_path === '' || !is_file($file_path) || !is_readable($file_path)) {
            return $result;
        }

        $chunk_bytes     = max(4096, $chunk_bytes);
        $overlap_bytes   = max(0, min($overlap_bytes, (int) floor($chunk_bytes / 2)));
        $max_total_bytes = max($chunk_bytes, $max_total_bytes);

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fh = @fopen($file_path, 'rb');
        if (!is_resource($fh)) {
            return $result;
        }

        $tail        = '';
        $bytes_read  = 0;
        $chunk_index = 0;

        try {
            while (!feof($fh)) {
                if ($bytes_read >= $max_total_bytes) {
                    $result['truncated'] = true;
                    break;
                }

                if ($chunk_index > 0 && self::is_over_budget(self::DEFAULT_CEILING_RATIO)) {
                    self::gc_sweep();
                    if (self::is_over_budget(self::HARD_CEILING_RATIO)) {
                        $result['memory_yielded'] = true;
                        $result['truncated']      = true;
                        break;
                    }
                }

                $to_read = min($chunk_bytes, $max_total_bytes - $bytes_read);
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
                $chunk = @fread($fh, $to_read);
                if (!is_string($chunk) || $chunk === '') {
                    break;
                }

                $window_offset = max(0, $bytes_read - strlen($tail));
                $window        = $tail . $chunk;
                $bytes_read   += strlen($chunk);
                $chunk_index++;

                $continue = $callback($window, $window_offset, $chunk_index - 1);

                if ($overlap_bytes > 0) {
                    $tail = strlen($window) > $overlap_bytes
                        ? substr($window, -$overlap_bytes)
                        : $window;
                } else {
                    $tail = '';
                }

                unset($window, $chunk);

                if ($continue === false) {
                    break;
                }
            }
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            fclose($fh);
        }

        $result['bytes_read'] = $bytes_read;
        $result['chunks']     = $chunk_index;

        return $result;
    }
}
