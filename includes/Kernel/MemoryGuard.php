<?php
declare(strict_types=1);

namespace WebCareProScanner\Kernel;

use WebCareProScanner\Core\MemoryGuard as Budget;

if (!defined('ABSPATH')) {
    exit;
}

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Bounded constant-memory streaming file reader.

/**
 * MemoryGuard
 *
 * Clean-slate Kernel domain dynamic RAM budget guard and bounded 64 KB
 * overlapping sliding-window stream reader for large files (> 512 KB).
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class MemoryGuard {

    public const int DEFAULT_CHUNK_BYTES    = 65536;
    public const int DEFAULT_OVERLAP_BYTES  = 4096;
    public const int DEFAULT_HEADROOM_BYTES = 20971520; // 20 MB

    public static function getMemoryLimitBytes(): int {
        return Budget::get_memory_limit_bytes();
    }

    public static function getUsageBytes(bool $realUsage = false): int {
        return memory_get_usage($realUsage);
    }

    public static function getPeakBytes(bool $realUsage = false): int {
        return memory_get_peak_usage($realUsage);
    }

    /** Allocated memory counts against the shared soft limit, even in CLI. */
    public static function getAvailableBytes(): int {
        return Budget::get_remaining_budget_bytes(Budget::DEFAULT_CEILING_RATIO);
    }

    public static function hasHeadroom(int $requiredBytes = self::DEFAULT_HEADROOM_BYTES): bool {
        return self::getAvailableBytes() >= max(1048576, $requiredBytes);
    }

    /**
     * Stream a file in bounded overlapping windows (default 64 KB chunks with 4 KB overlap)
     * so arbitrary multi-megabyte bundles are inspected with O(chunk) memory.
     *
     * Visitor signature: `function(string $window, int $offset, bool $isFinal): bool`
     * Returning `false` stops streaming early.
     *
     * @param callable(string, int, bool): (bool|void) $visitor
     */
    public static function streamOverlappingChunks(
        string $filePath,
        callable $visitor,
        int $chunkBytes = self::DEFAULT_CHUNK_BYTES,
        int $overlapBytes = self::DEFAULT_OVERLAP_BYTES
    ): bool {
        if ($filePath === '' || !is_file($filePath) || !is_readable($filePath)) {
            return false;
        }

        $chunkSize   = max(4096, min(1048576, $chunkBytes));
        $overlapSize = max(0, min($chunkSize - 1024, $overlapBytes));

        $fp = @fopen($filePath, 'rb');
        if ($fp === false) {
            return false;
        }

        try {
            $tail   = '';
            $offset = 0;

            while (!feof($fp)) {
                $chunk = @fread($fp, $chunkSize);
                if (!is_string($chunk) || $chunk === '') {
                    break;
                }

                $isFinal     = feof($fp);
                $window      = $tail . $chunk;
                $windowStart = max(0, $offset - strlen($tail));
                $continue    = $visitor($window, $windowStart, $isFinal);

                $offset += strlen($chunk);
                if ($continue === false || $isFinal) {
                    break;
                }

                $tail = ($overlapSize > 0 && strlen($window) > $overlapSize)
                    ? substr($window, -$overlapSize)
                    : $window;
            }

            return true;
        } finally {
            @fclose($fp);
        }
    }
}

// phpcs:enable
