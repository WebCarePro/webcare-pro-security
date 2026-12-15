<?php
declare(strict_types=1);

namespace WebCareProScanner\Vault;

if (!defined('ABSPATH')) {
    exit;
}

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose, WordPress.WP.AlternativeFunctions.file_system_operations_chmod, WordPress.WP.AlternativeFunctions.file_system_operations_mkdir, WordPress.WP.AlternativeFunctions.file_system_operations_is_writable, WordPress.WP.AlternativeFunctions.rename_rename, WordPress.WP.AlternativeFunctions.unlink_unlink -- Zero-MySQL sharded flock ring buffer outside WordPress MySQL database.

/**
 * GuardedRingBuffer
 *
 * Lock-sharded hot-path append-only ring buffer prefixed with a 59-byte
 * Ring files are data-only and must stay in the private vault outside the document root.
 */
final class GuardedRingBuffer {

    public const string DATA_HEADER       = "WebCare Pro Security private data v1----------------------\n";
    public const int    HEADER_LEN             = 59;
    public const int    DEFAULT_MAX_SHARD_BYTES = 2097152; // 2 MB per shard (16 MB max across 8 shards)

    /**
     * Append a single structured event to a PID-sharded .ring stream.
     *
     * @param string               $stream        Stream name (e.g. 'waf', 'activity', 'cron').
     * @param array<string, mixed> $event         JSON-serializable event record.
     * @param int                  $shards        Number of concurrent shards (8 for hot WAF traffic).
     * @param string|null          $ringDir       Optional override directory.
     * @param int                  $maxShardBytes Hard byte cap per shard before atomic rotation.
     */
    public static function append(
        string $stream,
        array $event,
        int $shards = 8,
        ?string $ringDir = null,
        int $maxShardBytes = self::DEFAULT_MAX_SHARD_BYTES
    ): bool {
        $safeStream = self::sanitizeStreamName($stream);
        if ($safeStream === '') {
            return false;
        }

        $dir = $ringDir !== null && $ringDir !== ''
            ? rtrim(str_replace('\\', '/', $ringDir), '/')
            : VaultLocator::getRingsDir();

        if (!is_dir($dir) && !@mkdir($dir, 0750, true) && !is_dir($dir)) {
            return false;
        }

        $shardCount = max(1, min(32, $shards));
        $pid        = function_exists('getmypid') ? (int) getmypid() : 0;
        $shardId    = $shardCount > 1 ? (abs($pid) % $shardCount) : 0;
        $filePath   = $dir . '/' . $safeStream . '-' . $shardId . '.ring';

        $json = json_encode($event, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if (!is_string($json) || $json === '') {
            return false;
        }

        $payload  = str_replace(["\r", "\n"], ' ', $json) . "\n";
        $writeLen = strlen($payload);
        $maxBytes = max(self::HEADER_LEN + 256, $maxShardBytes);

        $lock = self::lockShard($filePath);
        if ($lock === false) {
            return false;
        }
        try {
            return self::appendLocked($filePath, $payload, $writeLen, $maxBytes, $safeStream === 'waf');
        } finally {
            @fclose($lock);
        }
    }

    private static function appendLocked(string $filePath, string $payload, int $writeLen, int $maxBytes, bool $durable): bool {
        $fp = @fopen($filePath, 'cb+');
        if ($fp === false) {
            return false;
        }

        try {
            if (!@flock($fp, LOCK_EX)) {
                return false;
            }
            @chmod($filePath, 0600);

            $stat = @fstat($fp);
            $size = is_array($stat) ? (int) ($stat['size'] ?? 0) : 0;

            if ($size < self::HEADER_LEN) {
                @ftruncate($fp, 0);
                @rewind($fp);
                if (@fwrite($fp, self::DATA_HEADER) !== self::HEADER_LEN) {
                    return false;
                }
                $size = self::HEADER_LEN;
            }

            if (($size + $writeLen) > $maxBytes) {
                $previous = substr($filePath, 0, -strlen('.ring')) . '.prev.ring';
                if (($durable && is_file($previous)) || !@fflush($fp)) {
                    return false;
                }
                @fclose($fp);
                $fp = null;

                return @rename($filePath, $previous) && self::initFreshShard($filePath, $payload);
            }

            if (@fseek($fp, 0, SEEK_END) !== 0) {
                return false;
            }

            if (@fwrite($fp, $payload) === $writeLen && @fflush($fp)) {
                return true;
            }
            @ftruncate($fp, $size);
            return false;
        } finally {
            if (is_resource($fp)) {
                @fflush($fp);
                @flock($fp, LOCK_UN);
                @fclose($fp);
            }
        }
    }

    /**
     * Read recent events from active and rotated ring shards for a stream (newest first).
     *
     * @param string        $stream
     * @param int           $limit
     * @param callable|null $filter Optional filter fn(array $row): bool.
     * @param string|null   $ringDir
     * @return array<int, array<string, mixed>>
     */
    public static function readRecent(
        string $stream,
        int $limit = 100,
        ?callable $filter = null,
        ?string $ringDir = null
    ): array {
        $safeStream = self::sanitizeStreamName($stream);
        if ($safeStream === '') {
            return [];
        }

        $dir = $ringDir !== null && $ringDir !== ''
            ? rtrim(str_replace('\\', '/', $ringDir), '/')
            : VaultLocator::getRingsDir();

        if (!is_dir($dir)) {
            return [];
        }

        $files = array_merge(
            glob($dir . '/' . $safeStream . '-*.ring') ?: [],
            glob($dir . '/' . $safeStream . '-*.prev.ring') ?: []
        );

        $rows = [];
        $seq  = 0;
        foreach (array_unique($files) as $file) {
            if (!is_file($file) || !is_readable($file)) {
                continue;
            }
            $parsed = self::readFileLines($file);
            foreach ($parsed as $row) {
                if ($filter !== null && !$filter($row)) {
                    continue;
                }
                $row['__seq'] = $seq++;
                $rows[]       = $row;
            }
        }

        usort($rows, static function (array $a, array $b): int {
            $ta = (string) ($a['created_at_gmt'] ?? $a['created_at'] ?? $a['ts'] ?? '');
            $tb = (string) ($b['created_at_gmt'] ?? $b['created_at'] ?? $b['ts'] ?? '');
            $cmp = strcmp($tb, $ta);
            if ($cmp !== 0) {
                return $cmp;
            }
            return ((int) ($b['__seq'] ?? 0)) <=> ((int) ($a['__seq'] ?? 0));
        });

        $out = [];
        $cap = max(1, $limit);
        foreach (array_slice($rows, 0, $cap) as $row) {
            unset($row['__seq']);
            $out[] = $row;
        }

        return $out;
    }

    /**
     * Atomically claim non-empty shards for compaction/drain by renaming to .draining.
     *
     * @return array<int, string> Claimed draining file paths.
     */
    public static function claimShardsForDrain(string $stream, ?string $ringDir = null): array {
        $safeStream = self::sanitizeStreamName($stream);
        if ($safeStream === '') {
            return [];
        }

        $dir = $ringDir !== null && $ringDir !== ''
            ? rtrim(str_replace('\\', '/', $ringDir), '/')
            : VaultLocator::getRingsDir();

        if (!is_dir($dir)) {
            return [];
        }

        $claimed = [];
        for ($shard = 0; $shard < 32; $shard++) {
            $base = $dir . '/' . $safeStream . '-' . $shard;
            $active = $base . '.ring';
            $previous = $base . '.prev.ring';
            $pending = glob($base . '.*.draining') ?: [];
            if (!is_file($active) && !is_file($previous) && !$pending) {
                continue;
            }
            $lock = self::lockShard($active);
            if ($lock === false) {
                continue;
            }
            try {
                clearstatcache();
                $pending = glob($base . '.*.draining') ?: [];
                foreach ($pending as $file) {
                    $claimed[] = $file;
                }
                if (!$pending) {
                    foreach ([$previous, $active] as $source) {
                        $draining = $base . '.' . bin2hex(random_bytes(12)) . '.draining';
                        if (@filesize($source) > self::HEADER_LEN && @rename($source, $draining)) {
                            $claimed[] = $draining;
                        }
                    }
                }
            } finally {
                @fclose($lock);
            }
        }

        return $claimed;
    }

    /**
     * Read and decode JSON lines from a ring or claimed draining file.
     *
     * @return array<int, array<string, mixed>>
     */
    /** @return \Generator<int, array<string, mixed>> */
    public static function streamClaimedEvents(string $filePath): \Generator {
        $handle = @fopen($filePath, 'rb');
        if ($handle === false) {
            throw new \RuntimeException('Could not open the claimed event shard.');
        }
        try {
            if (@fread($handle, self::HEADER_LEN) !== self::DATA_HEADER) {
                throw new \RuntimeException('Invalid event shard header.');
            }
            while (($line = fgets($handle, 131072)) !== false) {
                $event = json_decode($line, true);
                if (!is_array($event) || !str_ends_with($line, "\n")) {
                    throw new \RuntimeException('Invalid event shard record.');
                }
                yield $event;
            }
            if (!feof($handle)) {
                throw new \RuntimeException('Could not finish reading the claimed event shard.');
            }
        } finally {
            @fclose($handle);
        }
    }

    public static function readFileLines(string $filePath): array {
        if (!is_file($filePath)) {
            return [];
        }

        $fp = @fopen($filePath, 'rb');
        if ($fp === false) {
            return [];
        }

        $rows = [];
        try {
            if (!@flock($fp, LOCK_SH)) {
                return [];
            }

            $stat = @fstat($fp);
            $size = is_array($stat) ? (int) ($stat['size'] ?? 0) : 0;
            if ($size <= self::HEADER_LEN) {
                return [];
            }

            if (@fseek($fp, self::HEADER_LEN, SEEK_SET) !== 0) {
                return [];
            }

            while (!feof($fp)) {
                $line = fgets($fp, 131072);
                if (!is_string($line)) {
                    break;
                }
                $line = trim($line);
                if ($line === '' || !json_validate($line)) {
                    continue;
                }
                $decoded = json_decode($line, true);
                if (is_array($decoded)) {
                    $rows[] = $decoded;
                }
            }
        } finally {
            @flock($fp, LOCK_UN);
            @fclose($fp);
        }

        return $rows;
    }

    /**
     * Count currently buffered events across active and rotated shards for a stream.
     */
    public static function countBufferedEvents(string $stream, ?string $ringDir = null): int {
        $safeStream = self::sanitizeStreamName($stream);
        if ($safeStream === '') {
            return 0;
        }

        $dir = $ringDir !== null && $ringDir !== ''
            ? rtrim(str_replace('\\', '/', $ringDir), '/')
            : VaultLocator::getRingsDir();

        if (!is_dir($dir)) {
            return 0;
        }

        $files = array_merge(
            glob($dir . '/' . $safeStream . '-*.ring') ?: [],
            glob($dir . '/' . $safeStream . '-*.prev.ring') ?: []
        );

        $count = 0;
        foreach (array_unique($files) as $file) {
            $count += count(self::readFileLines($file));
        }
        return $count;
    }

    /**
     * Resolve the active PID-hashed shard file path for a stream.
     */
    public static function getActiveShardPath(string $stream, int $shards = 8, ?string $ringDir = null): string {
        $safeStream = self::sanitizeStreamName($stream);
        if ($safeStream === '') {
            return '';
        }
        $dir = $ringDir !== null && $ringDir !== ''
            ? rtrim(str_replace('\\', '/', $ringDir), '/')
            : VaultLocator::getRingsDir();
        $shardCount = max(1, min(32, $shards));
        $pid        = function_exists('getmypid') ? (int) getmypid() : 0;
        $shardId    = $shardCount > 1 ? (abs($pid) % $shardCount) : 0;
        return $dir . '/' . $safeStream . '-' . $shardId . '.ring';
    }

    /**
     * Purge all active, rotated, and draining ring files for a stream.
     */
    public static function purgeStream(string $stream, ?string $ringDir = null): bool {
        $safeStream = self::sanitizeStreamName($stream);
        if ($safeStream === '') {
            return false;
        }
        $dir = $ringDir !== null && $ringDir !== ''
            ? rtrim(str_replace('\\', '/', $ringDir), '/')
            : VaultLocator::getRingsDir();
        if (is_link($dir) || !is_dir($dir)) {
            return false;
        }

        // Keep the stable lock files so concurrent writers still use the same locks.
        for ($shard = 0; $shard < 32; $shard++) {
            $base = $dir . '/' . $safeStream . '-' . $shard;
            $active = $base . '.ring';
            if (!is_file($active) && !is_file($base . '.prev.ring') && glob($base . '.*.draining') === []) {
                continue;
            }
            if (is_link($active . '.lock')) {
                return false;
            }
            $lock = self::lockShard($active, true);
            if (!$lock) {
                return false;
            }
            try {
                $pending = glob($base . '.*.draining');
                if ($pending === false) {
                    return false;
                }
                foreach (array_merge([$active, $base . '.prev.ring'], $pending) as $file) {
                    if (is_link($file)) {
                        return false;
                    }
                    if (is_file($file)) {
                        wp_delete_file($file);
                        clearstatcache(true, $file);
                        if (file_exists($file)) {
                            return false;
                        }
                    }
                }
            } finally {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Release the shard lock.
                fclose($lock);
            }
        }
        return true;
    }

    /** @return resource|false */
    private static function lockShard(string $activePath, bool $nonBlocking = false) {
        $lockPath = $activePath . '.lock';
        $lock = @fopen($lockPath, 'cb');
        if ($lock === false) {
            return false;
        }
        if (!@flock($lock, $nonBlocking ? LOCK_EX | LOCK_NB : LOCK_EX)) {
            @fclose($lock);
            return false;
        }
        @chmod($lockPath, 0600);
        return $lock;
    }

    private static function initFreshShard(string $filePath, string $payload): bool {
        $fp = @fopen($filePath, 'cb');
        if ($fp === false) {
            return false;
        }

        try {
            if (!@flock($fp, LOCK_EX)) {
                return false;
            }
            @chmod($filePath, 0600);
            $buf = self::DATA_HEADER . $payload;
            @ftruncate($fp, 0);
            @rewind($fp);
            return @fwrite($fp, $buf) === strlen($buf);
        } finally {
            @fflush($fp);
            @flock($fp, LOCK_UN);
            @fclose($fp);
        }
    }

    private static function sanitizeStreamName(string $stream): string {
        $clean = strtolower(preg_replace('/[^a-z0-9_-]/i', '', $stream) ?? '');
        return substr($clean, 0, 32);
    }
}

// phpcs:enable
