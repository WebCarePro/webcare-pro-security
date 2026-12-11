<?php
declare(strict_types=1);

namespace WebCareProScanner\Vault;

use WebCareProScanner\Kernel\MemoryGuard;

if (!defined('ABSPATH')) {
    exit;
}

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose, WordPress.WP.AlternativeFunctions.file_system_operations_chmod, WordPress.WP.AlternativeFunctions.file_system_operations_mkdir, WordPress.WP.AlternativeFunctions.file_system_operations_is_writable, WordPress.WP.AlternativeFunctions.rename_rename, WordPress.WP.AlternativeFunctions.unlink_unlink -- Zero-MySQL flat-file NDJSON fallback collection store outside WordPress MySQL database.

/**
 * NdjsonFallbackStore
 *
 * Transactional __halt_compiler()-guarded flat-file NDJSON collection store
 * used seamlessly whenever PHP pdo_sqlite is unavailable or local SQLite WAL
 * locking fails. Every file is prefixed with GuardedRingBuffer::PHP_GUARD_HEADER
 * and modified under exclusive flock(LOCK_EX) with atomic temp-file renames.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class NdjsonFallbackStore {

    /**
     * Append a single record to a collection and return its assigned monotonic integer ID.
     *
     * @param string               $collection
     * @param array<string, mixed> $record
     * @param int                  $maxRows Optional FIFO row cap (0 = unlimited).
     */
    public static function insert(string $collection, array $record, int $maxRows = 0): int {
        $safe = self::sanitizeCollection($collection);
        if ($safe === '') {
            return 0;
        }

        return (int) self::withLock($safe, static function (string $dir, string $dataPath, string $seqPath) use ($record, $maxRows): int {
            $seq = self::readSeq($seqPath);
            $explicitId = isset($record['id']) && is_numeric($record['id']) && (int) $record['id'] > 0
                ? (int) $record['id']
                : 0;

            if ($explicitId > 0) {
                $id  = $explicitId;
                $seq = max($seq, $id);
            } else {
                $seq++;
                $id = $seq;
            }
            $record['id'] = $id;
            if (!self::writeSeq($seqPath, $seq)) {
                return 0;
            }

            if ($maxRows > 0) {
                $rows = self::readRowsUnlocked($dataPath);
                $rows = self::replaceOrAppendById($rows, $record);
                if (count($rows) > $maxRows) {
                    $rows = array_slice($rows, -$maxRows);
                }
                return self::writeRowsUnlocked($dataPath, $rows) ? $id : 0;
            }

            if ($explicitId > 0 && is_file($dataPath)) {
                $rows = self::readRowsUnlocked($dataPath);
                $rows = self::replaceOrAppendById($rows, $record);
                return self::writeRowsUnlocked($dataPath, $rows) ? $id : 0;
            }

            return self::writeRowsUnlocked($dataPath, [$record], true) ? $id : 0;
        }, 0);
    }

    /**
     * Bulk-insert records under a single exclusive lock acquisition.
     *
     * @param string                            $collection
     * @param array<int, array<string, mixed>>  $records
     * @param int                               $maxRows Optional FIFO row cap (0 = unlimited).
     * @return int Number of inserted records.
     */
    public static function bulkInsert(string $collection, array $records, int $maxRows = 0, ?string $batchId = null): int {
        $safe = self::sanitizeCollection($collection);
        if ($safe === '' || empty($records)) {
            return 0;
        }

        return (int) self::withLock($safe, static function (string $dir, string $dataPath, string $seqPath) use ($records, $maxRows, $batchId): int {
            $existingCount = 0;
            if ($batchId !== null) {
                if ($maxRows <= 0) {
                    return 0;
                }
                foreach (self::iterateRowsUnlocked($dataPath) as $row) {
                    if (($row['storage_batch_id'] ?? null) === $batchId) {
                        return count($records);
                    }
                    $existingCount++;
                }
            }
            $seq = self::readSeq($seqPath);
            $prepared = [];
            foreach ($records as $record) {
                if (!is_array($record)) {
                    continue;
                }
                $explicitId = isset($record['id']) && is_numeric($record['id']) && (int) $record['id'] > 0
                    ? (int) $record['id']
                    : 0;
                if ($explicitId > 0) {
                    $id  = $explicitId;
                    $seq = max($seq, $id);
                } else {
                    $seq++;
                    $id = $seq;
                }
                $record['id'] = $id;
                if ($batchId !== null) {
                    $record['storage_batch_id'] = $batchId;
                }
                $prepared[]   = $record;
            }

            if (empty($prepared)) {
                return 0;
            }

            if (!self::writeSeq($seqPath, $seq)) {
                return 0;
            }

            if ($batchId !== null) {
                $rows = self::latestBatchRows($dataPath, $prepared, $existingCount, $maxRows);
                return self::writeRowsUnlocked($dataPath, $rows) ? count($prepared) : 0;
            }

            if ($maxRows > 0) {
                $rows = array_merge(self::readRowsUnlocked($dataPath), $prepared);
                if (count($rows) > $maxRows) {
                    $rows = array_slice($rows, -$maxRows);
                }
                return self::writeRowsUnlocked($dataPath, $rows) ? count($prepared) : 0;
            }

            return self::writeRowsUnlocked($dataPath, $prepared, true) ? count($prepared) : 0;
        }, 0);
    }

    /**
     * Read all records from a collection under shared lock.
     *
     * @return array<int, array<string, mixed>>
     */
    public static function all(string $collection): array {
        $safe = self::sanitizeCollection($collection);
        if ($safe === '') {
            return [];
        }

        $dir      = VaultLocator::getCollectionsDir();
        $dataPath = $dir . '/' . $safe . '.ndjson.php';
        if (!is_file($dataPath)) {
            return [];
        }

        $lockPath = $dir . '/' . $safe . '.lock';
        $lockFp   = @fopen($lockPath, 'cb');
        if ($lockFp === false) {
            return [];
        }

        try {
            return @flock($lockFp, LOCK_SH) ? self::readRowsUnlocked($dataPath) : [];
        } catch (\UnexpectedValueException $error) {
            return [];
        } finally {
            @flock($lockFp, LOCK_UN);
            @fclose($lockFp);
        }
    }

    /** @return \Generator<int, array<string, mixed>> */
    public static function iterate(string $collection): \Generator {
        $safe = self::sanitizeCollection($collection);
        if ($safe === '') {
            return;
        }
        $dir = VaultLocator::getCollectionsDir();
        $dataPath = $dir . '/' . $safe . '.ndjson.php';
        if (!is_file($dataPath)) {
            return;
        }
        $lock = @fopen($dir . '/' . $safe . '.lock', 'cb');
        if ($lock === false) {
            throw new \UnexpectedValueException('Could not open the private collection lock.');
        }
        try {
            if (!@flock($lock, LOCK_SH)) {
                throw new \UnexpectedValueException('Could not lock the private collection.');
            }
            yield from self::iterateRowsUnlocked($dataPath);
        } finally {
            @fclose($lock);
        }
    }

    /** @return \Generator<int, array<string, mixed>> */
    private static function latestBatchRows(string $path, array $prepared, int $existingCount, int $maxRows): \Generator {
        $discard = max(0, $existingCount + count($prepared) - $maxRows);
        foreach (self::iterateRowsUnlocked($path) as $row) {
            if ($discard > 0) {
                $discard--;
            } else {
                yield $row;
            }
        }
        foreach (array_slice($prepared, $discard) as $row) {
            yield $row;
        }
    }

    /**
     * Atomically load, mutate, and replace a collection file.
     *
     * @param string   $collection
     * @param callable $mutator fn(array &$rows): mixed
     * @return mixed
     */
    public static function mutate(string $collection, callable $mutator): mixed {
        $safe = self::sanitizeCollection($collection);
        if ($safe === '') {
            return 0;
        }

        return self::withLock($safe, static function (string $dir, string $dataPath) use ($mutator): mixed {
            $rows   = self::readRowsUnlocked($dataPath);
            $result = $mutator($rows);
            return self::writeRowsUnlocked($dataPath, array_values($rows)) ? $result : 0;
        }, 0);
    }

    /**
     * Truncate a collection cleanly (leaving the monotonic sequence counter intact or reset).
     */
    public static function truncate(string $collection, bool $resetSeq = false): bool {
        $safe = self::sanitizeCollection($collection);
        if ($safe === '') {
            return false;
        }

        return (bool) self::withLock($safe, static function (string $dir, string $dataPath, string $seqPath) use ($resetSeq): bool {
            return self::writeRowsUnlocked($dataPath, []) && (!$resetSeq || self::writeSeq($seqPath, 0));
        }, false);
    }

    /**
     * Execute a callback under an exclusive collection lock.
     *
     * @param callable $fn fn(string $dir, string $dataPath, string $seqPath): mixed
     */
    private static function withLock(string $safeCollection, callable $fn, mixed $fallback): mixed {
        $dir = VaultLocator::getCollectionsDir();
        if (!is_dir($dir) && !@mkdir($dir, 0750, true) && !is_dir($dir)) {
            return $fallback;
        }

        $lockPath = $dir . '/' . $safeCollection . '.lock';
        $dataPath = $dir . '/' . $safeCollection . '.ndjson.php';
        $seqPath  = $dir . '/' . $safeCollection . '.seq.php';

        $fp = @fopen($lockPath, 'cb');
        if ($fp === false) {
            return $fallback;
        }

        try {
            if (!@flock($fp, LOCK_EX)) {
                return $fallback;
            }
            @chmod($lockPath, 0600);
            return $fn($dir, $dataPath, $seqPath);
        } catch (\UnexpectedValueException $error) {
            return $fallback;
        } finally {
            @flock($fp, LOCK_UN);
            @fclose($fp);
        }
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    private static function readRowsUnlocked(string $dataPath): array {
        return iterator_to_array(self::iterateRowsUnlocked($dataPath), false);
    }

    /** @return \Generator<int, array<string, mixed>> */
    private static function iterateRowsUnlocked(string $dataPath): \Generator {
        if (!is_file($dataPath)) {
            return;
        }

        $fp = @fopen($dataPath, 'rb');
        if ($fp === false) {
            throw new \UnexpectedValueException('Could not open the private collection.');
        }

        $memoryLimit = MemoryGuard::getMemoryLimitBytes();
        try {
            if (@fread($fp, GuardedRingBuffer::HEADER_LEN) !== GuardedRingBuffer::PHP_GUARD_HEADER) {
                throw new \UnexpectedValueException('Invalid private collection header.');
            }
            while (($line = fgets($fp, 262144)) !== false) {
                if ($memoryLimit > 0 && memory_get_usage(true) + max(1048576, strlen($line) * 12) >= $memoryLimit * 0.60) {
                    throw new \UnexpectedValueException('Private collection exceeds the available memory budget.');
                }
                $decoded = json_decode($line, true);
                if (!str_ends_with($line, "\n") || !is_array($decoded)) {
                    throw new \UnexpectedValueException('Invalid private collection record.');
                }
                yield $decoded;
            }
            if (!feof($fp)) {
                throw new \UnexpectedValueException('Could not finish reading the private collection.');
            }
        } finally {
            @fclose($fp);
        }
    }

    /**
     * @param iterable<int, array<string, mixed>> $rows
     */
    private static function writeRowsUnlocked(string $dataPath, iterable $rows, bool $append = false): bool {
        return self::replaceFile($dataPath, static function ($destination) use ($dataPath, $rows, $append): bool {
            if ($append && is_file($dataPath)) {
                $source = @fopen($dataPath, 'rb');
                if ($source === false) {
                    return false;
                }
                try {
                    $stat = @fstat($source);
                    $length = is_array($stat) ? (int) $stat['size'] : 0;
                    if ($length < GuardedRingBuffer::HEADER_LEN
                        || @fread($source, GuardedRingBuffer::HEADER_LEN) !== GuardedRingBuffer::PHP_GUARD_HEADER
                        || ($length > GuardedRingBuffer::HEADER_LEN && (
                            @fseek($source, -1, SEEK_END) !== 0 || @fread($source, 1) !== "\n"
                        ))
                        || !@rewind($source)
                        || @stream_copy_to_stream($source, $destination) !== $length) {
                        return false;
                    }
                } finally {
                    @fclose($source);
                }
            } elseif (@fwrite($destination, GuardedRingBuffer::PHP_GUARD_HEADER) !== GuardedRingBuffer::HEADER_LEN) {
                return false;
            }

            foreach ($rows as $row) {
                $json = json_encode($row, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
                if (!is_string($json) || strlen($json) >= 262142) {
                    return false;
                }
                $line = $json . "\n";
                if (@fwrite($destination, $line) !== strlen($line)) {
                    return false;
                }
            }
            return true;
        });
    }

    private static function replaceFile(string $path, callable $write): bool {
        $temporary = $path . '.' . bin2hex(random_bytes(8)) . '.tmp.php';
        $handle = @fopen($temporary, 'xb');
        if ($handle === false) {
            return false;
        }

        try {
            try {
                $committed = @chmod($temporary, 0600) && $write($handle) && @fflush($handle) && @fsync($handle);
            } finally {
                @fclose($handle);
            }
            return $committed && @rename($temporary, $path);
        } finally {
            if (is_file($temporary)) {
                @unlink($temporary);
            }
        }
    }

    /**
     * @param array<int, array<string, mixed>> $rows
     * @param array<string, mixed>             $record
     * @return array<int, array<string, mixed>>
     */
    private static function replaceOrAppendById(array $rows, array $record): array {
        $id = (int) ($record['id'] ?? 0);
        if ($id > 0) {
            foreach ($rows as $idx => $existing) {
                if ((int) ($existing['id'] ?? 0) === $id) {
                    $rows[$idx] = $record;
                    return $rows;
                }
            }
        }
        $rows[] = $record;
        return $rows;
    }

    private static function readSeq(string $seqPath): int {
        if (!is_file($seqPath)) {
            return 0;
        }
        $raw = @file_get_contents($seqPath, false, null, 0, 96);
        $value = is_string($raw) ? substr($raw, GuardedRingBuffer::HEADER_LEN) : '';
        if (!is_string($raw) || !str_starts_with($raw, GuardedRingBuffer::PHP_GUARD_HEADER) || !ctype_digit($value)) {
            throw new \UnexpectedValueException('Invalid private collection sequence.');
        }
        return (int) $value;
    }

    private static function writeSeq(string $seqPath, int $seq): bool {
        $bytes = GuardedRingBuffer::PHP_GUARD_HEADER . (string) max(0, $seq);
        return self::replaceFile($seqPath, static fn($handle): bool => @fwrite($handle, $bytes) === strlen($bytes));
    }

    private static function sanitizeCollection(string $collection): string {
        $clean = strtolower(preg_replace('/[^a-z0-9_]/i', '', $collection) ?? '');
        return substr($clean, 0, 32);
    }
}

// phpcs:enable
