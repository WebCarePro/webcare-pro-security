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
 * Transactional flat-file NDJSON collection store
 * used seamlessly whenever PHP pdo_sqlite is unavailable or local SQLite WAL
 * locking fails. Data files carry GuardedRingBuffer::DATA_HEADER. Writers
 * hold an exclusive collection lock. Appends journal the prior length;
 * replacements publish through atomic temp-file renames.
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

        return (int) self::withLock($safe, static function (string $dir, string $dataPath, string $seqPath) use ($safe, $record, $maxRows): int {
            // Match the unique scan operation constraint under the same lock that appends the row.
            if ($safe === 'scans' && isset($record['operation_id'])) {
                foreach (self::iterateRowsUnlocked($dataPath) as $existing) {
                    if (($existing['operation_id'] ?? null) === $record['operation_id']) {
                        return 0;
                    }
                }
            }
            $seq = self::readCheckpoint($seqPath);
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
            if (!self::writeCheckpoint($seqPath, $seq)) {
                return 0;
            }

            if ($maxRows > 0 || $explicitId > 0) {
                $existingCount = 0;
                $replaceIndex = null;
                foreach (self::iterateRowsUnlocked($dataPath) as $row) {
                    if ($explicitId > 0 && $replaceIndex === null && (int) ($row['id'] ?? 0) === $explicitId) {
                        $replaceIndex = $existingCount;
                    }
                    ++$existingCount;
                }
                if ($replaceIndex !== null || ($maxRows > 0 && $existingCount >= $maxRows)) {
                    $rows = self::latestBatchRows($dataPath, [$record], $existingCount, $maxRows, $replaceIndex);
                    return self::writeRowsUnlocked($dataPath, $rows) ? $id : 0;
                }
            }

            return self::writeRowsUnlocked($dataPath, [$record], true) ? $id : 0;
        }, 0);
    }

    /**
     * Bulk-insert records under a single exclusive lock acquisition.
     *
     * @param string                            $collection
     * @param array<int, mixed> $records Each input must be a row. Reject the batch on invalid input.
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
            if ($maxRows > 0 || $batchId !== null) {
                foreach (self::iterateRowsUnlocked($dataPath) as $row) {
                    if ($batchId !== null && ($row['storage_batch_id'] ?? null) === $batchId) {
                        return count($records);
                    }
                    $existingCount++;
                }
            }
            $seq = self::readCheckpoint($seqPath);
            $prepared = [];
            foreach ($records as $record) {
                if (!is_array($record)) {
                    return 0;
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

            if (!self::writeCheckpoint($seqPath, $seq)) {
                return 0;
            }

            if ($maxRows > 0 && $existingCount + count($prepared) > $maxRows) {
                $rows = self::latestBatchRows($dataPath, $prepared, $existingCount, $maxRows);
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
        try {
            return iterator_to_array(self::iterate($collection), false);
        } catch (\UnexpectedValueException $error) {
            return [];
        }
    }

    /** @param resource $handle */
    private static function acquireLock($handle, int $mode): bool {
        $deadline = hrtime(true) + 500_000_000;
        do {
            if (@flock($handle, $mode | LOCK_NB, $busy)) {
                return true;
            }
            if (!$busy) {
                return false;
            }
            usleep(5_000);
        } while (hrtime(true) < $deadline);
        return false;
    }

    /** @return \Generator<int, array<string, mixed>> */
    public static function iterate(string $collection): \Generator {
        $safe = self::sanitizeCollection($collection);
        if ($safe === '') {
            return;
        }
        $dir = VaultLocator::getCollectionsDir();
        $dataPath = $dir . '/' . $safe . '.ndjson';
        clearstatcache(true, $dataPath);
        if (!is_file($dataPath) && !self::hasPendingAppend($dataPath)) {
            return;
        }
        $lock = @fopen($dir . '/' . $safe . '.lock', 'cb');
        if ($lock === false) {
            throw new \UnexpectedValueException('Could not open the private collection lock.');
        }
        try {
            if (!self::acquireLock($lock, LOCK_SH)) {
                throw new \UnexpectedValueException('Could not lock the private collection.');
            }
            if (self::hasPendingAppend($dataPath)) {
                // Release before acquiring an exclusive lock so two readers can never deadlock upgrading.
                if (!@flock($lock, LOCK_UN) || !self::acquireLock($lock, LOCK_EX)) {
                    throw new \UnexpectedValueException('Could not lock the private collection for recovery.');
                }
                self::recoverPendingAppend($dataPath);
            }
            yield from self::iterateRowsUnlocked($dataPath);
        } finally {
            @fclose($lock);
        }
    }

    /** @return \Generator<int, array<string, mixed>> */
    private static function latestBatchRows(
        string $path,
        array $prepared,
        int $existingCount,
        int $maxRows,
        ?int $replaceIndex = null
    ): \Generator {
        $total = $existingCount + ($replaceIndex === null ? count($prepared) : 0);
        $discard = $maxRows > 0 ? max(0, $total - $maxRows) : 0;
        foreach (self::iterateRowsUnlocked($path) as $index => $row) {
            if ($index >= $discard) {
                yield $index === $replaceIndex ? $prepared[0] : $row;
            }
        }
        if ($replaceIndex === null) {
            foreach ($prepared as $index => $row) {
                if ($index + $existingCount >= $discard) {
                    yield $row;
                }
            }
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
            return self::writeRowsUnlocked($dataPath, []) && (!$resetSeq || self::writeCheckpoint($seqPath, 0));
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
        $dataPath = $dir . '/' . $safeCollection . '.ndjson';
        $seqPath  = $dir . '/' . $safeCollection . '.sequence';

        $fp = @fopen($lockPath, 'cb');
        if ($fp === false) {
            return $fallback;
        }

        try {
            if (!self::acquireLock($fp, LOCK_EX)) {
                return $fallback;
            }
            @chmod($lockPath, 0600);
            self::recoverPendingAppend($dataPath);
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
        clearstatcache(true, $dataPath);
        if (!is_file($dataPath)) {
            return;
        }

        $fp = @fopen($dataPath, 'rb');
        if ($fp === false) {
            throw new \UnexpectedValueException('Could not open the private collection.');
        }

        $memoryLimit = MemoryGuard::getMemoryLimitBytes();
        try {
            if (@fread($fp, GuardedRingBuffer::HEADER_LEN) !== GuardedRingBuffer::DATA_HEADER) {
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
        if ($append && is_file($dataPath)) {
            return self::appendRowsUnlocked($dataPath, $rows);
        }
        return self::replaceFile($dataPath, static fn($destination): bool =>
            @fwrite($destination, GuardedRingBuffer::DATA_HEADER) === GuardedRingBuffer::HEADER_LEN
            && self::writeRecords($destination, $rows)
        );
    }

    /** @param iterable<int, array<string, mixed>> $rows */
    private static function appendRowsUnlocked(string $dataPath, iterable $rows): bool {
        $destination = @fopen($dataPath, 'r+b');
        if ($destination === false) {
            return false;
        }
        $pendingPath = $dataPath . '.pending';
        try {
            $stat = @fstat($destination);
            $length = is_array($stat) ? (int) $stat['size'] : 0;
            if (!self::seekToRecordBoundary($destination, $length) || !self::writeCheckpoint($pendingPath, $length)) {
                return false;
            }
            $written = self::writeRecords($destination, $rows) && @fflush($destination) && @fsync($destination);
        } finally {
            @fclose($destination);
        }

        // Removing the checkpoint publishes the full batch. Before this point a recovery discards its tail.
        if ($written && @unlink($pendingPath)) {
            return true;
        }
        self::recoverPendingAppend($dataPath);
        return false;
    }

    private static function hasPendingAppend(string $dataPath): bool {
        $pendingPath = $dataPath . '.pending';
        clearstatcache(true, $pendingPath);
        return is_file($pendingPath);
    }

    /** Recover only under the exclusive collection lock. */
    private static function recoverPendingAppend(string $dataPath): void {
        if (!self::hasPendingAppend($dataPath)) {
            return;
        }
        $pendingPath = $dataPath . '.pending';
        $length = self::readCheckpoint($pendingPath);
        $file = @fopen($dataPath, 'r+b');
        if ($file === false) {
            throw new \UnexpectedValueException('Could not open the private collection for recovery.');
        }
        try {
            $recovered = self::seekToRecordBoundary($file, $length) && @ftruncate($file, $length)
                && @fflush($file) && @fsync($file);
        } finally {
            @fclose($file);
        }
        if (!$recovered || !@unlink($pendingPath)) {
            throw new \UnexpectedValueException('Could not recover the interrupted private collection append.');
        }
    }

    /** @param resource $file */
    private static function seekToRecordBoundary($file, int $length): bool {
        return $length >= GuardedRingBuffer::HEADER_LEN
            && @fread($file, GuardedRingBuffer::HEADER_LEN) === GuardedRingBuffer::DATA_HEADER
            && @fseek($file, $length - 1, SEEK_SET) === 0
            && @fread($file, 1) === "\n"
            && @fseek($file, $length, SEEK_SET) === 0;
    }

    /**
     * @param resource $destination
     * @param iterable<int, array<string, mixed>> $rows
     */
    private static function writeRecords($destination, iterable $rows): bool {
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
    }

    private static function replaceFile(string $path, callable $write): bool {
        $temporary = $path . '.' . bin2hex(random_bytes(8)) . '.tmp';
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

    private static function readCheckpoint(string $path): int {
        clearstatcache(true, $path);
        if (!is_file($path)) {
            return 0;
        }
        $raw = @file_get_contents($path, false, null, 0, 96);
        $value = is_string($raw) ? substr($raw, GuardedRingBuffer::HEADER_LEN) : '';
        if (!is_string($raw) || !str_starts_with($raw, GuardedRingBuffer::DATA_HEADER) || !ctype_digit($value)) {
            throw new \UnexpectedValueException('Invalid private collection checkpoint.');
        }
        return (int) $value;
    }

    private static function writeCheckpoint(string $path, int $value): bool {
        $bytes = GuardedRingBuffer::DATA_HEADER . (string) max(0, $value);
        return self::replaceFile($path, static fn($handle): bool => @fwrite($handle, $bytes) === strlen($bytes));
    }

    private static function sanitizeCollection(string $collection): string {
        $clean = strtolower(preg_replace('/[^a-z0-9_]/i', '', $collection) ?? '');
        return substr($clean, 0, 32);
    }
}

// phpcs:enable
