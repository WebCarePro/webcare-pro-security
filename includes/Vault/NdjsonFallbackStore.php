<?php
declare(strict_types=1);

namespace WebCareProScanner\Vault;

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
            self::writeSeq($seqPath, $seq);

            if ($maxRows > 0) {
                $rows = self::readRowsUnlocked($dataPath);
                $rows = self::replaceOrAppendById($rows, $record);
                if (count($rows) > $maxRows) {
                    $rows = array_slice($rows, -$maxRows);
                }
                self::writeRowsUnlocked($dataPath, $rows);
                return $id;
            }

            if ($explicitId > 0 && is_file($dataPath)) {
                $rows = self::readRowsUnlocked($dataPath);
                $rows = self::replaceOrAppendById($rows, $record);
                self::writeRowsUnlocked($dataPath, $rows);
                return $id;
            }

            self::appendRowUnlocked($dataPath, $record);
            return $id;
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
    public static function bulkInsert(string $collection, array $records, int $maxRows = 0): int {
        $safe = self::sanitizeCollection($collection);
        if ($safe === '' || empty($records)) {
            return 0;
        }

        return (int) self::withLock($safe, static function (string $dir, string $dataPath, string $seqPath) use ($records, $maxRows): int {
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
                $prepared[]   = $record;
            }

            if (empty($prepared)) {
                return 0;
            }

            self::writeSeq($seqPath, $seq);

            if ($maxRows > 0) {
                $rows = array_merge(self::readRowsUnlocked($dataPath), $prepared);
                if (count($rows) > $maxRows) {
                    $rows = array_slice($rows, -$maxRows);
                }
                self::writeRowsUnlocked($dataPath, $rows);
                return count($prepared);
            }

            self::appendRowsUnlocked($dataPath, $prepared);
            return count($prepared);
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
            return self::readRowsUnlocked($dataPath);
        }

        try {
            @flock($lockFp, LOCK_SH);
            return self::readRowsUnlocked($dataPath);
        } finally {
            @flock($lockFp, LOCK_UN);
            @fclose($lockFp);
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
            self::writeRowsUnlocked($dataPath, array_values($rows));
            return $result;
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
            self::writeRowsUnlocked($dataPath, []);
            if ($resetSeq) {
                self::writeSeq($seqPath, 0);
            }
            return true;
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
        } finally {
            @flock($fp, LOCK_UN);
            @fclose($fp);
        }
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    private static function readRowsUnlocked(string $dataPath): array {
        if (!is_file($dataPath)) {
            return [];
        }

        $fp = @fopen($dataPath, 'rb');
        if ($fp === false) {
            return [];
        }

        $rows = [];
        try {
            $stat = @fstat($fp);
            $size = is_array($stat) ? (int) ($stat['size'] ?? 0) : 0;
            if ($size <= GuardedRingBuffer::HEADER_LEN) {
                return [];
            }
            if (@fseek($fp, GuardedRingBuffer::HEADER_LEN, SEEK_SET) !== 0) {
                return [];
            }
            while (!feof($fp)) {
                $line = fgets($fp, 262144);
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
            @fclose($fp);
        }

        return $rows;
    }

    /**
     * @param array<string, mixed> $record
     */
    private static function appendRowUnlocked(string $dataPath, array $record): void {
        self::appendRowsUnlocked($dataPath, [$record]);
    }

    /**
     * @param array<int, array<string, mixed>> $records
     */
    private static function appendRowsUnlocked(string $dataPath, array $records): void {
        $buffer = '';
        foreach ($records as $record) {
            $json = json_encode($record, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            if (!is_string($json) || $json === '') {
                continue;
            }
            $buffer .= str_replace(["\r", "\n"], ' ', $json) . "\n";
        }

        if ($buffer === '') {
            return;
        }

        $fp = @fopen($dataPath, 'cb+');
        if ($fp === false) {
            return;
        }

        try {
            $stat = @fstat($fp);
            $size = is_array($stat) ? (int) ($stat['size'] ?? 0) : 0;
            if ($size < GuardedRingBuffer::HEADER_LEN) {
                @ftruncate($fp, 0);
                @rewind($fp);
                @fwrite($fp, GuardedRingBuffer::PHP_GUARD_HEADER);
            } else {
                @fseek($fp, 0, SEEK_END);
            }
            @fwrite($fp, $buffer);
            @fflush($fp);
            @chmod($dataPath, 0600);
        } finally {
            @fclose($fp);
        }
    }

    /**
     * @param array<int, array<string, mixed>> $rows
     */
    private static function writeRowsUnlocked(string $dataPath, array $rows): void {
        $tmpPath = $dataPath . '.' . bin2hex(random_bytes(4)) . '.tmp.php';
        $fp      = @fopen($tmpPath, 'wb');
        if ($fp === false) {
            return;
        }

        $ok = true;
        try {
            if (@fwrite($fp, GuardedRingBuffer::PHP_GUARD_HEADER) !== GuardedRingBuffer::HEADER_LEN) {
                $ok = false;
            }
            if ($ok) {
                foreach ($rows as $row) {
                    $json = json_encode($row, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
                    if (!is_string($json) || $json === '') {
                        continue;
                    }
                    $line = str_replace(["\r", "\n"], ' ', $json) . "\n";
                    if (@fwrite($fp, $line) !== strlen($line)) {
                        $ok = false;
                        break;
                    }
                }
            }
            @fflush($fp);
        } finally {
            @fclose($fp);
        }

        if (!$ok) {
            @unlink($tmpPath);
            return;
        }

        @chmod($tmpPath, 0600);
        if (!@rename($tmpPath, $dataPath)) {
            // Windows cross-handle fallback if destination exists
            @unlink($dataPath);
            if (!@rename($tmpPath, $dataPath)) {
                @unlink($tmpPath);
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
        $raw = @file_get_contents($seqPath);
        if (!is_string($raw) || strlen($raw) <= GuardedRingBuffer::HEADER_LEN) {
            return 0;
        }
        $val = trim(substr($raw, GuardedRingBuffer::HEADER_LEN));
        return ctype_digit($val) ? (int) $val : 0;
    }

    private static function writeSeq(string $seqPath, int $seq): void {
        $fp = @fopen($seqPath, 'cb+');
        if ($fp === false) {
            return;
        }
        try {
            @ftruncate($fp, 0);
            @rewind($fp);
            @fwrite($fp, GuardedRingBuffer::PHP_GUARD_HEADER . (string) max(0, $seq));
            @fflush($fp);
            @chmod($seqPath, 0600);
        } finally {
            @fclose($fp);
        }
    }

    private static function sanitizeCollection(string $collection): string {
        $clean = strtolower(preg_replace('/[^a-z0-9_]/i', '', $collection) ?? '');
        return substr($clean, 0, 32);
    }
}

// phpcs:enable
