<?php
declare(strict_types=1);

namespace WebCareProScanner\Scanner;

use WebCareProScanner\Findings\Finding;
use WebCareProScanner\Integrity\KnownVendorManifest;
use WebCareProScanner\Vault\GuardedRingBuffer;
use WebCareProScanner\Vault\SecretVault;
use WebCareProScanner\Vault\VaultLocator;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * ScanIndex (`WCPSCAN3`)
 *
 * Constant-memory 64-byte binary incremental scan baseline stored inside the private Vault
 * (`scanner/scan-index.idx`, prefixed by the 59-byte `DATA_HEADER`).
 *
 * Binary layout:
 *   - Offset 0..58   (59 B): `GuardedRingBuffer::DATA_HEADER`
 *   - Offset 59..122 (64 B): Header: magic `"WCPSCAN3"` (8 B) + engine_epoch (4 B BE)
 *                            + record_count (4 B BE) + built_at_ts (8 B BE)
 *                            + scan_seq (8 B BE) + hmac_sha256 (32 B raw)
 *   - Offset 123+  (N*64 B): Sorted 64-byte records: path_key96 (12 B) + mtime_sec (8 B BE)
 *                            + size_low32 (4 B BE) + inode_low32 (4 B BE) + perms_mode (2 B BE)
 *                            + verdict (1 B) + flags (1 B) + sha256_raw (32 B raw)
 *
 * Implements Level-1 `lstat()` fast-skip (0 disk reads), 5% rolling anti-timestomp SHA-256
 * canary verification, Level-2 content-hash fast-skip, and constant-RAM external K-way merge
 * queue sorting (`8,192`-entry runs merged via `\SplMinHeap`).
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class ScanIndex {

    public const string MAGIC           = 'WCPSCAN3';
    public const int GUARD_LEN          = GuardedRingBuffer::HEADER_LEN; // 59
    public const int HEADER_BYTES       = 64;
    public const int RECORD_BYTES       = 64;
    public const int DATA_OFFSET        = self::GUARD_LEN + self::HEADER_BYTES; // 123
    public const int CANARY_MODULO      = 20; // 5% rolling anti-timestomp SHA-256 canary
    public const int EXT_SORT_RUN_SIZE  = 8192; // ~512 KB bounded external sort run

    public const int VERDICT_CLEAN_VERIFIED  = 1;
    public const int VERDICT_CLEAN_ECOSYSTEM = 2;
    public const int VERDICT_FLAGGED         = 3;
    public const int VERDICT_PARTIAL         = 4;

    public const string INDEX_FILENAME = 'scan-index.idx';
    public const string QUEUE_EOF      = '__WEBCARE_WCPSCAN3_EOF__';

    /** @var resource|null */
    private $readHandle = null;

    private int $engineEpoch = 0;
    private int $recordCount = 0;
    private int $builtAtTs   = 0;
    private int $scanSeq     = 0;
    private bool $valid      = false;
    private int $cursorIdx   = 0;
    private ?string $cursorKey = null;
    /** @var array<string, mixed>|null */
    private ?array $cursorRec = null;

    public function __destruct() {
        $this->close();
    }

    /**
     * Resolve default absolute path to `scanner/scan-index.idx`.
     */
    public static function getIndexPath(): string {
        return rtrim(VaultLocator::getScannerDir(), '/\\') . '/' . self::INDEX_FILENAME;
    }

    /**
     * Compute deterministic 96-bit (12 raw bytes) sort key for a normalized relative path.
     */
    public static function pathKey96(string $normalizedRelPath): string {
        $clean = ltrim(str_replace('\\', '/', $normalizedRelPath), '/');
        return substr(hash('sha256', $clean, true), 0, 12);
    }

    /**
     * Normalize an absolute path relative to $rootDir for portable `path_key96` indexing.
     */
    public static function toRelativePath(string $absPath, string $rootDir): string {
        $normAbs  = str_replace('\\', '/', $absPath);
        $normRoot = rtrim(str_replace('\\', '/', $rootDir), '/');
        if ($normRoot !== '' && str_starts_with($normAbs, $normRoot . '/')) {
            return ltrim(substr($normAbs, strlen($normRoot) + 1), '/');
        }
        return ltrim($normAbs, '/');
    }

    /**
     * Compute unsigned 32-bit engine epoch reflecting rule version + signed intelligence & selective stack digests.
     */
    public static function computeEngineEpoch(?array $customOptions = null, string $scope = 'directory'): int {
        $options = $customOptions ?? [];
        unset($options['force_full_rescan']);
        ksort($options);
        $settings = \WebCareProScanner\System\SettingsManager::get_settings();
        ksort($settings);

        $parts = [
            'wcpscan3-v2',
            $scope,
            hash('sha256', serialize([$options, $settings])),
            (string) @hash_file('sha256', dirname(__DIR__) . '/System/plugin-manifest.json'),
        ];

        $ecoPath = \WebCareProScanner\Integrity\CleanEcosystemFilter::resolve_index_path();
        if ($ecoPath !== '' && is_file($ecoPath)) {
            $parts[] = 'eco:' . (int) @filesize($ecoPath) . ':' . (int) @filemtime($ecoPath);
            $ecoSig  = $ecoPath . '.sig';
            if (is_file($ecoSig)) {
                $parts[] = trim((string) @file_get_contents($ecoSig));
            }
        }

        $weightsPath = QuorumScorer::resolveWeightsPath();
        if ($weightsPath !== '' && is_file($weightsPath)) {
            $parts[] = 'w:' . (int) @filesize($weightsPath) . ':' . (int) @filemtime($weightsPath);
            $wSig    = $weightsPath . '.sig';
            if (is_file($wSig)) {
                $parts[] = trim((string) @file_get_contents($wSig));
            }
        }

        $modelPath = QuorumScorer::resolveGbdtModelPath();
        if ($modelPath !== '' && is_file($modelPath)) {
            $parts[] = 'gbdt:' . (int) @filesize($modelPath) . ':' . (int) @filemtime($modelPath);
            $mSig    = $modelPath . '.sig';
            if (is_file($mSig)) {
                $parts[] = trim((string) @file_get_contents($mSig));
            }
        }

        if (class_exists(\WebCareProScanner\Integrity\VendorSkeletonFilter::class)) {
            $skelPath = \WebCareProScanner\Integrity\VendorSkeletonFilter::resolveIndexPath();
            if ($skelPath !== '' && is_file($skelPath)) {
                $parts[] = 'skel:' . (int) @filesize($skelPath) . ':' . (int) @filemtime($skelPath);
                $sSig    = $skelPath . '.sig';
                if (is_file($sSig)) {
                    $parts[] = trim((string) @file_get_contents($sSig));
                }
            }
        }

        if (class_exists(\WebCareProScanner\Integrity\StackManifestVerifier::class)) {
            $stackPath = \WebCareProScanner\Integrity\StackManifestVerifier::resolveManifestPath();
            if ($stackPath !== '' && is_file($stackPath)) {
                $parts[] = 'stack:' . (int) @filesize($stackPath) . ':' . (int) @filemtime($stackPath);
            }
        }

        return (int) sprintf('%u', crc32(implode('|', $parts)));
    }

    /**
     * Pack a single 64-byte binary record.
     */
    public static function packRecord(
        string $pathKey96,
        int $mtimeSec,
        int $sizeLow32,
        int $inodeLow32,
        int $permsMode,
        int $verdict,
        int $flags,
        string $sha256Raw
    ): string {
        $key12  = str_pad(substr($pathKey96, 0, 12), 12, "\0");
        $hash32 = str_pad(substr($sha256Raw, 0, 32), 32, "\0");

        return pack(
            'a12JNNnCCa32',
            $key12,
            max(0, $mtimeSec),
            $sizeLow32 & 0xFFFFFFFF,
            $inodeLow32 & 0xFFFFFFFF,
            $permsMode & 07777,
            $verdict & 0xFF,
            $flags & 0xFF,
            $hash32
        );
    }

    /**
     * Unpack a 64-byte binary record.
     *
     * @return array{
     *   path_key96: string,
     *   mtime_sec: int,
     *   size_low32: int,
     *   inode_low32: int,
     *   perms_mode: int,
     *   verdict: int,
     *   flags: int,
     *   sha256_raw: string
     * }|null
     */
    public static function unpackRecord(string $raw): ?array {
        if (strlen($raw) !== self::RECORD_BYTES) {
            return null;
        }
        $u = unpack('a12path_key96/Jmtime_sec/Nsize_low32/Ninode_low32/nperms_mode/Cverdict/Cflags/a32sha256_raw', $raw);
        if (!is_array($u)) {
            return null;
        }
        return [
            'path_key96'  => (string) $u['path_key96'],
            'mtime_sec'   => (int) $u['mtime_sec'],
            'size_low32'  => (int) $u['size_low32'],
            'inode_low32' => (int) $u['inode_low32'],
            'perms_mode'  => (int) $u['perms_mode'],
            'verdict'     => (int) $u['verdict'],
            'flags'       => (int) $u['flags'],
            'sha256_raw'  => (string) $u['sha256_raw'],
        ];
    }

    /**
     * Open and cryptographically verify an existing `WCPSCAN3` index file in constant RAM.
     */
    public static function open(?string $indexPath = null): self {
        $inst = new self();
        $path = ($indexPath !== null && $indexPath !== '') ? $indexPath : self::getIndexPath();
        if (!is_file($path) || !is_readable($path)) {
            return $inst;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Streaming binary WCPSCAN3 index reader inside private vault.
        $fp = @fopen($path, 'rb');
        if (!is_resource($fp)) {
            return $inst;
        }

        $stat = @fstat($fp);
        $size = is_array($stat) ? (int) $stat['size'] : 0;
        if ($size < self::DATA_OFFSET) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($fp);
            return $inst;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
        $guard  = @fread($fp, self::GUARD_LEN);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
        $header = @fread($fp, self::HEADER_BYTES);
        if (!is_string($guard) || $guard !== GuardedRingBuffer::DATA_HEADER || !is_string($header) || strlen($header) !== self::HEADER_BYTES) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($fp);
            return $inst;
        }

        $h = unpack('a8magic/Nengine_epoch/Nrecord_count/Jbuilt_at_ts/Jscan_seq/a32hmac_sha256', $header);
        if (!is_array($h) || $h['magic'] !== self::MAGIC) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($fp);
            return $inst;
        }

        $recordCount  = (int) $h['record_count'];
        $expectedSize = self::DATA_OFFSET + ($recordCount * self::RECORD_BYTES);
        if ($recordCount < 0 || $size !== $expectedSize) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($fp);
            return $inst;
        }

        // Verify streamed keyed HMAC-SHA256 over header[0..31] + all N*64 record bytes
        $hmacCtx = hash_init('sha256', HASH_HMAC, self::resolveHmacKey());
        hash_update($hmacCtx, substr($header, 0, 32));
        $remaining = $recordCount * self::RECORD_BYTES;
        while ($remaining > 0) {
            $chunkLen = min(65536, $remaining);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
            $chunk = @fread($fp, $chunkLen);
            if (!is_string($chunk) || strlen($chunk) !== $chunkLen) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                @fclose($fp);
                return $inst;
            }
            hash_update($hmacCtx, $chunk);
            $remaining -= $chunkLen;
        }
        $computed = hash_final($hmacCtx, true);
        if (!hash_equals((string) $h['hmac_sha256'], $computed)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($fp);
            return $inst;
        }

        $inst->readHandle  = $fp;
        $inst->engineEpoch = (int) $h['engine_epoch'];
        $inst->recordCount = $recordCount;
        $inst->builtAtTs   = (int) $h['built_at_ts'];
        $inst->scanSeq     = (int) $h['scan_seq'];
        $inst->valid       = true;
        $inst->cursorIdx   = 0;

        return $inst;
    }

    public function close(): void {
        if (is_resource($this->readHandle)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($this->readHandle);
        }
        $this->readHandle = null;
        $this->cursorKey  = null;
        $this->cursorRec  = null;
    }

    public function isValid(): bool {
        return $this->valid;
    }

    public function getEngineEpoch(): int {
        return $this->engineEpoch;
    }

    public function getRecordCount(): int {
        return $this->recordCount;
    }

    public function getBuiltAtTs(): int {
        return $this->builtAtTs;
    }

    public function getScanSeq(): int {
        return $this->scanSeq;
    }

    /**
     * Read raw 64-byte record at exact 0-based index.
     */
    public function readRawAt(int $index): ?string {
        if (!$this->valid || !is_resource($this->readHandle) || $index < 0 || $index >= $this->recordCount) {
            return null;
        }
        $offset = self::DATA_OFFSET + ($index * self::RECORD_BYTES);
        if (@fseek($this->readHandle, $offset, SEEK_SET) !== 0) {
            return null;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
        $raw = @fread($this->readHandle, self::RECORD_BYTES);
        return (is_string($raw) && strlen($raw) === self::RECORD_BYTES) ? $raw : null;
    }

    /**
     * Read record at exact 0-based index via single fseek + 64-byte read.
     *
     * @return array{path_key96: string, mtime_sec: int, size_low32: int, inode_low32: int, perms_mode: int, verdict: int, flags: int, sha256_raw: string}|null
     */
    public function readAt(int $index): ?array {
        $raw = $this->readRawAt($index);
        return is_string($raw) ? self::unpackRecord($raw) : null;
    }

    /**
     * Sequential sorted-merge lookup for sorted queue traversal (amortized O(1) disk I/O),
     * falling back to O(log N) binary search if called out of sorted order.
     *
     * @return array{index: int, record: array<string, mixed>}|null
     */
    public function findByPathKey96(string $pathKey96, bool $sequentialHint = true): ?array {
        if (!$this->valid || $this->recordCount <= 0 || strlen($pathKey96) !== 12) {
            return null;
        }

        if ($sequentialHint && is_resource($this->readHandle)) {
            if ($this->cursorKey !== null && strcmp($pathKey96, $this->cursorKey) < 0) {
                return $this->binarySearch($pathKey96);
            }
            while ($this->cursorIdx < $this->recordCount) {
                if ($this->cursorRec === null) {
                    $this->cursorRec = $this->readAt($this->cursorIdx);
                    $this->cursorKey = $this->cursorRec !== null ? (string) $this->cursorRec['path_key96'] : null;
                }
                if ($this->cursorRec === null || $this->cursorKey === null) {
                    return null;
                }
                $cmp = strcmp($this->cursorKey, $pathKey96);
                if ($cmp === 0) {
                    return ['index' => $this->cursorIdx, 'record' => $this->cursorRec];
                }
                if ($cmp > 0) {
                    return null;
                }
                $this->cursorIdx++;
                $this->cursorRec = null;
                $this->cursorKey = null;
            }
            return null;
        }

        return $this->binarySearch($pathKey96);
    }

    /**
     * Constant-memory O(log N) binary search by 12-byte `path_key96`.
     *
     * @return array{index: int, record: array<string, mixed>}|null
     */
    public function binarySearch(string $pathKey96): ?array {
        if (!$this->valid || !is_resource($this->readHandle) || $this->recordCount <= 0 || strlen($pathKey96) !== 12) {
            return null;
        }

        $lo = 0;
        $hi = $this->recordCount - 1;
        while ($lo <= $hi) {
            $mid = $lo + (($hi - $lo) >> 1);
            $rec = $this->readAt($mid);
            if ($rec === null) {
                return null;
            }
            $cmp = strcmp($rec['path_key96'], $pathKey96);
            if ($cmp === 0) {
                return ['index' => $mid, 'record' => $rec];
            }
            if ($cmp < 0) {
                $lo = $mid + 1;
            } else {
                $hi = $mid - 1;
            }
        }

        return null;
    }

    /**
     * Evaluate a candidate file against this verified `WCPSCAN3` baseline:
     *   - Mandatory Deep-Scan Zones -> `deep_scan`
     *   - Level-1 `lstat()` match + 5% rolling canary -> `fast_skip_lstat` OR `timestomp_tamper`
     *   - Level-2 content-hash match -> `fast_skip_hash`
     *   - Otherwise -> `deep_scan` (returns pre-streamed `sha256_raw` so caller does zero extra hashing)
     *
     * @return array{
     *   action: 'fast_skip_lstat'|'fast_skip_hash'|'deep_scan'|'timestomp_tamper'|'unreadable',
     *   record: string|null,
     *   sha256_raw: string,
     *   finding: Finding|null,
     *   stat: array{mtime: int, size: int, ino: int, mode: int}|null
     * }
     */
    public function evaluateCandidate(
        string $absPath,
        string $relPath,
        int $currentEngineEpoch,
        bool $sequentialHint = true
    ): array {
        $lstat = @lstat($absPath);
        if (!is_array($lstat)) {
            return ['action' => 'deep_scan', 'record' => null, 'sha256_raw' => '', 'finding' => null, 'stat' => null];
        }

        $mtime = max(0, (int) $lstat['mtime']);
        $size  = ((int) $lstat['size']) & 0xFFFFFFFF;
        $ino   = ((int) $lstat['ino']) & 0xFFFFFFFF;
        $mode  = ((int) $lstat['mode']) & 07777;
        $stat  = ['mtime' => $mtime, 'size' => $size, 'ino' => $ino, 'mode' => $mode];

        if (CleanHashFilter::isMandatoryDeepScanZone($absPath) || CleanHashFilter::isMandatoryDeepScanZone($relPath)) {
            return ['action' => 'deep_scan', 'record' => null, 'sha256_raw' => '', 'finding' => null, 'stat' => $stat];
        }

        $key96 = self::pathKey96($relPath);
        $epochMatches = ($this->valid && $this->engineEpoch === $currentEngineEpoch);
        $prevMatch = $epochMatches ? $this->findByPathKey96($key96, $sequentialHint) : null;

        if ($prevMatch !== null) {
            $prevIdx = $prevMatch['index'];
            $prev    = $prevMatch['record'];
            $isCleanPrev = ($prev['verdict'] === self::VERDICT_CLEAN_VERIFIED || $prev['verdict'] === self::VERDICT_CLEAN_ECOSYSTEM);

            if (
                $isCleanPrev
                && $prev['mtime_sec'] === $mtime
                && $prev['size_low32'] === $size
                && $prev['inode_low32'] === $ino
                && $prev['perms_mode'] === $mode
            ) {
                // 5% Rolling Anti-Timestomp Canary: stream SHA-256 and compare against stored sha256_raw
                $nextSeq = $this->scanSeq + 1;
                $checkedBytes = (($nextSeq + $prevIdx) % self::CANARY_MODULO) === 0;
                if ($checkedBytes) {
                    $actualBin = @hash_file('sha256', $absPath, true);
                    if (!is_string($actualBin) || strlen($actualBin) !== 32) {
                        return ['action' => 'unreadable', 'record' => null, 'sha256_raw' => '', 'finding' => null, 'stat' => $stat];
                    }
                    if (!hash_equals((string) $prev['sha256_raw'], $actualBin)) {
                        $tamperFinding = new Finding([
                            'engine'      => 'integrity',
                            'type'        => 'timestomp_file_tamper',
                            'severity'    => 'critical',
                            'confidence'  => 99,
                            'file_path'   => $absPath,
                            'description' => 'Anti-timestomp canary detected silently modified file content with forged mtime/inode metadata.',
                            'evidence'    => sprintf(
                                'Expected SHA-256 prefix %s, observed %s despite unchanged lstat(mtime=%d, size=%d, ino=%d).',
                                substr(bin2hex((string) $prev['sha256_raw']), 0, 16),
                                substr(bin2hex($actualBin), 0, 16),
                                $mtime,
                                $size,
                                $ino
                            ),
                        ]);

                        return [
                            'action'     => 'timestomp_tamper',
                            'record'     => self::packRecord($key96, $mtime, $size, $ino, $mode, self::VERDICT_FLAGGED, 0, $actualBin),
                            'sha256_raw' => $actualBin,
                            'finding'    => $tamperFinding,
                            'stat'       => $stat,
                        ];
                    }
                }

                // Level-1 lstat fast-skip: 0 disk reads, 0 tokenizations
                $carried = self::packRecord(
                    $key96,
                    $mtime,
                    $size,
                    $ino,
                    $mode,
                    (int) $prev['verdict'],
                    (int) $prev['flags'],
                    (string) $prev['sha256_raw']
                );
                return [
                    'action'     => $checkedBytes ? 'fast_skip_hash' : 'fast_skip_lstat',
                    'record'     => $carried,
                    'sha256_raw' => (string) $prev['sha256_raw'],
                    'finding'    => null,
                    'stat'       => $stat,
                ];
            }
        }

        // Level-2 Content-Hash Fast-Skip (mtime/inode changed after reinstall/git pull, bytes identical)
        $hashes = class_exists(KnownVendorManifest::class)
            ? KnownVendorManifest::compute_streaming_hashes($absPath)
            : null;
        $rawHex = is_array($hashes) ? (string) $hashes['raw'] : '';
        $rawBin = ($rawHex !== '' && strlen($rawHex) === 64) ? (string) hex2bin($rawHex) : '';

        if ($rawBin !== '' && $prevMatch !== null) {
            $prev        = $prevMatch['record'];
            $isCleanPrev = ($prev['verdict'] === self::VERDICT_CLEAN_VERIFIED || $prev['verdict'] === self::VERDICT_CLEAN_ECOSYSTEM);
            if ($isCleanPrev && hash_equals((string) $prev['sha256_raw'], $rawBin)) {
                $updated = self::packRecord($key96, $mtime, $size, $ino, $mode, (int) $prev['verdict'], (int) $prev['flags'], $rawBin);
                return [
                    'action'     => 'fast_skip_hash',
                    'record'     => $updated,
                    'sha256_raw' => $rawBin,
                    'finding'    => null,
                    'stat'       => $stat,
                ];
            }
        }

        if ($hashes !== null && $rawBin !== '') {
            $cleanCheck = CleanHashFilter::verifyClean($absPath, $hashes);
            if ($cleanCheck['clean']) {
                $verdict = ($cleanCheck['source'] === 'clean_ecosystem_dat')
                    ? self::VERDICT_CLEAN_ECOSYSTEM
                    : self::VERDICT_CLEAN_VERIFIED;
                $rec = self::packRecord($key96, $mtime, $size, $ino, $mode, $verdict, 0, $rawBin);
                return [
                    'action'     => 'fast_skip_hash',
                    'record'     => $rec,
                    'sha256_raw' => $rawBin,
                    'finding'    => null,
                    'stat'       => $stat,
                ];
            }
        }

        return [
            'action'     => 'deep_scan',
            'record'     => null,
            'sha256_raw' => $rawBin,
            'finding'    => null,
            'stat'       => $stat,
        ];
    }

    /**
     * Spill one sorted buffer to an exclusively created file. Keep failed runs in
     * the caller's cleanup list. Never treat a short write as a complete run.
     *
     * @param array<string|int, string> $buffer
     * @param list<string> $runs
     * @param list<int> $runSizes Byte lengths of the completed runs.
     */
    private static function flush_run(array &$buffer, array &$runs, array &$runSizes, string $prefix, string $suffix): bool {
        if (!$buffer) {
            return true;
        }
        ksort($buffer, SORT_STRING);
        $path = $prefix . count($runs) . $suffix;
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Exclusive private spill file for this scan.
        $stream = @fopen($path, 'xb');
        if (!$stream) {
            return false;
        }
        $runs[] = $path;
        try {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Keep private run contents owner-only.
            if (!@chmod($path, 0600)) {
                return false;
            }
            $bytes = 0;
            foreach ($buffer as $line) {
                $bytes += strlen($line);
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Check every bounded record before publishing the queue.
                if (@fwrite($stream, $line) !== strlen($line)) {
                    return false;
                }
            }
            if (!@fflush($stream)) {
                return false;
            }
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the private stream on all paths.
            @fclose($stream);
        }
        $runSizes[] = $bytes;
        $buffer = [];
        return true;
    }

    /** Read one complete queue line. A failed run must never publish a truncated queue. */
    private static function read_run_line($stream, int $index, \SplMinHeap $heap): void {
        $line = fgets($stream, 16385);
        if ($line === false && feof($stream)) {
            return;
        }
        if ($line === false || !str_ends_with($line, "\n")) {
            throw new \RuntimeException('Incomplete scan queue run.');
        }
        $parts = explode("\t", rtrim($line, "\r\n"), 3);
        if (count($parts) !== 3 || strlen($parts[0]) !== 24) {
            throw new \RuntimeException('Invalid scan queue record.');
        }
        $heap->insert(['key' => $parts[0], 'rel' => $parts[1], 'line' => $line, 'run' => $index]);
    }

    /**
     * Build a sorted external-merge queue (`queue.bin`) ordered strictly by `path_key96`
     * using bounded `8,192`-entry sort runs merged via `\SplMinHeap` so memory stays flat.
     *
     * Each line in `queue.bin` is `<24-hex-key96>\t<relPath>\t<absPath>\n`, terminated by `QUEUE_EOF\n`.
     *
     * @param callable(callable(string): void): void $pathProducer Calls `$emit($absPath)` for each discovered file.
     * @return array{queue_path: string, total_files: int, runs_merged: int}
     */
    public static function buildSortedQueue(
        string $sessionDir,
        string $rootDir,
        callable $pathProducer,
        int $runLimit = self::EXT_SORT_RUN_SIZE
    ): array {
        $dir = rtrim(str_replace('\\', '/', $sessionDir), '/');
        if (!is_dir($dir)) {
            if (function_exists('wp_mkdir_p')) {
                wp_mkdir_p($dir);
            } else {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir
                @mkdir($dir, 0750, true);
            }
        }

        $runSize   = max(64, $runLimit);
        $runFiles  = [];
        $runSizes  = [];
        $buffer    = [];
        $prefix = $dir . '/run-' . bin2hex(random_bytes(8)) . '-';
        try {
            $pathProducer(static function (string $absPath) use (&$buffer, &$runFiles, &$runSizes, $rootDir, $runSize, $prefix): void {
                if (strlen($absPath) > 8175 || strpbrk($absPath, "\r\n\t\0") !== false) {
                    throw new \RuntimeException('File path cannot be represented in the scan queue.');
                }
                $normAbs = str_replace('\\', '/', $absPath);
                $relPath = self::toRelativePath($normAbs, $rootDir);
                $keyHex = bin2hex(self::pathKey96($relPath));
                $buffer[$keyHex . "\0" . $relPath] = $keyHex . "\t" . $relPath . "\t" . $normAbs . "\n";
                if (count($buffer) >= $runSize && !self::flush_run($buffer, $runFiles, $runSizes, $prefix, '.tmp')) {
                    throw new \RuntimeException('Could not write the sorted scan queue run.');
                }
            });
            if (!self::flush_run($buffer, $runFiles, $runSizes, $prefix, '.tmp')) {
                throw new \RuntimeException('Could not write the final scan queue run.');
            }
        } catch (\Throwable $error) {
            self::cleanupRunFiles($runFiles);
            throw $error;
        }

        $queuePath = $dir . '/queue.bin';
        $pending = $prefix . 'queue.tmp';
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Exclusive staging file for atomic publication.
        $outFp = @fopen($pending, 'xb');
        if (!is_resource($outFp)) {
            self::cleanupRunFiles($runFiles);
            throw new \RuntimeException('Failed to open the pending scan queue.');
        }

        $handles = [];
        $published = false;
        try {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Restrict access before writing file paths.
            if (!@chmod($pending, 0600)) {
                throw new \RuntimeException('Cannot protect the pending scan queue.');
            }
            $heap = new class extends \SplMinHeap {
                #[\Override]
                protected function compare(mixed $value1, mixed $value2): int {
                    // SplMinHeap puts smallest at top; return >0 when value1 < value2
                    $cmp = strcmp((string) $value2['key'], (string) $value1['key']);
                    if ($cmp !== 0) {
                        return $cmp;
                    }
                    return strcmp((string) $value2['rel'], (string) $value1['rel']);
                }
            };

            foreach ($runFiles as $idx => $rPath) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
                $h = @fopen($rPath, 'rb');
                if (!is_resource($h)) {
                    throw new \RuntimeException('Could not read the scan queue run.');
                }
                $handles[$idx] = $h;
                if ((fstat($h)['size'] ?? null) !== $runSizes[$idx]) {
                    throw new \RuntimeException('Incomplete scan queue run.');
                }
                self::read_run_line($h, $idx, $heap);
            }

            $lastKey = null;
            $emitted = 0;
            while (!$heap->isEmpty()) {
                $item = $heap->extract();
                if ($lastKey !== $item['key']) {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
                    if (@fwrite($outFp, $item['line']) !== strlen($item['line'])) {
                        throw new \RuntimeException('Could not write the scan queue record.');
                    }
                    $lastKey = $item['key'];
                    $emitted++;
                }
                self::read_run_line($handles[$item['run']], $item['run'], $heap);
            }

            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
            if (@fwrite($outFp, self::QUEUE_EOF . "\n") !== strlen(self::QUEUE_EOF) + 1 || !@fflush($outFp)) {
                throw new \RuntimeException('Could not finish the scan queue.');
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Require a successful close before publishing.
            if (!@fclose($outFp)) {
                throw new \RuntimeException('Cannot close the pending scan queue.');
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic replacement in this private session directory.
            if (!@rename($pending, $queuePath)) {
                throw new \RuntimeException('Cannot publish the scan queue.');
            }
            $published = true;
            $total = $emitted;
        } finally {
            foreach ($handles as $h) {
                if (is_resource($h)) {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                    @fclose($h);
                }
            }
            if (is_resource($outFp)) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Failed queue build.
                @fclose($outFp);
            }
            if (!$published) {
                wp_delete_file($pending);
            }
            self::cleanupRunFiles($runFiles);
        }

        return [
            'queue_path'  => $queuePath,
            'total_files' => $total,
            'runs_merged' => count($runFiles),
        ];
    }

    /**
     * Atomically commit a completed `next-index.body` (already sorted by `path_key96`) into
     * `scan-index.idx` with `DATA_HEADER`, 64-byte `WCPSCAN3` header, and keyed HMAC-SHA256.
     */
    public static function commitBodyAtomic(
        string $bodyPath,
        int $engineEpoch,
        int $scanSeq,
        ?string $targetIndexPath = null
    ): bool {
        if (!is_file($bodyPath) || !is_readable($bodyPath)) {
            return false;
        }
        $bodySize = @filesize($bodyPath);
        if ($bodySize === false || ($bodySize % self::RECORD_BYTES) !== 0) {
            return false;
        }
        $recordCount = intdiv($bodySize, self::RECORD_BYTES);

        $target = ($targetIndexPath !== null && $targetIndexPath !== '') ? $targetIndexPath : self::getIndexPath();
        $dir    = dirname($target);
        if (!is_dir($dir)) {
            if (function_exists('wp_mkdir_p')) {
                wp_mkdir_p($dir);
            } else {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir
                @mkdir($dir, 0750, true);
            }
        }

        $builtAt    = time();
        $headerHead = pack('a8NNJJ', self::MAGIC, $engineEpoch & 0xFFFFFFFF, $recordCount, $builtAt, max(0, $scanSeq));

        // Stream HMAC-SHA256 over headerHead (32B) + body records
        $hmacCtx = hash_init('sha256', HASH_HMAC, self::resolveHmacKey());
        hash_update($hmacCtx, $headerHead);

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $inFp = @fopen($bodyPath, 'rb');
        if (!is_resource($inFp)) {
            return false;
        }

        $prevKey = null;
        try {
            while (!feof($inFp)) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
                $chunk = @fread($inFp, 65536);
                if (!is_string($chunk) || $chunk === '') {
                    break;
                }
                if ((strlen($chunk) % self::RECORD_BYTES) !== 0) {
                    return false;
                }
                // Enforce strict ascending sort order on path_key96
                $chunkLen = strlen($chunk);
                for ($off = 0; $off < $chunkLen; $off += self::RECORD_BYTES) {
                    $k = substr($chunk, $off, 12);
                    if ($prevKey !== null && strcmp($k, $prevKey) <= 0) {
                        return false;
                    }
                    $prevKey = $k;
                }
                hash_update($hmacCtx, $chunk);
            }
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($inFp);
        }

        $hmacBin = hash_final($hmacCtx, true);
        $tmpPath = $target . '.tmp.' . bin2hex(random_bytes(4));

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $outFp = @fopen($tmpPath, 'wb');
        if (!is_resource($outFp)) {
            return false;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $copyIn = @fopen($bodyPath, 'rb');
        if (!is_resource($copyIn)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($outFp);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
            @unlink($tmpPath);
            return false;
        }

        try {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($tmpPath, 0600);
            $prefix = GuardedRingBuffer::DATA_HEADER . $headerHead . $hmacBin;
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
            if (@fwrite($outFp, $prefix) !== strlen($prefix)) {
                return false;
            }
            if (@stream_copy_to_stream($copyIn, $outFp) !== $bodySize) {
                return false;
            }
            @fflush($outFp);
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($copyIn);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($outFp);
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename
        if (!@rename($tmpPath, $target)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
            @unlink($tmpPath);
            return false;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($target, 0600);
        return true;
    }

    /**
     * Convenience helper to build and atomically commit a WCPSCAN3 index from an in-memory map of
     * `pathKey96 => 64-byte packed record` (automatically sorted by `pathKey96`).
     *
     * @param array<string, string> $recordsByKey96
     */
    public static function writeRecordsAtomic(
        array $recordsByKey96,
        int $engineEpoch,
        int $scanSeq,
        ?string $targetIndexPath = null
    ): bool {
        ksort($recordsByKey96, SORT_STRING);
        $target   = ($targetIndexPath !== null && $targetIndexPath !== '') ? $targetIndexPath : self::getIndexPath();
        $bodyPath = dirname($target) . '/next-index-' . bin2hex(random_bytes(4)) . '.body';
        $dir      = dirname($bodyPath);
        if (!is_dir($dir)) {
            if (function_exists('wp_mkdir_p')) {
                wp_mkdir_p($dir);
            } else {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir
                @mkdir($dir, 0750, true);
            }
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fp = @fopen($bodyPath, 'wb');
        if (!is_resource($fp)) {
            return false;
        }
        try {
            foreach ($recordsByKey96 as $rec) {
                if (strlen($rec) !== self::RECORD_BYTES) {
                    return false;
                }
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
                if (@fwrite($fp, $rec) !== self::RECORD_BYTES) {
                    return false;
                }
            }
            @fflush($fp);
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($fp);
        }

        try {
            return self::commitBodyAtomic($bodyPath, $engineEpoch, $scanSeq, $target);
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
            @unlink($bodyPath);
        }
    }

    /**
     * Sort, deduplicate (latest record wins), and atomically commit an unsorted binary journal
     * of 64-byte `WCPSCAN3` delta records (`wcpscan3-delta.bin`) using bounded 8,192-record
     * external sort runs.
     *
     * - When `$replaceEntireBaseline` is true (Full / Complete scan), the sorted delta replaces
     *   `scan-index.idx` atomically.
     * - When `$replaceEntireBaseline` is false (Quick / Targeted / Custom scan), the sorted delta
     *   is stream-merged with the existing valid same-epoch `scan-index.idx` so untouched
     *   baseline records are preserved while delta records override matching `path_key96` entries.
     */
    public static function mergeDeltaAndCommit(
        string $deltaRecordsPath,
        int $engineEpoch,
        bool $replaceEntireBaseline,
        ?string $indexPath = null,
        int $runLimit = self::EXT_SORT_RUN_SIZE
    ): bool {
        if ($deltaRecordsPath === '' || !is_file($deltaRecordsPath) || !is_readable($deltaRecordsPath)) {
            return false;
        }

        clearstatcache(true, $deltaRecordsPath);
        $deltaSize = @filesize($deltaRecordsPath);
        if ($deltaSize === false || ($deltaSize % self::RECORD_BYTES) !== 0) {
            return false;
        }

        $target = ($indexPath !== null && $indexPath !== '') ? $indexPath : self::getIndexPath();
        $dir    = dirname($target);
        if (!is_dir($dir)) {
            if (function_exists('wp_mkdir_p')) {
                wp_mkdir_p($dir);
            } else {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir
                @mkdir($dir, 0750, true);
            }
        }

        $existing = self::open($target);
        $prevSeq  = $existing->isValid() ? $existing->getScanSeq() : 0;
        $canMergeBaseline = !$replaceEntireBaseline
            && $existing->isValid()
            && $existing->getEngineEpoch() === $engineEpoch
            && $existing->getRecordCount() > 0;

        if ($deltaSize === 0) {
            $existing->close();
            if (!$replaceEntireBaseline) {
                return true;
            }
            return self::writeRecordsAtomic([], $engineEpoch, $prevSeq + 1, $target);
        }

        $runTag   = bin2hex(random_bytes(4));
        $runSize  = max(64, $runLimit);
        $runFiles = [];
        $runSizes = [];
        $tmpFiles = [];

        try {
            // 1. Partition unsorted delta records into bounded sorted binary runs (latest wins within run)
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
            $inFp = @fopen($deltaRecordsPath, 'rb');
            if (!is_resource($inFp)) {
                $existing->close();
                return false;
            }

            $runMap = [];
            $prefix = $dir . '/wcpscan3-run-' . $runTag . '-';
            try {
                while (!feof($inFp)) {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
                    $rec = @fread($inFp, self::RECORD_BYTES);
                    if (!is_string($rec)) {
                        return false;
                    }
                    if ($rec === '' && feof($inFp)) {
                        break;
                    }
                    if (strlen($rec) !== self::RECORD_BYTES) {
                        return false;
                    }
                    $key96          = substr($rec, 0, 12);
                    $runMap[$key96] = $rec;
                    if (count($runMap) >= $runSize) {
                        if (!self::flush_run($runMap, $runFiles, $runSizes, $prefix, '.bin')) {
                            return false;
                        }
                    }
                }
                if (ftell($inFp) !== $deltaSize || !self::flush_run($runMap, $runFiles, $runSizes, $prefix, '.bin')) {
                    return false;
                }
            } finally {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                @fclose($inFp);
            }

            if (!$runFiles) {
                return false;
            }
            foreach ($runFiles as $idx => $runPath) {
                clearstatcache(true, $runPath);
                if (@filesize($runPath) !== $runSizes[$idx]) {
                    return false;
                }
            }

            // 2. K-way merge sorted runs into a single deduplicated delta stream (newer run wins on tie)
            if (count($runFiles) === 1) {
                $sortedDeltaPath = $runFiles[0];
            } else {
                $sortedDeltaPath = $dir . '/wcpscan3-delta-sorted-' . $runTag . '.bin';
                $tmpFiles[]      = $sortedDeltaPath;
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
                $mergedFp = @fopen($sortedDeltaPath, 'wb');
                if (!is_resource($mergedFp)) {
                    return false;
                }
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
                @chmod($sortedDeltaPath, 0600);

                $handles = [];
                try {
                    $heap = new class extends \SplMinHeap {
                        #[\Override]
                        protected function compare(mixed $value1, mixed $value2): int {
                            $cmp = strcmp((string) $value2['key'], (string) $value1['key']);
                            if ($cmp !== 0) {
                                return $cmp;
                            }
                            // Higher run index = newer write, extracted first so latest wins
                            return ((int) $value1['run']) <=> ((int) $value2['run']);
                        }
                    };

                    foreach ($runFiles as $idx => $rPath) {
                        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
                        $h = @fopen($rPath, 'rb');
                        if (!is_resource($h)) {
                            return false;
                        }
                        $handles[$idx] = $h;
                        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
                        $firstRec = @fread($h, self::RECORD_BYTES);
                        if (!is_string($firstRec) || strlen($firstRec) !== self::RECORD_BYTES) {
                            return false;
                        }
                        $heap->insert([
                            'key' => substr($firstRec, 0, 12),
                            'rec' => $firstRec,
                            'run' => $idx,
                        ]);
                    }

                    $lastKey = null;
                    while (!$heap->isEmpty()) {
                        $item = $heap->extract();
                        if ($lastKey !== $item['key']) {
                            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
                            if (@fwrite($mergedFp, (string) $item['rec']) !== self::RECORD_BYTES) {
                                return false;
                            }
                            $lastKey = (string) $item['key'];
                        }
                        $rIdx = (int) $item['run'];
                        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
                        $nextRec = @fread($handles[$rIdx], self::RECORD_BYTES);
                        if ($nextRec === '' && feof($handles[$rIdx])) {
                            continue;
                        }
                        if (!is_string($nextRec) || strlen($nextRec) !== self::RECORD_BYTES) {
                            return false;
                        }
                        $heap->insert([
                            'key' => substr($nextRec, 0, 12),
                            'rec' => $nextRec,
                            'run' => $rIdx,
                        ]);
                    }
                    if (!@fflush($mergedFp)) {
                        return false;
                    }
                } finally {
                    foreach ($handles as $h) {
                        if (is_resource($h)) {
                            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                            @fclose($h);
                        }
                    }
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                    @fclose($mergedFp);
                }
            }

            // 3. Stream-merge with existing valid same-epoch baseline when running Quick / Targeted scans
            if ($canMergeBaseline) {
                $bodyPath   = $dir . '/wcpscan3-merged-' . $runTag . '.body';
                $tmpFiles[] = $bodyPath;
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
                $bodyFp = @fopen($bodyPath, 'wb');
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
                $deltaFp = @fopen($sortedDeltaPath, 'rb');
                if (!is_resource($bodyFp) || !is_resource($deltaFp)) {
                    if (is_resource($bodyFp)) {
                        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                        @fclose($bodyFp);
                    }
                    if (is_resource($deltaFp)) {
                        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                        @fclose($deltaFp);
                    }
                    return false;
                }
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
                @chmod($bodyPath, 0600);

                try {
                    if (!self::merge_sorted_records($existing, $deltaFp, $bodyFp)) {
                        return false;
                    }
                } finally {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                    @fclose($deltaFp);
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                    @fclose($bodyFp);
                }
            } else {
                $bodyPath = $sortedDeltaPath;
            }

            // Close existing read handle BEFORE atomic rename (critical for Windows + POSIX safety)
            $existing->close();

            return self::commitBodyAtomic($bodyPath, $engineEpoch, $prevSeq + 1, $target);
        } finally {
            $existing->close();
            self::cleanupRunFiles(array_values(array_unique(array_merge($runFiles, $tmpFiles))));
        }
    }

    /**
     * Stream both inputs with one record of lookahead. A short read must not
     * replace a valid index with an incomplete one. Deltas win on equal keys.
     *
     * @param resource $delta
     * @param resource $output
     */
    private static function merge_sorted_records(self $base, $delta, $output): bool {
        $index = 0;
        $count = $base->getRecordCount();
        $old = null;
        $new = null;
        while (true) {
            if ($old === null && $index < $count) {
                $old = $base->readRawAt($index++);
                if ($old === null) {
                    return false;
                }
            }
            if ($new === null && !feof($delta)) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Read one fixed-size binary record.
                $new = @fread($delta, self::RECORD_BYTES);
                if ($new === '' && feof($delta)) {
                    $new = null;
                } elseif ($new === false || strlen($new) !== self::RECORD_BYTES) {
                    return false;
                }
            }
            if ($old === null && $new === null) {
                return @fflush($output);
            }

            $cmp = $old === null ? 1 : ($new === null ? -1 : strcmp(substr($old, 0, 12), substr($new, 0, 12)));
            $record = $cmp < 0 ? $old : $new;
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Reject any short write before atomic publication.
            if ($record === null || @fwrite($output, $record) !== self::RECORD_BYTES) {
                return false;
            }
            if ($cmp <= 0) {
                $old = null;
            }
            if ($cmp >= 0) {
                $new = null;
            }
        }
    }

    private static function resolveHmacKey(): string {
        if (class_exists(SecretVault::class)) {
            $derived = SecretVault::deriveSubkey('wcpscan3-index', 32);
            if ($derived !== '') {
                return $derived;
            }
        }
        return hash('sha256', 'webcare-wcpscan3-fallback-key-' . (defined('ABSPATH') ? (string) ABSPATH : ''), true);
    }

    /**
     * @param list<string> $files
     */
    private static function cleanupRunFiles(array $files): void {
        foreach ($files as $f) {
            if (is_file($f)) {
                wp_delete_file($f);
            }
        }
    }
}
