<?php
declare(strict_types=1);

namespace WebCareProScanner\Scanner;

use WebCareProScanner\Filesystem\FileScanner;
use WebCareProScanner\Findings\Finding;
use WebCareProScanner\Integrity\KnownVendorManifest;
use WebCareProScanner\Vault\VaultLocator;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * ScanOrchestrator
 *
 * Clean-slate incremental & time-sliced scan coordinator tying together:
 *   1. `ScanIndex` (`WCPSCAN3` 64-byte sorted binary baseline with Level-1 `lstat()` fast-skip,
 *      5% rolling anti-timestomp SHA-256 canary, Level-2 content-hash fast-skip, and constant-RAM
 *      external K-way merge queue).
 *   2. `CleanHashFilter` (WordPress.org checksums + Ed25519-signed `clean-ecosystem.dat`).
 *   3. Single-pass `ParsedFileContext` -> `FileScanner` / Detectors -> `QuorumScorer`.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class ScanOrchestrator {

    private FileScanner $fileScanner;

    public function __construct(?FileScanner $fileScanner = null) {
        $this->fileScanner = $fileScanner ?? new FileScanner();
    }

    /**
     * Run a full or incremental `WCPSCAN3`-accelerated directory scan with constant memory overhead.
     *
     * @param string      $rootDir
     * @param string      $scanId
     * @param array|null  $customOptions
     * @param string|null $indexPath     Optional custom `scan-index.idx.php` path.
     * @param string|null $sessionDir    Optional scratch directory for external K-way merge queue + `next-index.body`.
     * @return array{
     *   total_files: int,
     *   fast_skipped_lstat: int,
     *   fast_skipped_hash: int,
     *   deep_scanned: int,
     *   timestomp_alerts: int,
     *   findings: Finding[],
     *   elapsed_ms: float,
     *   peak_ram_delta_mb: float,
     *   index_committed: bool,
     *   scan_seq: int
     * }
     */
    public function scanDirectoryIncremental(
        string $rootDir,
        string $scanId,
        ?array $customOptions = null,
        ?string $indexPath = null,
        ?string $sessionDir = null
    ): array {
        $t0        = hrtime(true);
        $memStart  = memory_get_usage(true);
        $memPeak   = $memStart;
        $normRoot  = rtrim(str_replace('\\', '/', $rootDir), '/');
        $idxPath   = ($indexPath !== null && $indexPath !== '') ? $indexPath : ScanIndex::getIndexPath();
        $sessDir   = ($sessionDir !== null && $sessionDir !== '')
            ? rtrim(str_replace('\\', '/', $sessionDir), '/')
            : rtrim(VaultLocator::getScannerDir(), '/\\') . '/active-session-' . preg_replace('/[^a-zA-Z0-9_-]/', '', $scanId);

        $queueInfo = ScanIndex::buildSortedQueue(
            $sessDir,
            $normRoot,
            static function (callable $emit) use ($normRoot): void {
                if (!is_dir($normRoot)) {
                    return;
                }
                $it = new \RecursiveIteratorIterator(
                    new \RecursiveDirectoryIterator($normRoot, \FilesystemIterator::SKIP_DOTS)
                );
                foreach ($it as $fi) {
                    /** @var \SplFileInfo $fi */
                    if (!$fi->isFile() || $fi->isLink()) {
                        continue;
                    }
                    $emit($fi->getPathname());
                }
            }
        );

        $index       = ScanIndex::open($idxPath);
        $engineEpoch = ScanIndex::computeEngineEpoch($customOptions);
        $nextScanSeq = $index->isValid() ? ($index->getScanSeq() + 1) : 1;

        $bodyPath = $sessDir . '/next-index.body';
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $bodyFp   = @fopen($bodyPath, 'wb');
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $qFp      = @fopen($queueInfo['queue_path'], 'rb');

        $fastLstat    = 0;
        $fastHash     = 0;
        $deepScanned  = 0;
        $timestomp    = 0;
        $processed    = 0;
        $eofVerified  = false;
        $findings     = [];

        if (is_resource($bodyFp) && is_resource($qFp)) {
            try {
                while (($line = fgets($qFp)) !== false) {
                    $trimmed = rtrim($line, "\r\n");
                    if ($trimmed === ScanIndex::QUEUE_EOF) {
                        $eofVerified = true;
                        break;
                    }
                    if ($trimmed === '') {
                        continue;
                    }
                    $parts = explode("\t", $trimmed, 3);
                    if (count($parts) !== 3) {
                        continue;
                    }
                    [$keyHex, $relPath, $absPath] = $parts;
                    $key96 = (strlen($keyHex) === 24) ? (string) hex2bin($keyHex) : ScanIndex::pathKey96($relPath);
                    $processed++;

                    $eval = $index->evaluateCandidate($absPath, $relPath, $engineEpoch, true);

                    if (empty($customOptions['force_full_rescan']) && $eval['action'] === 'fast_skip_lstat' && is_string($eval['record'])) {
                        $fastLstat++;
                        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
                        @fwrite($bodyFp, $eval['record']);
                        continue;
                    }

                    if (empty($customOptions['force_full_rescan']) && $eval['action'] === 'fast_skip_hash' && is_string($eval['record'])) {
                        $fastHash++;
                        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
                        @fwrite($bodyFp, $eval['record']);
                        continue;
                    }

                    if ($eval['action'] === 'timestomp_tamper') {
                        $timestomp++;
                        if ($eval['finding'] instanceof Finding) {
                            $findings[] = $eval['finding'];
                        }
                        if (is_string($eval['record'])) {
                            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
                            @fwrite($bodyFp, $eval['record']);
                        }
                        // Also deep-scan the tampered file so malware evidence is surfaced immediately
                        $deepScanned++;
                        foreach ($this->fileScanner->scan_file($absPath, $scanId, $customOptions) as $f) {
                            $findings[] = $f;
                        }
                        continue;
                    }

                    // Deep scan path
                    $deepScanned++;
                    $fileFindings = $this->fileScanner->scan_file($absPath, $scanId, $customOptions);
                    if (!empty($fileFindings)) {
                        foreach ($fileFindings as $f) {
                            $findings[] = $f;
                        }
                    }

                    $cov     = $this->fileScanner->get_last_scan_coverage();
                    $status  = (string) ($cov['status'] ?? 'complete');
                    $hasNonInfo = false;
                    foreach ($fileFindings as $f) {
                        if ($f instanceof Finding && strtolower((string) $f->severity) !== 'info') {
                            $hasNonInfo = true;
                            break;
                        }
                    }

                    if ($hasNonInfo) {
                        $verdict = ScanIndex::VERDICT_FLAGGED;
                    } elseif ($status !== 'complete' || $eval['action'] === 'unreadable') {
                        $verdict = ScanIndex::VERDICT_PARTIAL;
                    } else {
                        $verdict = ScanIndex::VERDICT_CLEAN_VERIFIED;
                    }

                    $shaBin = $eval['sha256_raw'];
                    if (strlen($shaBin) !== 32) {
                        $h = class_exists(KnownVendorManifest::class)
                            ? KnownVendorManifest::compute_streaming_hashes($absPath)
                            : null;
                        $hex = is_array($h) ? (string) ($h['raw'] ?? '') : '';
                        $shaBin = (strlen($hex) === 64) ? (string) hex2bin($hex) : str_repeat("\0", 32);
                        if (strlen($hex) !== 64) {
                            $verdict = ScanIndex::VERDICT_PARTIAL;
                        }
                    }

                    $st = $eval['stat'] ?? ['mtime' => 0, 'size' => 0, 'ino' => 0, 'mode' => 0];
                    $packed = ScanIndex::packRecord(
                        $key96,
                        (int) $st['mtime'],
                        (int) $st['size'],
                        (int) $st['ino'],
                        (int) $st['mode'],
                        $verdict,
                        0,
                        $shaBin
                    );
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
                    @fwrite($bodyFp, $packed);

                    if (($processed & 511) === 0) {
                        $curMem = memory_get_usage(true);
                        if ($curMem > $memPeak) {
                            $memPeak = $curMem;
                        }
                    }
                }
                @fflush($bodyFp);
            } finally {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                @fclose($qFp);
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                @fclose($bodyFp);
            }
        } else {
            if (is_resource($qFp)) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                @fclose($qFp);
            }
            if (is_resource($bodyFp)) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                @fclose($bodyFp);
            }
        }

        $index->close();

        $committed = false;
        if ($eofVerified) {
            $committed = ScanIndex::commitBodyAtomic($bodyPath, $engineEpoch, $nextScanSeq, $idxPath);
        }

        // Clean up transient session artifacts
        foreach ([$bodyPath, $queueInfo['queue_path']] as $tmpFile) {
            if (is_file($tmpFile)) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
                @unlink($tmpFile);
            }
        }
        if (is_dir($sessDir)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir
            @rmdir($sessDir);
        }

        $curMem = memory_get_usage(true);
        if ($curMem > $memPeak) {
            $memPeak = $curMem;
        }

        return [
            'total_files'        => $processed,
            'fast_skipped_lstat' => $fastLstat,
            'fast_skipped_hash'  => $fastHash,
            'deep_scanned'       => $deepScanned,
            'timestomp_alerts'   => $timestomp,
            'findings'           => $findings,
            'elapsed_ms'         => round((hrtime(true) - $t0) / 1e6, 2),
            'peak_ram_delta_mb'  => round(max(0, $memPeak - $memStart) / 1048576, 2),
            'index_committed'    => $committed,
            'scan_seq'           => $nextScanSeq,
        ];
    }
}
