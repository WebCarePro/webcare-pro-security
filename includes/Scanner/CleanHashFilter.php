<?php
declare(strict_types=1);

namespace WebCareProScanner\Scanner;

use WebCareProScanner\Integrity\ChecksumProvider;
use WebCareProScanner\Integrity\CleanEcosystemFilter;
use WebCareProScanner\Integrity\KnownVendorManifest;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * CleanHashFilter
 *
 * Unified clean-file verifier combining WordPress.org official checksums, KnownVendorManifest,
 * and O(log N) binary search over the Ed25519-signed `intelligence/clean-ecosystem.dat`
 * (`WCPECO1\0`) hash filter, while strictly forbidding fast-skips or hash exemptions inside
 * Mandatory Deep-Scan Zones (`wp-config.php`, root `index.php`, `.htaccess`, `.user.ini`,
 * `php.ini`, `/wp-content/mu-plugins/*`, `.suspected`, and executable files in `/uploads/`).
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class CleanHashFilter {

    /**
     * Pinned Ed25519 public key (64 hex chars / 32 bytes) verifying bundled
     * `intelligence/clean-ecosystem.dat` and `intelligence/quorum-weights.php`.
     * Overridable via `WEBCARE_ECOSYSTEM_PUBKEY` constant or `setTestPublicKeyHex()`.
     */
    public const string DEFAULT_PUBKEY_HEX = 'c78efd053cfdafd5429599a73d170e301b26a4b00b9fc53daffa0e4f8880822b';

    private static ?string $testPublicKeyHex = null;

    /**
     * Executable extensions that are NEVER fast-skipped or hash-exempted inside `/wp-content/uploads/`.
     *
     * @var list<string>
     */
    private const array UPLOADS_EXECUTABLE_EXTS = [
        'php', 'php3', 'php4', 'php5', 'php7', 'php8',
        'phtml', 'pht', 'phar', 'hphp', 'phps', 'pgif',
        'suspected', 'sh', 'py', 'pl', 'cgi', 'rb', 'shtml',
    ];

    public static function setTestPublicKeyHex(?string $hex): void {
        self::$testPublicKeyHex = $hex;
    }

    /**
     * Return active Ed25519 ecosystem public key (64 lowercase hex chars), or empty string if unconfigured.
     */
    public static function getPinnedPublicKeyHex(): string {
        $candidates = [
            self::$testPublicKeyHex,
            defined('WEBCARE_ECOSYSTEM_PUBKEY') && is_string(WEBCARE_ECOSYSTEM_PUBKEY) ? WEBCARE_ECOSYSTEM_PUBKEY : null,
            defined('WEBCAREPROSCAN_ECOSYSTEM_PUBKEY') && is_string(WEBCAREPROSCAN_ECOSYSTEM_PUBKEY) ? WEBCAREPROSCAN_ECOSYSTEM_PUBKEY : null,
            self::DEFAULT_PUBKEY_HEX,
        ];

        foreach ($candidates as $cand) {
            if (!is_string($cand) || trim($cand) === '') {
                continue;
            }
            $clean = strtolower(trim($cand));
            if (preg_match('/\A[a-f0-9]{64}\z/', $clean) === 1) {
                return $clean;
            }
        }

        return '';
    }

    /**
     * Mandatory Deep-Scan Zones that MUST NEVER be fast-skipped by WCPSCAN3 lstat()
     * or auto-exempted by CleanEcosystemFilter.
     */
    public static function isMandatoryDeepScanZone(string $filePath): bool {
        $norm  = str_replace('\\', '/', $filePath);
        $lower = strtolower($norm);
        $base  = basename($lower);

        if (in_array($base, ['wp-config.php', '.htaccess', '.user.ini', 'php.ini'], true)) {
            return true;
        }

        if (str_ends_with($lower, '.suspected')) {
            return true;
        }

        // Root index.php
        if ($base === 'index.php') {
            if (defined('ABSPATH') && ABSPATH !== '') {
                $absRoot = rtrim(str_replace('\\', '/', strtolower((string) ABSPATH)), '/');
                if (dirname($lower) === $absRoot) {
                    return true;
                }
            }
            if ($lower === 'index.php' || $lower === '/index.php') {
                return true;
            }
        }

        // All files inside /wp-content/mu-plugins/
        if (str_contains($lower, '/wp-content/mu-plugins/') || str_starts_with(ltrim($lower, '/'), 'wp-content/mu-plugins/')) {
            return true;
        }

        // Executable script extensions inside /wp-content/uploads/
        if (str_contains($lower, '/wp-content/uploads/') || str_starts_with(ltrim($lower, '/'), 'wp-content/uploads/')) {
            $ext = strtolower((string) pathinfo($base, PATHINFO_EXTENSION));
            if (in_array($ext, self::UPLOADS_EXECUTABLE_EXTS, true)) {
                return true;
            }
            if (substr_count($base, '.') > 1) {
                $parts = explode('.', $base);
                for ($i = 1; $i < count($parts) - 1; $i++) {
                    if (in_array($parts[$i], self::UPLOADS_EXECUTABLE_EXTS, true)) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * Verify a detached Ed25519 signature (`<file>.sig`, 128 hex chars) for a local intelligence artifact.
     * Fails closed in production when signature or public key is absent or invalid.
     */
    public static function verifyDetachedEd25519File(string $artifactPath, ?string $publicKeyHex = null): bool {
        if ($artifactPath === '' || !is_file($artifactPath) || !is_readable($artifactPath)) {
            return false;
        }
        $sigPath = $artifactPath . '.sig';
        if (!is_file($sigPath) || !is_readable($sigPath)) {
            return false;
        }
        $pubHex = ($publicKeyHex !== null && trim($publicKeyHex) !== '')
            ? strtolower(trim($publicKeyHex))
            : self::getPinnedPublicKeyHex();
        if (preg_match('/\A[a-f0-9]{64}\z/', $pubHex) !== 1) {
            return false;
        }

        $sigHex = strtolower(trim((string) @file_get_contents($sigPath)));
        if (preg_match('/\A[a-f0-9]{128}\z/', $sigHex) !== 1) {
            return false;
        }

        $sigBin = @hex2bin($sigHex);
        $pubBin = @hex2bin($pubHex);
        $raw    = @file_get_contents($artifactPath);
        if (!is_string($sigBin) || !is_string($pubBin) || !is_string($raw) || !function_exists('sodium_crypto_sign_verify_detached')) {
            return false;
        }

        try {
            return sodium_crypto_sign_verify_detached($sigBin, $raw, $pubBin);
        } catch (\Throwable $e) {
            return false;
        }
    }

    /**
     * Evaluate whether a file is cryptographically verified clean across official WordPress.org
     * checksums and the signed `WCPECO1\0` clean-ecosystem binary index.
     *
     * @param string $filePath
     * @param array{raw: string, lf: string}|null $precomputedHashes Optional pre-streamed hex SHA-256 hashes
     * @return array{clean: bool, source: string, sha256_raw: string}
     */
    public static function verifyClean(string $filePath, ?array $precomputedHashes = null): array {
        $hashes = $precomputedHashes;
        if ($hashes === null && class_exists(KnownVendorManifest::class)) {
            $hashes = KnownVendorManifest::compute_streaming_hashes($filePath);
        }
        $rawHex = is_array($hashes) ? (string) ($hashes['raw'] ?? '') : '';
        $lfHex  = is_array($hashes) ? (string) ($hashes['lf'] ?? $rawHex) : '';

        if (self::isMandatoryDeepScanZone($filePath)) {
            return [
                'clean'      => false,
                'source'     => 'mandatory_deep_scan_zone',
                'sha256_raw' => $rawHex,
            ];
        }

        // Layer 0 (Highest Precedence): Path-bound local Vault WCPSITE1 Stack Manifest.
        // Modified or rogue files inside a verified package MUST NEVER fall through to un-pathed CleanEcosystemFilter.
        if (class_exists(\WebCareProScanner\Integrity\StackManifestVerifier::class)) {
            $stackVerdict = \WebCareProScanner\Integrity\StackManifestVerifier::verifyFile($filePath, $hashes);
            if ($stackVerdict['status'] === \WebCareProScanner\Integrity\StackManifestVerifier::STATUS_VERIFIED_CLEAN) {
                return [
                    'clean'      => true,
                    'source'     => 'stack_manifest_verified',
                    'sha256_raw' => $rawHex,
                ];
            }
            if (
                $stackVerdict['status'] === \WebCareProScanner\Integrity\StackManifestVerifier::STATUS_MODIFIED
                || $stackVerdict['status'] === \WebCareProScanner\Integrity\StackManifestVerifier::STATUS_ROGUE_UNTRACKED
            ) {
                return [
                    'clean'      => false,
                    'source'     => $stackVerdict['status'],
                    'sha256_raw' => $rawHex,
                ];
            }
        }

        if (class_exists(ChecksumProvider::class) && ChecksumProvider::is_verified_authentic_file($filePath)) {
            return [
                'clean'      => true,
                'source'     => 'official_checksum',
                'sha256_raw' => $rawHex,
            ];
        }

        if ($rawHex !== '' && class_exists(CleanEcosystemFilter::class)) {
            $raw128 = substr($rawHex, 0, 32);
            $lf128  = substr($lfHex, 0, 32);
            $isUnsignedTest = defined('WEBCAREPROSCAN_TESTING')
                && WEBCAREPROSCAN_TESTING
                && CleanEcosystemFilter::$custom_index_path !== null
                && CleanEcosystemFilter::$custom_index_path !== ''
                && CleanEcosystemFilter::$custom_public_key_hex === null
                && self::$testPublicKeyHex === null;
            $pubKey = $isUnsignedTest ? '' : self::getPinnedPublicKeyHex();
            if (
                CleanEcosystemFilter::contains_hex_prefix($raw128, null, $pubKey !== '' ? $pubKey : null)
                || ($lf128 !== $raw128 && CleanEcosystemFilter::contains_hex_prefix($lf128, null, $pubKey !== '' ? $pubKey : null))
            ) {
                return [
                    'clean'      => true,
                    'source'     => 'clean_ecosystem_dat',
                    'sha256_raw' => $rawHex,
                ];
            }
        }

        return [
            'clean'      => false,
            'source'     => '',
            'sha256_raw' => $rawHex,
        ];
    }

    /**
     * Convenience boolean wrapper for callers checking whether a file is verified clean.
     */
    public static function isKnownClean(string $filePath): bool {
        return self::verifyClean($filePath)['clean'];
    }
}
