<?php
declare(strict_types=1);

namespace WebCareProScanner\Integrity;

use WebCareProScanner\Scanner\CleanHashFilter;
use WebCareProScanner\Vault\VaultLocator;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * VendorSkeletonFilter
 *
 * Constant-memory O(log N) binary search over the Ed25519-signed `WCPSKEL1`
 * 64-bit normalized AST skeleton index (`intelligence/vendor-skeletons.dat`).
 * Recognizes `PHP-Scoper` / `Strauss` / `Mozart` namespace-prefixed Composer libraries
 * without weakening top-level taint or sink checks.
 *
 * Format (`WCPSKEL1`):
 *   - 32-byte header: magic "WCPSKEL1" (8B) + uint32 BE count N (4B) + uint64 BE ts (8B) + 12B zero pad
 *   - N * 8 bytes: lexicographically sorted raw 64-bit BLAKE2b AST skeleton digests
 *   - Detached Ed25519 signature file (`<index>.sig`, 128 hex chars)
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class VendorSkeletonFilter {

    public const string MAGIC        = 'WCPSKEL1';
    public const int HEADER_BYTES    = 32;
    public const int RECORD_BYTES    = 8;
    public const string FILENAME     = 'vendor-skeletons.dat';

    public static ?string $customIndexPath     = null;
    public static ?string $customPublicKeyHex  = null;

    /** @var array<string, array{valid: bool, count: int}> */
    private static array $validatedCache = [];

    public static function resetCache(): void {
        self::$validatedCache = [];
    }

    /**
     * Resolve active `vendor-skeletons.dat` path (test override -> Vault -> bundled intelligence/).
     */
    public static function resolveIndexPath(): string {
        if (self::$customIndexPath !== null && self::$customIndexPath !== '') {
            return str_replace('\\', '/', self::$customIndexPath);
        }

        if (class_exists(VaultLocator::class)) {
            $vaultPath = rtrim(str_replace('\\', '/', VaultLocator::getIntelligenceDir()), '/') . '/' . self::FILENAME;
            if (is_file($vaultPath) && is_readable($vaultPath)) {
                return $vaultPath;
            }
        }

        if (defined('WEBCAREPROSCAN_PATH')) {
            $bundled = rtrim(str_replace('\\', '/', (string) WEBCAREPROSCAN_PATH), '/') . '/intelligence/' . self::FILENAME;
            if (is_file($bundled) && is_readable($bundled)) {
                return $bundled;
            }
        }

        return '';
    }

    /**
     * Return active skeleton record count (0 if missing or signature verification fails).
     */
    public static function getVerifiedCount(?string $indexPath = null, ?string $publicKeyHex = null): int {
        $path = ($indexPath !== null && $indexPath !== '')
            ? str_replace('\\', '/', $indexPath)
            : self::resolveIndexPath();
        if ($path === '' || !is_file($path) || !is_readable($path)) {
            return 0;
        }
        $meta = self::validateAndGetCount($path, $publicKeyHex);
        return $meta['valid'] ? $meta['count'] : 0;
    }

    /**
     * Constant-memory O(log N) lookup for an 8-byte raw BLAKE2b AST skeleton digest.
     */
    public static function containsSkeleton64(string $raw8Bytes, ?string $indexPath = null, ?string $publicKeyHex = null): bool {
        if (strlen($raw8Bytes) !== self::RECORD_BYTES) {
            return false;
        }

        $path = ($indexPath !== null && $indexPath !== '')
            ? str_replace('\\', '/', $indexPath)
            : self::resolveIndexPath();
        if ($path === '' || !is_file($path) || !is_readable($path)) {
            return false;
        }

        $meta = self::validateAndGetCount($path, $publicKeyHex);
        if (!$meta['valid'] || $meta['count'] <= 0) {
            return false;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fh = @fopen($path, 'rb');
        if (!is_resource($fh)) {
            return false;
        }

        try {
            $lo = 0;
            $hi = $meta['count'] - 1;
            while ($lo <= $hi) {
                $mid    = $lo + (($hi - $lo) >> 1);
                $offset = self::HEADER_BYTES + ($mid * self::RECORD_BYTES);
                if (@fseek($fh, $offset, SEEK_SET) !== 0) {
                    return false;
                }
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
                $rec = @fread($fh, self::RECORD_BYTES);
                if (!is_string($rec) || strlen($rec) !== self::RECORD_BYTES) {
                    return false;
                }
                $cmp = strcmp($rec, $raw8Bytes);
                if ($cmp === 0) {
                    return true;
                }
                if ($cmp < 0) {
                    $lo = $mid + 1;
                } else {
                    $hi = $mid - 1;
                }
            }
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($fh);
        }

        return false;
    }

    /**
     * Validate `WCPSKEL1` header, size invariant, and detached Ed25519 signature (memoized per request).
     *
     * @return array{valid: bool, count: int}
     */
    private static function validateAndGetCount(string $path, ?string $publicKeyHex): array {
        $mtime = @filemtime($path) ?: 0;
        $size  = @filesize($path);
        if (!is_int($size) || $size < self::HEADER_BYTES) {
            return ['valid' => false, 'count' => 0];
        }

        $isUnsignedTestOverride = defined('WEBCAREPROSCAN_TESTING')
            && WEBCAREPROSCAN_TESTING
            && self::$customIndexPath !== null
            && self::$customIndexPath !== ''
            && str_replace('\\', '/', self::$customIndexPath) === $path
            && $publicKeyHex === null
            && (self::$customPublicKeyHex === null || self::$customPublicKeyHex === '');

        $pubHex = $isUnsignedTestOverride
            ? ''
            : (($publicKeyHex !== null && trim($publicKeyHex) !== '')
                ? strtolower(trim($publicKeyHex))
                : ((self::$customPublicKeyHex !== null && trim(self::$customPublicKeyHex) !== '')
                    ? strtolower(trim(self::$customPublicKeyHex))
                    : CleanHashFilter::getPinnedPublicKeyHex()));

        $cacheKey = $path . '|' . $mtime . '|' . $size . '|' . $pubHex;
        if (isset(self::$validatedCache[$cacheKey])) {
            return self::$validatedCache[$cacheKey];
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fh = @fopen($path, 'rb');
        if (!is_resource($fh)) {
            return self::$validatedCache[$cacheKey] = ['valid' => false, 'count' => 0];
        }

        try {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
            $header = @fread($fh, self::HEADER_BYTES);
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($fh);
        }

        if (!is_string($header) || strlen($header) !== self::HEADER_BYTES || substr($header, 0, 8) !== self::MAGIC) {
            return self::$validatedCache[$cacheKey] = ['valid' => false, 'count' => 0];
        }

        $unpacked = @unpack('Ncount/Jts', substr($header, 8, 12));
        if (!is_array($unpacked) || !isset($unpacked['count'])) {
            return self::$validatedCache[$cacheKey] = ['valid' => false, 'count' => 0];
        }

        $count        = (int) $unpacked['count'];
        $expectedSize = self::HEADER_BYTES + ($count * self::RECORD_BYTES);
        if ($count < 0 || $expectedSize !== $size) {
            return self::$validatedCache[$cacheKey] = ['valid' => false, 'count' => 0];
        }

        if (!$isUnsignedTestOverride) {
            if ($pubHex === '' || !CleanHashFilter::verifyDetachedEd25519File($path, $pubHex)) {
                return self::$validatedCache[$cacheKey] = ['valid' => false, 'count' => 0];
            }
        }

        return self::$validatedCache[$cacheKey] = ['valid' => true, 'count' => $count];
    }
}
