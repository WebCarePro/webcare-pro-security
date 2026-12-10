<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall\CAF;

use WebCareProScanner\Scanner\CleanHashFilter;
use WebCareProScanner\Vault\VaultLocator;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * BehaviorPackReader
 *
 * Constant-memory O(log N) binary lookup over the offline Ed25519-signed
 * `WCPCAF1\0` behavioral knowledge pack (`intelligence/caf-behavior-pack.dat`).
 *
 * Runs strictly on lifecycle compilation / advisor sync (never per public page load)
 * so Strict Local Mode has zero-egress awareness of how installed plugins and themes
 * legitimately behave without hardcoding per-plugin allowlists.
 *
 * Format (`WCPCAF1\0`):
 *   - 32-byte header: "WCPCAF1\0" (8B) + uint16 ver=1 + uint16 res=0 + uint32 count N + uint32 epoch + uint64 gen_at + 4B pad
 *   - N * 24-byte sorted directory: [id_key128 (16B) | offset (uint32 BE) | length (uint32 BE)]
 *   - Concatenated UTF-8 JSON behavioral contracts
 *   - Detached Ed25519 signature file (`<pack>.sig`, 128 lowercase hex chars)
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class BehaviorPackReader {

    public const string MAGIC               = "WCPCAF1\0";
    public const int HEADER_BYTES           = 32;
    public const int DIR_ENTRY_BYTES        = 24;
    public const string FILENAME            = 'caf-behavior-pack.dat';

    public const int FLAG_BUILDER_HTML_CSS  = 0x001;
    public const int FLAG_JSON_AST_TREE     = 0x002;
    public const int FLAG_SERIALIZED_LEGACY = 0x004;
    public const int FLAG_EMAIL_MARKUP_HTML = 0x008;
    public const int FLAG_CODE_SNIPPET_RAW  = 0x010;
    public const int FLAG_SQL_KEYWORD_UI    = 0x020;
    public const int FLAG_CHUNKED_UPLOAD    = 0x040;
    public const int FLAG_BINARY_DOWNLOAD   = 0x080;
    public const int FLAG_WEBHOOK_HMAC      = 0x100;
    public const int FLAG_ADMIN_SETTINGS    = 0x200;
    public const int FLAG_AUTHORING_MASK    = 0x03F;

    private const array ECOSYSTEM_BITS = [
        0x01 => 'page_builder',
        0x02 => 'commerce',
        0x04 => 'forms',
        0x08 => 'lms_membership',
        0x10 => 'community_forum',
        0x20 => 'seo_marketing',
        0x40 => 'email_smtp',
        0x80 => 'backup_migration',
    ];

    public static ?string $customPackPath      = null;
    public static ?string $customPublicKeyHex  = null;

    /** @var array<string, array{valid: bool, count: int, epoch: int, file_size: int}> */
    private static array $validatedCache = [];

    public static function resetCache(): void {
        self::$validatedCache = [];
    }

    /**
     * Resolve active `caf-behavior-pack.dat` path (test override -> Vault -> bundled intelligence/).
     */
    public static function resolvePackPath(): string {
        if (self::$customPackPath !== null && self::$customPackPath !== '') {
            return str_replace('\\', '/', self::$customPackPath);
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
     * Return verified entry count inside the active `WCPCAF1\0` pack (0 if missing/invalid).
     */
    public static function getVerifiedCount(?string $packPath = null, ?string $publicKeyHex = null): int {
        $path = ($packPath !== null && $packPath !== '')
            ? str_replace('\\', '/', $packPath)
            : self::resolvePackPath();
        if ($path === '' || !is_file($path) || !is_readable($path)) {
            return 0;
        }
        $meta = self::validateAndGetMeta($path, $publicKeyHex);
        return $meta['valid'] ? $meta['count'] : 0;
    }

    /**
     * Look up one package (`plugin:slug` or `theme:slug`) via O(log N) binary search.
     *
     * @return array<string, mixed>|null
     */
    public static function lookupCanonical(string $canonicalId, ?string $packPath = null, ?string $publicKeyHex = null): ?array {
        $res = self::lookupMany([$canonicalId], $packPath, $publicKeyHex);
        $key = strtolower(trim($canonicalId));
        return $res[$key] ?? null;
    }

    /**
     * Batch look up multiple canonical IDs (`plugin:elementor-pro`, `theme:bricks`, etc.) under one file handle.
     *
     * @param list<string> $canonicalIds
     * @return array<string, array<string, mixed>>
     */
    public static function lookupMany(array $canonicalIds, ?string $packPath = null, ?string $publicKeyHex = null): array {
        if (empty($canonicalIds)) {
            return [];
        }

        $path = ($packPath !== null && $packPath !== '')
            ? str_replace('\\', '/', $packPath)
            : self::resolvePackPath();
        if ($path === '' || !is_file($path) || !is_readable($path)) {
            return [];
        }

        $meta = self::validateAndGetMeta($path, $publicKeyHex);
        if (!$meta['valid'] || $meta['count'] <= 0) {
            return [];
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Constant-memory O(log N) seek over signed local intelligence pack.
        $fh = @fopen($path, 'rb');
        if (!is_resource($fh)) {
            return [];
        }

        $out = [];
        try {
            $count    = $meta['count'];
            $dataMin  = self::HEADER_BYTES + ($count * self::DIR_ENTRY_BYTES);
            $fileSize = $meta['file_size'];

            foreach ($canonicalIds as $rawId) {
                $canon = strtolower(trim((string) $rawId));
                if ($canon === '' || isset($out[$canon])) {
                    continue;
                }
                $target = substr(hash('sha256', $canon, true), 0, 16);
                $lo     = 0;
                $hi     = $count - 1;
                while ($lo <= $hi) {
                    $mid    = $lo + (($hi - $lo) >> 1);
                    $dirOff = self::HEADER_BYTES + ($mid * self::DIR_ENTRY_BYTES);
                    if (@fseek($fh, $dirOff, SEEK_SET) !== 0) {
                        break;
                    }
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Fixed 24-byte directory record read.
                    $entry = @fread($fh, self::DIR_ENTRY_BYTES);
                    if (!is_string($entry) || strlen($entry) !== self::DIR_ENTRY_BYTES) {
                        break;
                    }
                    $cmp = strcmp(substr($entry, 0, 16), $target);
                    if ($cmp === 0) {
                        $loc = @unpack('Npoff/Nplen', substr($entry, 16, 8));
                        if (!is_array($loc)) {
                            break;
                        }
                        $pOff = (int) $loc['poff'];
                        $pLen = (int) $loc['plen'];
                        if ($pOff < $dataMin || $pLen <= 0 || $pLen > 131072 || ($pOff + $pLen) > $fileSize) {
                            break;
                        }
                        if (@fseek($fh, $pOff, SEEK_SET) !== 0) {
                            break;
                        }
                        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Bounded JSON contract read.
                        $json = @fread($fh, $pLen);
                        if (is_string($json) && $json !== '' && json_validate($json)) {
                            $decoded = json_decode($json, true);
                            if (is_array($decoded)) {
                                $out[$canon] = $decoded;
                            }
                        }
                        break;
                    }
                    if ($cmp < 0) {
                        $lo = $mid + 1;
                    } else {
                        $hi = $mid - 1;
                    }
                }
            }
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($fh);
        }

        return $out;
    }

    /**
     * Decode an 8-bit `WCPCAF1` ecosystem bitmask into ecosystem string tags.
     *
     * @return list<string>
     */
    public static function decodeEcosystemMask(int $mask): array {
        $tags = [];
        foreach (self::ECOSYSTEM_BITS as $bit => $name) {
            if (($mask & $bit) !== 0) {
                $tags[] = $name;
            }
        }
        return $tags;
    }

    /**
     * Validate Ed25519 detached `.sig` and parse `WCPCAF1\0` header once per request/path.
     *
     * @return array{valid: bool, count: int, epoch: int, file_size: int}
     */
    private static function validateAndGetMeta(string $path, ?string $publicKeyHex = null): array {
        $pubHex = ($publicKeyHex !== null && $publicKeyHex !== '')
            ? strtolower(trim($publicKeyHex))
            : ((self::$customPublicKeyHex !== null && self::$customPublicKeyHex !== '')
                ? strtolower(trim(self::$customPublicKeyHex))
                : CleanHashFilter::getPinnedPublicKeyHex());

        $cacheKey = $path . '|' . $pubHex;
        if (isset(self::$validatedCache[$cacheKey])) {
            return self::$validatedCache[$cacheKey];
        }

        $fail = ['valid' => false, 'count' => 0, 'epoch' => 0, 'file_size' => 0];
        if (!preg_match('/\A[a-f0-9]{64}\z/', $pubHex) || !function_exists('sodium_crypto_sign_verify_detached')) {
            return self::$validatedCache[$cacheKey] = $fail;
        }

        $sigPath = $path . '.sig';
        if (!is_file($sigPath) || !is_readable($sigPath)) {
            return self::$validatedCache[$cacheKey] = $fail;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
        $sigHex = strtolower(trim((string) @file_get_contents($sigPath)));
        if (preg_match('/\A[a-f0-9]{128}\z/', $sigHex) !== 1) {
            return self::$validatedCache[$cacheKey] = $fail;
        }

        $sigBin = @hex2bin($sigHex);
        $pubBin = @hex2bin($pubHex);
        if (!is_string($sigBin) || !is_string($pubBin)) {
            return self::$validatedCache[$cacheKey] = $fail;
        }

        $fileSize = (int) (@filesize($path) ?: 0);
        if ($fileSize < self::HEADER_BYTES || $fileSize > 16777216) {
            return self::$validatedCache[$cacheKey] = $fail;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
        $bytes = @file_get_contents($path);
        if (!is_string($bytes) || strlen($bytes) !== $fileSize) {
            return self::$validatedCache[$cacheKey] = $fail;
        }

        if (substr($bytes, 0, 8) !== self::MAGIC) {
            return self::$validatedCache[$cacheKey] = $fail;
        }

        try {
            if (!sodium_crypto_sign_verify_detached($sigBin, $bytes, $pubBin)) {
                return self::$validatedCache[$cacheKey] = $fail;
            }
        } catch (\Throwable $e) {
            return self::$validatedCache[$cacheKey] = $fail;
        }

        $hdr = @unpack('nver/nres/Ncount/Nepoch/Jgen_at/Npad', substr($bytes, 8, 24));
        if (!is_array($hdr) || (int) $hdr['ver'] !== 1) {
            return self::$validatedCache[$cacheKey] = $fail;
        }

        $count  = (int) $hdr['count'];
        $dirEnd = self::HEADER_BYTES + ($count * self::DIR_ENTRY_BYTES);
        if ($count < 0 || $dirEnd > $fileSize) {
            return self::$validatedCache[$cacheKey] = $fail;
        }

        return self::$validatedCache[$cacheKey] = [
            'valid'     => true,
            'count'     => $count,
            'epoch'     => (int) $hdr['epoch'],
            'file_size' => $fileSize,
        ];
    }
}
