<?php
declare(strict_types=1);

namespace WebCareProScanner\Integrity;

use WebCareProScanner\Core\PrivacyGate;
use WebCareProScanner\Security\ReleaseManifest;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * CleanEcosystemFilter
 *
 * Constant-memory O(log N) binary hash index (`WCPECO1\0`) for verified clean
 * WordPress ecosystem vendor/library files calibrated offline from the local
 * multi-thousand package corpus.
 *
 * Format:
 *   - 32-byte header: magic "WCPECO1\0" (8B) + uint32 BE count N (4B) + uint64 BE timestamp (8B) + 12B zero padding
 *   - N * 16 bytes: lexicographically sorted raw 128-bit truncated SHA-256 digests
 *   - Optional detached Ed25519 signature file (`<index>.sig`) verified once per (path, mtime, size)
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class CleanEcosystemFilter {

    private const string MAGIC = "WCPECO1\0";
    private const int HEADER_BYTES = 32;
    private const int RECORD_BYTES = 16;

    /**
     * Optional override path and public key for deterministic unit testing.
     */
    public static ?string $custom_index_path = null;
    public static ?string $custom_public_key_hex = null;

    /**
     * Memoized validation metadata keyed by "path|mtime|size" so signature + header checks
     * run at most once per PHP request.
     *
     * @var array<string, array{valid: bool, count: int}>
     */
    private static array $validated_index_cache = [];

    /**
     * Reset per-request memoization cache (for testing).
     */
    public static function reset_cache(): void {
        self::$validated_index_cache = [];
    }

    /**
     * Resolve active binary index path (custom override -> private vault -> bundled plugin asset).
     */
    public static function resolve_index_path(): string {
        if (self::$custom_index_path !== null && self::$custom_index_path !== '') {
            return str_replace('\\', '/', self::$custom_index_path);
        }

        if (class_exists(\WebCareProScanner\Vault\VaultLocator::class)) {
            $vault_dir = rtrim(str_replace('\\', '/', \WebCareProScanner\Vault\VaultLocator::getIntelligenceDir()), '/');
            if ($vault_dir !== '') {
                $vault_eco = $vault_dir . '/clean-ecosystem.bin';
                if (is_file($vault_eco) && is_readable($vault_eco)) {
                    return $vault_eco;
                }
            }
        }

        if (class_exists(PrivacyGate::class)) {
            $root = PrivacyGate::resolve_storage_root();
            if ($root !== '') {
                $vault_index = rtrim(str_replace('\\', '/', $root), '/') . '/intelligence/clean-ecosystem.bin';
                if (is_file($vault_index) && is_readable($vault_index)) {
                    return $vault_index;
                }
            }
        }

        if (defined('WEBCAREPROSCAN_PATH')) {
            $plugin_base = rtrim(str_replace('\\', '/', (string) WEBCAREPROSCAN_PATH), '/');
            foreach ([$plugin_base . '/intelligence/clean-ecosystem.bin', $plugin_base . '/includes/Integrity/clean-ecosystem.bin'] as $bundled) {
                if (is_file($bundled) && is_readable($bundled)) {
                    return $bundled;
                }
            }
        }

        return '';
    }

    /**
     * Resolve configured Ed25519 public key (64 hex chars / 32 bytes), if any.
     */
    private static function resolve_public_key_hex(?string $explicit_key_hex = null): string {
        $candidates = [];
        if ($explicit_key_hex !== null && $explicit_key_hex !== '') {
            $candidates[] = $explicit_key_hex;
        }
        if (self::$custom_public_key_hex !== null && self::$custom_public_key_hex !== '') {
            $candidates[] = self::$custom_public_key_hex;
        }
        if (defined('WEBCARE_ECOSYSTEM_PUBKEY') && is_string(WEBCARE_ECOSYSTEM_PUBKEY) && WEBCARE_ECOSYSTEM_PUBKEY !== '') {
            $candidates[] = WEBCARE_ECOSYSTEM_PUBKEY;
        }
        if (class_exists(\WebCareProScanner\Scanner\CleanHashFilter::class)) {
            $pinned = \WebCareProScanner\Scanner\CleanHashFilter::getPinnedPublicKeyHex();
            if ($pinned !== '') {
                $candidates[] = $pinned;
            }
        }
        if (class_exists(ReleaseManifest::class)) {
            foreach (ReleaseManifest::trusted_keys() as $k => $v) {
                if (is_string($v) && preg_match('/\A[a-fA-F0-9]{64}\z/', trim($v)) === 1) {
                    $candidates[] = $v;
                } elseif (is_string($k) && str_contains(strtolower($k), 'ed25519') && is_string($v)) {
                    $candidates[] = $v;
                }
            }
        }

        foreach ($candidates as $cand) {
            $clean = strtolower(trim($cand));
            if (preg_match('/\A[a-f0-9]{64}\z/', $clean) === 1) {
                return $clean;
            }
        }

        return '';
    }

    /**
     * Constant-memory O(log N) binary search for a 32-char lowercase hex prefix (128-bit truncated SHA-256).
     */
    public static function contains_hex_prefix(string $hex32, ?string $index_path = null, ?string $public_key_hex = null): bool {
        $clean_hex = strtolower(trim($hex32));
        if (preg_match('/\A[a-f0-9]{32}\z/', $clean_hex) !== 1) {
            return false;
        }

        $target_bin = @hex2bin($clean_hex);
        if (!is_string($target_bin) || strlen($target_bin) !== self::RECORD_BYTES) {
            return false;
        }

        $path = ($index_path !== null && $index_path !== '')
            ? str_replace('\\', '/', $index_path)
            : self::resolve_index_path();

        if ($path === '' || !is_file($path) || !is_readable($path)) {
            return false;
        }

        $meta = self::validate_and_get_count($path, $public_key_hex);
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
                $cmp = strcmp($rec, $target_bin);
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
     * Validate binary header, file size invariant, and optional Ed25519 signature (cached per request).
     *
     * @return array{valid: bool, count: int}
     */
    private static function validate_and_get_count(string $path, ?string $public_key_hex): array {
        $mtime = @filemtime($path) ?: 0;
        $size  = @filesize($path);
        if (!is_int($size) || $size < self::HEADER_BYTES) {
            return ['valid' => false, 'count' => 0];
        }

        $is_unsigned_test_override = defined('WEBCAREPROSCAN_TESTING')
            && WEBCAREPROSCAN_TESTING
            && self::$custom_index_path !== null
            && self::$custom_index_path !== ''
            && str_replace('\\', '/', self::$custom_index_path) === $path
            && $public_key_hex === null
            && (self::$custom_public_key_hex === null || self::$custom_public_key_hex === '');
        $pub_hex   = $is_unsigned_test_override ? '' : self::resolve_public_key_hex($public_key_hex);
        $cache_key = $path . '|' . $mtime . '|' . $size . '|' . $pub_hex;
        if (isset(self::$validated_index_cache[$cache_key])) {
            return self::$validated_index_cache[$cache_key];
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fh = @fopen($path, 'rb');
        if (!is_resource($fh)) {
            return self::$validated_index_cache[$cache_key] = ['valid' => false, 'count' => 0];
        }

        try {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
            $header = @fread($fh, self::HEADER_BYTES);
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($fh);
        }

        if (!is_string($header) || strlen($header) !== self::HEADER_BYTES) {
            return self::$validated_index_cache[$cache_key] = ['valid' => false, 'count' => 0];
        }

        if (substr($header, 0, 8) !== self::MAGIC) {
            return self::$validated_index_cache[$cache_key] = ['valid' => false, 'count' => 0];
        }

        $unpacked = @unpack('Ncount/Jts', substr($header, 8, 12));
        if (!is_array($unpacked) || !isset($unpacked['count'])) {
            return self::$validated_index_cache[$cache_key] = ['valid' => false, 'count' => 0];
        }

        $count         = (int) $unpacked['count'];
        $expected_size = self::HEADER_BYTES + ($count * self::RECORD_BYTES);
        if ($count < 0 || $expected_size !== $size) {
            return self::$validated_index_cache[$cache_key] = ['valid' => false, 'count' => 0];
        }

        // Fail-closed Ed25519 signature verification: production runtime NEVER trusts an unsigned binary index.
        // Only explicit unit-test fixtures with a custom test index path may skip signature verification.
        if ($pub_hex === '') {
            $allow_unsigned_test = defined('WEBCAREPROSCAN_TESTING')
                && WEBCAREPROSCAN_TESTING
                && self::$custom_index_path !== null
                && self::$custom_index_path !== '';
            if (!$allow_unsigned_test) {
                return self::$validated_index_cache[$cache_key] = ['valid' => false, 'count' => 0];
            }
        } else {
            if (!function_exists('sodium_crypto_sign_verify_detached')) {
                return self::$validated_index_cache[$cache_key] = ['valid' => false, 'count' => 0];
            }
            $sig_path = $path . '.sig';
            if (!is_file($sig_path) || !is_readable($sig_path)) {
                return self::$validated_index_cache[$cache_key] = ['valid' => false, 'count' => 0];
            }

            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
            $sig_raw = trim((string) @file_get_contents($sig_path, false, null, 0, 256));
            $sig_bin = '';
            if (strlen($sig_raw) === SODIUM_CRYPTO_SIGN_BYTES) {
                $sig_bin = $sig_raw;
            } elseif (preg_match('/\A[a-fA-F0-9]{128}\z/', $sig_raw) === 1) {
                $decoded = @hex2bin($sig_raw);
                $sig_bin = is_string($decoded) ? $decoded : '';
            }

            $pub_bin = @hex2bin($pub_hex);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
            $payload = @file_get_contents($path);
            if (
                !is_string($pub_bin)
                || strlen($pub_bin) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES
                || strlen($sig_bin) !== SODIUM_CRYPTO_SIGN_BYTES
                || !is_string($payload)
                || !@sodium_crypto_sign_verify_detached($sig_bin, $payload, $pub_bin)
            ) {
                return self::$validated_index_cache[$cache_key] = ['valid' => false, 'count' => 0];
            }
        }

        return self::$validated_index_cache[$cache_key] = ['valid' => true, 'count' => $count];
    }

    /**
     * Build a sorted, deduplicated WCPECO1\0 binary index file and optional detached Ed25519 signature.
     *
     * @param array<int, string> $hex32_list
     * @return array{success: bool, count: int, bytes: int, sig_path: ?string, error?: string}
     */
    public static function build_binary_index(
        array $hex32_list,
        string $output_path,
        ?string $ed25519_secret_key_hex = null
    ): array {
        $dir = dirname($output_path);
        if (!is_dir($dir)) {
            if (function_exists('wp_mkdir_p')) {
                wp_mkdir_p($dir);
            } else {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir
                @mkdir($dir, 0750, true);
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($dir, 0750);
        }
        if (!is_dir($dir) || !wp_is_writable($dir)) {
            return ['success' => false, 'count' => 0, 'bytes' => 0, 'sig_path' => null, 'error' => 'output_dir_not_writable'];
        }

        $bin_records = [];
        foreach ($hex32_list as $hex) {
            if (!is_string($hex)) {
                continue;
            }
            $clean = strtolower(trim($hex));
            if (preg_match('/\A[a-f0-9]{32}\z/', $clean) !== 1) {
                continue;
            }
            $bin = @hex2bin($clean);
            if (is_string($bin) && strlen($bin) === self::RECORD_BYTES) {
                $bin_records[$bin] = true;
            }
        }

        $unique_bins = array_keys($bin_records);
        usort($unique_bins, 'strcmp');

        $count  = count($unique_bins);
        $header = self::MAGIC . pack('N', $count) . pack('J', time()) . str_repeat("\x00", 12);
        $body   = $header . implode('', $unique_bins);

        $tmp = $dir . '/.eco-index-' . bin2hex(random_bytes(6)) . '.tmp';
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
        $written = @file_put_contents($tmp, $body, LOCK_EX);
        if (!is_int($written) || $written !== strlen($body)) {
            if (is_file($tmp)) {
                if (function_exists('wp_delete_file')) {
                    wp_delete_file($tmp);
                } else {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
                    @unlink($tmp);
                }
            }
            return ['success' => false, 'count' => 0, 'bytes' => 0, 'sig_path' => null, 'error' => 'write_failed'];
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($tmp, 0600);

        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename
        if (!@rename($tmp, $output_path)) {
            $copied = @copy($tmp, $output_path);
            if (function_exists('wp_delete_file')) {
                wp_delete_file($tmp);
            } else {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
                @unlink($tmp);
            }
            if (!$copied) {
                return ['success' => false, 'count' => 0, 'bytes' => 0, 'sig_path' => null, 'error' => 'rename_failed'];
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($output_path, 0600);
        }

        $sig_path = null;
        if ($ed25519_secret_key_hex !== null && trim($ed25519_secret_key_hex) !== '') {
            if (!function_exists('sodium_crypto_sign_detached')) {
                return ['success' => false, 'count' => $count, 'bytes' => strlen($body), 'sig_path' => null, 'error' => 'sodium_unavailable'];
            }
            $sk_bin = @hex2bin(strtolower(trim($ed25519_secret_key_hex)));
            if (!is_string($sk_bin) || strlen($sk_bin) !== SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
                return ['success' => false, 'count' => $count, 'bytes' => strlen($body), 'sig_path' => null, 'error' => 'invalid_secret_key'];
            }
            $sig_hex  = bin2hex(sodium_crypto_sign_detached($body, $sk_bin));
            $sig_dest = $output_path . '.sig';
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
            if (@file_put_contents($sig_dest, $sig_hex . "\n", LOCK_EX) === false) {
                return ['success' => false, 'count' => $count, 'bytes' => strlen($body), 'sig_path' => null, 'error' => 'sig_write_failed'];
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($sig_dest, 0600);
            $sig_path = $sig_dest;
        }

        self::reset_cache();

        return [
            'success'  => true,
            'count'    => $count,
            'bytes'    => strlen($body),
            'sig_path' => $sig_path,
        ];
    }
}
