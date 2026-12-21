<?php
declare(strict_types=1);

namespace WebCareProScanner\Security;

use WebCareProScanner\Core\MemoryGuard;
use WebCareProScanner\Firewall\HtaccessVaultManager;

if (!defined('ABSPATH')) {
    exit;
}

/** Stage only encrypted bytes. The caller owns the job lock and the authenticated index. */
final class RotationFile {
    public const int INLINE_LIMIT = 4194304;

    public static function digest(string $path): string {
        $hash = RotationInventory::private_path($path) ? @hash_file('sha256', $path) : false;
        if (!$hash) {
            throw new \RuntimeException('storage');
        }
        return $hash;
    }

    public static function read(string $path, int $limit = self::INLINE_LIMIT): string {
        if (!RotationInventory::private_path($path) || ($size = @filesize($path)) === false
            || $size < 1 || $size > $limit) {
            throw new \RuntimeException('storage');
        }
        $value = MemoryGuard::assert_safe_file_read($path, $limit);
        if ($value === null || strlen($value) !== $size) {
            throw new \RuntimeException('memory');
        }
        return $value;
    }

    /** Atomic same-volume replacement after both source and destination comparisons. */
    public static function write(string $path, string $bytes, ?string $copy_from = null, ?string $expected = null, ?string $copy_digest = null): void {
        // Keep interrupted copies out of the live inventory. The journal lock serializes retries.
        $stage = ($expected === null ? $path : ($copy_from ?? $path)) . '.pending';
        if (file_exists($stage) || is_link($stage)) {
            if (!RotationInventory::private_path($stage)) {
                throw new \RuntimeException('storage');
            }
            wp_delete_file($stage);
        }
        $digest = $copy_from !== null ? self::digest($copy_from) : hash('sha256', $bytes);
        if ($copy_digest !== null && $digest !== $copy_digest) {
            throw new \RuntimeException('changed');
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Exclusive local stage, never a public URL.
        $out = @fopen($stage, 'xb');
        if (!$out) {
            throw new \RuntimeException('storage');
        }
        $in = null;
        try {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Owner-only before any writes.
            if (!@chmod($stage, 0600)) {
                throw new \RuntimeException('storage');
            }
            if ($copy_from !== null) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Copy the private archive without buffering it.
                $in = @fopen($copy_from, 'rb');
                if (!$in || stream_copy_to_stream($in, $out) !== filesize($copy_from)) {
                    throw new \RuntimeException('storage');
                }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Verify the exact length of the sealed journal.
            } elseif (fwrite($out, $bytes) !== strlen($bytes)) {
                throw new \RuntimeException('storage');
            }
            if (!fflush($out) || !function_exists('fsync') || !@fsync($out) || self::digest($stage) !== $digest) {
                throw new \RuntimeException('storage');
            }
            if ($expected !== null && self::digest($path) !== $expected) {
                throw new \RuntimeException('changed');
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomically publish authenticated bytes on the same private volume.
            if (is_link($path) || !@rename($stage, $path) || SecretVault::sync_directory_metadata(dirname($path)) !== true
                || self::digest($path) !== $digest) {
                throw new \RuntimeException('storage');
            }
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Release the private stage.
            fclose($out);
            if (is_resource($in)) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Release the private source.
                fclose($in);
            }
            if (is_file($stage)) {
                wp_delete_file($stage);
            }
        }
    }

    public static function stage(string $root, string $name, array $item, string $base, string $new_key): string {
        $source = RotationInventory::path($root, $name);
        $backup = $base . '.before';
        $next = $base . '.after';
        if (self::digest($source) !== $item['before']) {
            throw new \RuntimeException('changed');
        }
        self::write($backup, '', $source, null, $item['before']);
        if (self::digest($backup) !== $item['before']) {
            throw new \RuntimeException('changed');
        }
        if (RotationInventory::format($name) === 'stream') {
            $result = VaultArchive::rotate($backup, $next, $new_key);
            if ($result['dir_synced'] !== true) {
                throw new \RuntimeException('storage');
            }
        } else {
            self::inline($backup, $name, null, $next, $new_key);
        }
        self::verify($next, $name, $new_key);
        return self::digest($next);
    }

    public static function verify(string $path, string $name, ?string $key): void {
        if (RotationInventory::format($name) === 'stream') {
            VaultArchive::verify($path, $key);
        } else {
            self::inline($path, $name, $key);
        }
    }

    private static function inline(string $path, string $name, ?string $read_key, ?string $dest = null, ?string $new_key = null): void {
        $size = filesize($path);
        if (!$size || $size > self::INLINE_LIMIT || MemoryGuard::get_remaining_budget_bytes(0.65) < 10 * $size + 1048576) {
            throw new \LengthException('memory');
        }
        $input = self::read($path);
        $format = RotationInventory::format($name);
        $envelope = [];
        if ($format === 'envelope') {
            $envelope = json_decode($input, true, 8, JSON_THROW_ON_ERROR);
            if (!is_array($envelope) || ($envelope['id'] ?? '') !== basename($name, '.qvault')) {
                throw new \RuntimeException('integrity');
            }
            $input = $envelope['cipher'] ?? '';
        } elseif ($format === 'server') {
            if (!str_starts_with($input, HtaccessVaultManager::ARCHIVE_HEADER)) {
                throw new \RuntimeException('integrity');
            }
            $input = substr($input, strlen(HtaccessVaultManager::ARCHIVE_HEADER));
        }
        $value = $read_key !== null ? SecretVault::decrypt_with_key($input, $read_key) : SecretVault::decrypt_required($input);
        if ($value === false || ($format === 'envelope' && (($envelope['sha256'] ?? '') !== hash('sha256', $value)
            || ($envelope['size'] ?? -1) !== strlen($value)))) {
            throw new \RuntimeException('integrity');
        }
        if (in_array($format, ['row', 'account', 'manifest'], true) && PrivateSnapshot::decode($name, $value) === null) {
            throw new \RuntimeException('integrity');
        }
        if ($format === 'server') {
            $json = json_decode($value, true, 16, JSON_THROW_ON_ERROR);
            if (!is_string($json['content'] ?? null) || hash('sha256', $json['content']) !== ($json['sha256'] ?? '')) {
                throw new \RuntimeException('integrity');
            }
        }
        if ($format === 'baseline') {
            if (MemoryGuard::get_remaining_budget_bytes(0.65) < 36 * 1048576) {
                throw new \RuntimeException('memory');
            }
            if (@gzuncompress($value, 16777216) === false) {
                throw new \RuntimeException('integrity');
            }
        }
        if ($dest === null || $new_key === null) {
            return;
        }
        $output = SecretVault::encrypt_with_key($value, $new_key);
        if (SecretVault::decrypt_with_key($output, $new_key) !== $value) {
            throw new \RuntimeException('integrity');
        }
        if ($format === 'envelope') {
            $envelope['cipher'] = $output;
            $output = json_encode($envelope, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES) . "\n";
        } elseif ($format === 'server') {
            $output = HtaccessVaultManager::ARCHIVE_HEADER . $output;
        }
        self::write($dest, $output);
    }
}
