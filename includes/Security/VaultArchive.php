<?php
declare(strict_types=1);

namespace WebCareProScanner\Security;

use WebCareProScanner\Core\MemoryGuard;

if (!defined('ABSPATH')) {
    exit;
}

/** One streaming reader for backup, verification, restore and offline rotation. */
final class VaultArchive {
    private const int HEADER_LIMIT = 2048;
    private const int FRAME_OVERHEAD = 32;

    public static function inspect(string $path): array {
        $handle = self::reader($path);
        try {
            [$metadata] = self::header($handle);
            return ['valid' => true, 'meta' => $metadata] + $metadata;
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Release the local archive stream.
            fclose($handle);
        }
    }

    public static function encrypt(string $source, string $destination, string $key): array {
        return self::stream($source, $destination, true, $key, null);
    }

    public static function restore(string $source, string $destination, ?string $key = null): array {
        return self::stream($source, $destination, false, null, $key);
    }

    public static function verify(string $source, ?string $key = null): array {
        return self::stream($source, null, false, null, $key);
    }

    public static function rotate(string $source, string $destination, string $new_key): array {
        return self::stream($source, $destination, false, $new_key, null);
    }

    /** @return resource */
    private static function reader(string $source) {
        if (!is_file($source) || is_link($source) || !stream_is_local($source)) {
            throw new \RuntimeException('Local file unavailable.');
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Stream a private file in bounded frames.
        $handle = @fopen($source, 'rb');
        if (!$handle) {
            throw new \RuntimeException('Local file is not readable.');
        }
        return $handle;
    }

    /** @param resource $handle */
    private static function header($handle): array {
        $magic = fgets($handle, 64);
        $line = fgets($handle, self::HEADER_LIMIT);
        if ($magic !== SecretVault::ARCHIVE_HEADER || !is_string($line) || !str_ends_with($line, "\n")) {
            throw new \UnexpectedValueException('Invalid vault archive header.');
        }
        $meta = json_decode($line, true, 3);
        $size = $meta['file_size'] ?? null;
        $chunks = $meta['chunks'] ?? null;
        $stats = fstat($handle);
        if (!$stats || !is_array($meta) || !is_int($size) || $size < 0
            || ($meta['format'] ?? null) !== SecretVault::VAULT_FORMAT_CHUNKED
            || ($meta['chunk_size'] ?? null) !== SecretVault::CHUNK_SIZE
            || !is_int($chunks) || $chunks < 1 || $chunks > 4294967295
            || $chunks !== (int) ceil(max(1, $size) / SecretVault::CHUNK_SIZE)
            || !is_string($meta['generation'] ?? null) || !preg_match('/^[a-f0-9]{32}$/D', $meta['generation'])
            || !is_string($meta['orig_sha256'] ?? null) || !preg_match('/^[a-f0-9]{64}$/D', $meta['orig_sha256'])
            || $stats['size'] !== strlen($magic . $line) + $size + self::FRAME_OVERHEAD * $chunks) {
            throw new \UnexpectedValueException('Incomplete or unsupported vault archive.');
        }
        return [$meta, $magic . $line];
    }

    /** @param resource $file */
    private static function bytes($file, int $count): string {
        if ($count === 0) {
            return '';
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Read exactly one bounded archive block.
        $data = fread($file, $count);
        if (!is_string($data) || strlen($data) !== $count) {
            throw new \UnexpectedValueException('Short vault read.');
        }
        return $data;
    }

    /** @param resource $file */
    private static function write($file, string $bytes): void {
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Verify the complete write to an exclusive private stage.
        if (fwrite($file, $bytes) !== strlen($bytes)) {
            throw new \RuntimeException('Short vault write.');
        }
    }

    /** @param resource $file */
    private static function decrypt_frame($file, int $length, string $key, string $aad): string {
        $frame = self::bytes($file, self::FRAME_OVERHEAD);
        if (substr($frame, 0, 4) !== pack('N', $length)) {
            throw new \UnexpectedValueException('Inconsistent vault frame size.');
        }
        $value = openssl_decrypt(self::bytes($file, $length), SecretVault::CIPHER_GCM, $key, OPENSSL_RAW_DATA,
            substr($frame, 4, 12), substr($frame, 16, 16), $aad);
        if (!is_string($value)) {
            throw new \UnexpectedValueException('Vault frame could not be authenticated.');
        }
        return $value;
    }

    private static function encrypt_frame(string $value, string $key, string $aad): string {
        $iv = random_bytes(12);
        $tag = '';
        $bytes = openssl_encrypt($value, SecretVault::CIPHER_GCM, $key, OPENSSL_RAW_DATA, $iv, $tag, $aad, 16);
        if ($bytes === false || strlen($tag) !== 16) {
            throw new \RuntimeException('Vault frame encryption failed.');
        }
        return pack('N', strlen($bytes)) . $iv . $tag . $bytes;
    }

    private static function stream(string $source, ?string $destination, bool $plain_source, ?string $write_key, ?string $read_key): array {
        if (MemoryGuard::get_remaining_budget_bytes(0.65) < 8 * SecretVault::CHUNK_SIZE) {
            throw new \RuntimeException('Insufficient vault memory budget.');
        }
        $input = self::reader($source);
        $output = null;
        $temp = null;
        $synced = null;
        try {
            if ($plain_source) {
                $size = filesize($source);
                $sha = hash_file('sha256', $source);
                if ($size === false || $sha === false) {
                    throw new \RuntimeException('Cannot fingerprint the source.');
                }
                $meta = [
                    'format' => SecretVault::VAULT_FORMAT_CHUNKED,
                    'chunks' => (int) ceil(max(1, $size) / SecretVault::CHUNK_SIZE),
                    'file_size' => $size,
                    'orig_sha256' => $sha,
                    'chunk_size' => SecretVault::CHUNK_SIZE,
                    'created_at' => time(),
                ];
                $header = '';
            } else {
                [$meta, $header] = self::header($input);
                $read_key ??= VaultKeyring::key($meta['generation']);
                if (VaultKeyring::identifier($read_key) !== $meta['generation']) {
                    throw new \RuntimeException('Incorrect vault generation.');
                }
            }
            $new_header = '';
            if ($destination !== null) {
                if ($destination === $source || is_link($destination) || !stream_is_local($destination)
                    || (!is_dir(dirname($destination)) && !wp_mkdir_p(dirname($destination)))) {
                    throw new \RuntimeException('Invalid vault destination.');
                }
                $stage = $destination . '.stage-' . bin2hex(random_bytes(12));
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Exclusive same-directory stage for atomic publication.
                $output = @fopen($stage, 'xb');
                if (!$output) {
                    throw new \RuntimeException('Could not create exclusive vault stage.');
                }
                $temp = $stage;
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Owner-only before any bytes are written.
                if (!@chmod($stage, 0600)) {
                    throw new \RuntimeException('Cannot secure vault stage.');
                }
                if ($write_key !== null) {
                    $meta['generation'] = VaultKeyring::identifier($write_key);
                    $new_header = SecretVault::ARCHIVE_HEADER . json_encode($meta, JSON_THROW_ON_ERROR) . "\n";
                    self::write($output, $new_header);
                }
            }

            $hash = hash_init('sha256');
            $total = 0;
            for ($index = 0; $index < $meta['chunks']; ++$index) {
                $length = min(SecretVault::CHUNK_SIZE, $meta['file_size'] - $total);
                $ordinal = pack('N', $index);
                $bytes = $read_key === null ? self::bytes($input, $length)
                    : self::decrypt_frame($input, $length, $read_key, $header . $ordinal);
                hash_update($hash, $bytes);
                $total += strlen($bytes);
                if (is_resource($output)) {
                    self::write($output, $write_key === null ? $bytes : self::encrypt_frame($bytes, $write_key, $new_header . $ordinal));
                }
                unset($bytes);
            }
            if (fgetc($input) !== false || !feof($input) || $total !== $meta['file_size']
                || !hash_equals($meta['orig_sha256'], hash_final($hash))) {
                throw new \UnexpectedValueException('Vault size or digest mismatch.');
            }
            if (is_resource($output)) {
                if (!fflush($output) || (function_exists('fsync') && !@fsync($output))) {
                    throw new \RuntimeException('Could not flush vault stage.');
                }
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Release the stage before publication.
                fclose($output);
                $output = null;
                if ($write_key !== null) {
                    self::verify($temp, $write_key);
                }
                // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Publish the independently checked local stage atomically.
                if (!@rename($temp, $destination)) {
                    throw new \RuntimeException('Could not publish vault stage.');
                }
                $temp = null;
                $synced = SecretVault::sync_directory_metadata(dirname($destination));
            }
            return [
                'success' => true,
                'bytes' => $total,
                'sha256' => $meta['orig_sha256'],
                'dest_path' => $destination,
                'vault_path' => $write_key === null ? $source : $destination,
                'vault_size' => (int) filesize($write_key === null ? $source : (string) $destination),
                'dir_synced' => $synced,
            ] + $meta;
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Release the bounded input stream.
            fclose($input);
            if (is_resource($output)) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Release the failed stage before cleanup.
                fclose($output);
            }
            if ($temp !== null && is_file($temp)) {
                wp_delete_file($temp);
            }
        }
    }
}
