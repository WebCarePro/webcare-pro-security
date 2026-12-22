<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall;

use WebCareProScanner\Security\SecretVault;

if (!defined('ABSPATH')) {
    exit;
}

/** One bounded, signed data file. The host pins the public key separately from writable storage. */
final class PreloadPolicy {
    private const int MAX_BYTES = 1048576;


    /** Trust only the exact launcher shipped in the source release, regardless of its filename. */
    public static function matches_launcher(string $path): bool {
        if (!str_starts_with($path, '/') || @realpath($path) !== $path || !is_file($path)
            || !is_readable($path) || !MicroWafCompiler::is_storage_outside_docroot(dirname($path))) {
            return false;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local, bounded launcher fingerprint.
        $source = @file_get_contents($path, false, null, 0, 131073);
        return is_string($source) && strlen($source) <= 131072
            && hash_equals('ee8f0862e11183a9b5cec26223719ba574e5199e2d6cc577549af0c7c31e1c41', hash('sha256', str_replace("\r\n", "\n", $source)));
    }

    /** This pause is independent of the host's emergency .killswitch file. */
    public static function is_paused(): bool {
        return is_file(MicroWafCompiler::get_compiled_dir() . '/.webcare-preload-paused');
    }

    public static function set_paused(bool $pause): bool {
        $dir = MicroWafCompiler::get_compiled_dir();
        $marker = $dir . '/.webcare-preload-paused';
        if (!MicroWafCompiler::is_storage_outside_docroot($dir) || realpath($dir) !== $dir || is_link($marker)
            || ($pause && !MicroWafCompiler::has_policy())) {
            return false;
        }
        if ($pause && !file_exists($marker)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Exclusive zero-byte pause marker.
            $handle = @fopen($marker, 'xb');
            if (!$handle) {
                return false;
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Release the newly created marker.
            fclose($handle);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Site access only.
            @chmod($marker, 0600);
        } elseif (!$pause && is_file($marker)) {
            if (filesize($marker) !== 0) {
                return false;
            }
            wp_delete_file($marker);
        }
        clearstatcache(true, $marker);
        return self::is_paused() === $pause;
    }

    private static function keypair(string $path): string {
        $seed = hash_hmac('sha256', 'webcare-preload-policy-v1|' . $path, SecretVault::get_key(), true);
        $pair = sodium_crypto_sign_seed_keypair($seed);
        sodium_memzero($seed);
        return $pair;
    }

    /** A lost database receipt must never authorize replacement of an unrelated file. */
    public static function owns(string $path): bool {
        if ($path !== MicroWafCompiler::get_compiled_file_path() || realpath($path) !== $path) {
            return false;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Bounded local signature verification.
        $bytes = @file_get_contents($path, false, null, 0, self::MAX_BYTES + 1);
        if (!is_string($bytes) || strlen($bytes) <= 64 || strlen($bytes) > self::MAX_BYTES) {
            return false;
        }
        $pair = self::keypair($path);
        $public = sodium_crypto_sign_publickey($pair);
        sodium_memzero($pair);
        return sodium_crypto_sign_verify_detached(substr($bytes, 0, 64), substr($bytes, 64), $public);
    }

    public static function publish(array $policy): ?array {
        $path = MicroWafCompiler::get_compiled_file_path();
        $dir = dirname($path);
        if (!MicroWafCompiler::is_storage_outside_docroot($dir) || realpath($dir) !== $dir
            || is_link($path) || (file_exists($path) && !is_file($path))) {
            return null;
        }

        $json = wp_json_encode(['schema' => 1, 'path' => $path] + $policy, JSON_UNESCAPED_SLASHES, 32);
        if (!is_string($json) || strlen($json) + SODIUM_CRYPTO_SIGN_BYTES > self::MAX_BYTES) {
            return null;
        }
        $pair = self::keypair($path);
        $secret = sodium_crypto_sign_secretkey($pair);
        $public = sodium_crypto_sign_publickey($pair);
        sodium_memzero($pair);
        try {
            $bytes = sodium_crypto_sign_detached($json, $secret) . $json;
        } finally {
            sodium_memzero($secret);
        }
        $stage = $path . '.' . bin2hex(random_bytes(12)) . '.tmp';
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Exclusive private staging on the target filesystem.
        $stream = @fopen($stage, 'xb');
        if (!$stream) {
            return null;
        }
        try {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Restrict before the first write.
            if (!@chmod($stage, 0600)) {
                return null;
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Reject short writes before atomic publication.
            if (fwrite($stream, $bytes) !== strlen($bytes) || !fflush($stream) || !fsync($stream)) {
                return null;
            }
            MicroWafCompiler::align_web_ownership($stage);
            $stat = fstat($stream);
            if (!$stat || ($stat['mode'] & 0777) !== 0600 || $stat['size'] !== strlen($bytes)
                || !hash_equals(hash('sha256', $bytes), (string) hash_file('sha256', $stage))) {
                return null;
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Publish the verified signature and payload together.
            if (!@rename($stage, $path)) {
                return null;
            }
            clearstatcache(true, $path);
            return ['artifact_digest' => hash('sha256', $bytes), 'public_key' => bin2hex($public), 'policy_digest' => hash('sha256', $json)];
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Release staging handle on every path.
            fclose($stream);
            if (is_file($stage)) {
                wp_delete_file($stage);
            }
        }
    }
}
