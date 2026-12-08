<?php
declare(strict_types=1);

namespace WebCareProScanner\Security;

final class ReleaseManifest {
    public const string PATH = 'includes/System/plugin-manifest.json';
    public const string SIGNATURE_PATH = self::PATH . '.sig.json';
    public const int MAX_BYTES = 262144;
    public const int MAX_SIGNATURE_BYTES = 4096;

    public static function is_relative_path(string $path): bool {
        return preg_match('#\A[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*\z#D', $path) === 1
            && array_intersect(explode('/', $path), ['.', '..']) === [];
    }

    public static function parse(string $raw, string $version): ?array {
        if ($version === '' || strlen($raw) > self::MAX_BYTES) {
            return null;
        }
        $manifest = json_decode($raw, true, 8);
        if (!is_array($manifest) || ($manifest['version'] ?? null) !== $version
            || ($manifest['algorithm'] ?? null) !== 'sha256' || empty($manifest['files']) || !is_array($manifest['files'])) {
            return null;
        }
        foreach ($manifest['files'] as $path => $entry) {
            if (!is_string($path) || !self::is_relative_path($path) || !is_array($entry)
                || !is_string($entry['sha256'] ?? null) || preg_match('/\A[a-f0-9]{64}\z/', $entry['sha256']) !== 1
                || !is_int($entry['size'] ?? null) || $entry['size'] < 0) {
                return null;
            }
        }
        return $manifest;
    }

    public static function verify(string $raw, string $signature_json, string $version, array $trusted_keys): ?array {
        if (strlen($signature_json) > self::MAX_SIGNATURE_BYTES || !function_exists('openssl_verify')) {
            return null;
        }
        $manifest = self::parse($raw, $version);
        if ($manifest === null || ($manifest['plugin'] ?? null) !== 'webcare-pro-security') {
            return null;
        }
        $envelope = json_decode($signature_json, true, 4);
        $key_id = $envelope['key_id'] ?? null;
        $encoded = $envelope['signature'] ?? null;
        if (!is_string($key_id) || !is_string($encoded) || !is_string($trusted_keys[$key_id] ?? null)) {
            return null;
        }
        $signature = base64_decode($encoded, true);
        $key = openssl_pkey_get_public($trusted_keys[$key_id]);
        if ($signature === false || $key === false || openssl_verify($raw, $signature, $key, OPENSSL_ALGO_SHA256) !== 1) {
            return null;
        }
        return $manifest;
    }

    public static function trusted_keys(): array {
        return defined('WEBCAREPROSCAN_RELEASE_PUBLIC_KEYS') && is_array(WEBCAREPROSCAN_RELEASE_PUBLIC_KEYS)
            ? WEBCAREPROSCAN_RELEASE_PUBLIC_KEYS : [];
    }
}
