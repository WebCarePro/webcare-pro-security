<?php
declare(strict_types=1);

namespace WebCareProScanner\Security;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Data keys only. The installation secret used for signing, sessions and
 * wrapping never leaves PHP and does not change when vault data is rotated.
 */
final class VaultKeyring {
    public const string OPTION = 'webcareproscan_vault_keyring';
    public const string INITIALIZED = 'webcareproscan_vault_keyring_active';
    public const int MAX_KEYS = 128;
    private const int MAX_BYTES = 24576;

    public static function snapshot(): string {
        $stored = get_option(self::OPTION, '');
        if (!is_string($stored) || strlen($stored) > self::MAX_BYTES
            || ($stored === '' && get_option(self::INITIALIZED, false))) {
            throw new \RuntimeException('Vault keyring unavailable.');
        }
        return $stored;
    }

    public static function identifier(string $key): string {
        if (strlen($key) !== 32) {
            throw new \InvalidArgumentException('Invalid data key length.');
        }
        return substr(hash('sha256', $key), 0, 32);
    }

    /** The envelope points to exactly one generation. Never trial-decrypt with other keys. */
    public static function key(?string $id = null, ?string $snapshot = null): string {
        $ring = self::read($snapshot ?? self::snapshot());
        $key = $ring['keys'][$id ?? $ring['active']] ?? null;
        if (!is_string($key)) {
            throw new \RuntimeException('The requested generation is unavailable.');
        }
        return $key;
    }

    /** Return one sealed publication and its recovery counterpart. Neither changes live state. */
    public static function prepare(string $snapshot): array {
        $ring = self::read($snapshot);
        if (count($ring['keys']) >= self::MAX_KEYS) {
            throw new \OverflowException('Vault keyring capacity reached.');
        }
        $key = random_bytes(32);
        $id = self::identifier($key);
        $ring['keys'][$id] = $key;
        $ring['sequence']++;
        // Keep new records written between publication and a possible undo readable.
        $recovery = self::encode($ring);
        $ring['active'] = $id;
        $candidate = self::encode($ring);
        if (!hash_equals(self::key(null, $candidate), $key)
            || !hash_equals(self::key(null, $recovery), self::key(null, $snapshot))) {
            throw new \RuntimeException('Vault keyring round trip failed.');
        }
        return ['candidate' => $candidate, 'recovery' => $recovery];
    }

    public static function sequence(?string $snapshot = null): int {
        return self::read($snapshot ?? self::snapshot())['sequence'];
    }

    /** @return array{active:string,keys:array<string,string>,sequence:int} */
    private static function read(string $snapshot): array {
        if ($snapshot === '') {
            // Fresh installations need no persistent generation until the first rotation.
            $key = self::derive('initial-data');
            $id = self::identifier($key);
            return ['active' => $id, 'keys' => [$id => $key], 'sequence' => 0];
        }
        $ring = self::open($snapshot, 'keys', self::MAX_BYTES);
        if (!is_string($ring['active'] ?? null) || !is_array($ring['keys'] ?? null)
            || !isset($ring['keys'][$ring['active']]) || count($ring['keys']) > self::MAX_KEYS
            || !is_int($ring['sequence'] ?? null) || $ring['sequence'] !== count($ring['keys']) - 1) {
            throw new \RuntimeException('Invalid vault keyring.');
        }
        foreach ($ring['keys'] as $id => $encoded) {
            $key = is_string($encoded) ? base64_decode($encoded, true) : false;
            if ($key === false || strlen($key) !== 32 || self::identifier($key) !== $id) {
                throw new \RuntimeException('Invalid vault generation.');
            }
            $ring['keys'][$id] = $key;
        }
        return $ring;
    }

    private static function encode(array $ring): string {
        $ring['keys'] = array_map('base64_encode', $ring['keys']);
        return self::seal($ring, 'keys', self::MAX_BYTES);
    }

    private static function derive(string $purpose): string {
        return hash_hkdf('sha256', SecretVault::get_key(), 32, 'webcare-pro-security:vault:' . $purpose);
    }

    public static function seal(array $value, string $purpose, int $limit): string {
        $json = wp_json_encode($value, JSON_UNESCAPED_SLASHES);
        if (!is_string($json) || strlen($json) > $limit) {
            throw new \LengthException('Vault envelope exceeded its size limit.');
        }
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $sealed = base64_encode($nonce . sodium_crypto_secretbox($json, $nonce, self::derive($purpose)));
        if (strlen($sealed) > $limit) {
            throw new \LengthException('Vault envelope exceeded its size limit.');
        }
        return $sealed;
    }

    public static function open(string $sealed, string $purpose, int $limit): array {
        $raw = strlen($sealed) <= $limit ? base64_decode($sealed, true) : false;
        $length = SODIUM_CRYPTO_SECRETBOX_NONCEBYTES;
        if ($raw === false || strlen($raw) <= $length + SODIUM_CRYPTO_SECRETBOX_MACBYTES) {
            throw new \RuntimeException('Invalid vault envelope.');
        }
        $json = sodium_crypto_secretbox_open(substr($raw, $length), substr($raw, 0, $length), self::derive($purpose));
        $data = is_string($json) ? json_decode($json, true, 16) : null;
        if (!is_array($data)) {
            throw new \RuntimeException('Vault authentication failed.');
        }
        return $data;
    }
}
