<?php
declare(strict_types=1);

namespace WebCareProScanner\Security;

use WebCareProScanner\System\SettingsManager;

if (!defined('ABSPATH')) {
    exit;
}

/** Only ciphertext and the owning setting names enter the private recovery journal. */
final class VaultCredentials {
    public const string HOOKS = 'webcareproscan_vault_webhook_secrets';
    public const string FEED = 'webcareproscan_nist_api_key_enc';
    public const string BYPASS = 'webcareproscan_micro_waf_bypass_sk';
    public const string SERVER = 'webcareproscan_htaccess_vault_snapshots';
    public const array OPTIONS = [SettingsManager::OPTION_KEY, self::HOOKS, self::FEED, self::BYPASS, self::SERVER];
    private const int MAX_BYTES = 524288;

    /** Take the same projection under the settings transaction as in the preview. */
    public static function read(?callable $read = null): array {
        $read ??= static fn(string $key) => get_option($key, null);
        $items = [];
        $bytes = 0;
        foreach (self::OPTIONS as $option) {
            $value = $read($option);
            if ($value === null || $value === '') {
                continue;
            }
            if ($option === SettingsManager::OPTION_KEY || $option === self::HOOKS) {
                if (!is_array($value)) {
                    throw new \RuntimeException('Unreadable vault settings.');
                }
                if ($option === SettingsManager::OPTION_KEY) {
                    $value = array_intersect_key($value, array_flip(SettingsManager::SECRET_KEYS));
                }
                $value = array_filter($value, static fn($stored) => $stored !== '' && $stored !== null);
                ksort($value);
                if (!$value) {
                    continue;
                }
            } elseif (!is_string($value)) {
                throw new \RuntimeException('Unreadable vault option.');
            }
            foreach ((array) $value as $cipher) {
                if (!is_string($cipher) || !SecretVault::is_encrypted($cipher)) {
                    throw new \RuntimeException('Unsupported vault value.');
                }
                $bytes += strlen($cipher);
                if ($bytes > self::MAX_BYTES) {
                    throw new \LengthException('Credential rotation capacity exceeded.');
                }
            }
            $items[$option] = $value;
        }
        return $items;
    }

    public static function count(array $items): int {
        $total = 0;
        foreach ($items as $group) {
            $total += count((array) $group);
        }
        return $total;
    }

    /** Reopen every output with its intended key and compare plaintext in memory only. */
    public static function verify(array $items, ?string $key = null, ?string $ring = null): void {
        foreach ($items as $option => $group) {
            foreach ((array) $group as $cipher) {
                self::value($cipher, $option, null, $key, $ring);
            }
        }
    }

    public static function rekey(array $items, string $key): array {
        foreach ($items as $option => $group) {
            $rotate = static fn(string $value): string => self::value($value, $option, $key);
            $items[$option] = is_array($group) ? array_map($rotate, $group) : $rotate($group);
        }
        self::verify($items, $key);
        return $items;
    }

    private static function value(string $cipher, string $option, ?string $new_key, ?string $read_key = null, ?string $ring = null): string {
        $plain = $read_key === null ? SecretVault::decrypt_required($cipher, $ring) : SecretVault::decrypt_with_key($cipher, $read_key);
        if ($plain === false) {
            throw new \UnexpectedValueException('Credential could not be authenticated.');
        }
        if ($option === self::SERVER) {
            $snapshots = json_decode($plain, true, 12, JSON_THROW_ON_ERROR);
            if (!is_array($snapshots) || !array_is_list($snapshots)) {
                throw new \UnexpectedValueException('Invalid configuration snapshot list.');
            }
            foreach ($snapshots as $i => $snapshot) {
                $nested = $snapshot['content_enc'] ?? null;
                if (!is_string($nested)) {
                    throw new \UnexpectedValueException('Missing configuration snapshot.');
                }
                $snapshots[$i]['content_enc'] = self::value($nested, 'content', $new_key, $read_key, $ring);
            }
            $plain = json_encode($snapshots, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        }
        if ($new_key === null) {
            return $cipher;
        }
        $sealed = SecretVault::encrypt_with_key($plain, $new_key);
        if (SecretVault::decrypt_with_key($sealed, $new_key) !== $plain) {
            throw new \UnexpectedValueException('Credential failed readback.');
        }
        return $sealed;
    }
}
