<?php
declare(strict_types=1);

namespace WebCareProScanner\Vault;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * SecretVault
 *
 * Clean-slate Vault domain facade unifying AES-256-GCM AEAD encryption,
 * HKDF-SHA256 subkey derivation, and streaming file vault operations with
 * the core Security\SecretVault key hierarchy.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class SecretVault {

    /**
     * Retrieve the active 32-byte master encryption key.
     */
    public static function getKey(): string {
        return \WebCareProScanner\Security\SecretVault::get_key();
    }

    /**
     * Derive a domain-separated subkey using HKDF-SHA256.
     */
    public static function deriveSubkey(string $context, int $length = 32): string {
        $len = max(16, min(64, $length));
        return hash_hkdf('sha256', self::getKey(), $len, 'webcare-pro-security:' . $context);
    }

    /**
     * Encrypt a plaintext string using AES-256-GCM AEAD.
     */
    public static function encrypt(string $plaintext): string {
        return \WebCareProScanner\Security\SecretVault::encrypt($plaintext);
    }

    /**
     * Decrypt an AES-256-GCM AEAD encrypted string.
     */
    public static function decrypt(string $ciphertext): string|false {
        return \WebCareProScanner\Security\SecretVault::decrypt($ciphertext);
    }

    /**
     * Check whether a string is already encrypted in SecretVault format.
     */
    public static function isEncrypted(string $value): bool {
        return \WebCareProScanner\Security\SecretVault::is_encrypted($value);
    }

    /**
     * Stream-encrypt a source file into an isolated vault artifact.
     *
     * @return array<string, mixed>
     */
    public static function encryptFile(string $sourcePath, string $destPath): array {
        return \WebCareProScanner\Security\SecretVault::encrypt_file_to_vault($sourcePath, $destPath);
    }

    /**
     * Stream-decrypt a vault artifact back to a target path.
     *
     * @return array<string, mixed>
     */
    public static function decryptFile(string $sourcePath, string $destPath): array {
        return \WebCareProScanner\Security\SecretVault::decrypt_file_from_vault($sourcePath, $destPath);
    }
}
