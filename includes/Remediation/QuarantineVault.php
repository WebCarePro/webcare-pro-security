<?php
declare(strict_types=1);

namespace WebCareProScanner\Remediation;

use WebCareProScanner\Quarantine\QuarantineManager;
use WebCareProScanner\Vault\SecretVault;
use WebCareProScanner\Vault\VaultLocator;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * QuarantineVault
 *
 * Clean-slate Remediation facade providing encrypted `.qvault` quarantine
 * storage (AES-256-GCM AEAD via SecretVault)
 * inside the private Vault directory, unified with QuarantineManager records.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class QuarantineVault {

    public const string FILE_EXT     = '.qvault';

    /**
     * Resolve the isolated quarantine directory inside the Vault root.
     */
    public static function getDirectory(): string {
        return VaultLocator::getQuarantineDir();
    }

    /**
     * Encrypt raw bytes into an unexecutable `.qvault` AES-256-GCM Vault file.
     *
     * @return array{success: bool, id?: string, path?: string, sha256?: string, error?: string}
     */
    public static function sealBytes(string $plaintext, string $originalPath = ''): array {
        $dir = self::getDirectory();
        if (!is_dir($dir)) {
            wp_mkdir_p($dir);
        }

        $id   = 'qv_' . bin2hex(random_bytes(12));
        $dest = rtrim(str_replace('\\', '/', $dir), '/') . '/' . $id . self::FILE_EXT;

        $envelope = wp_json_encode([
            'id'            => $id,
            'original_path' => $originalPath,
            'sha256'        => hash('sha256', $plaintext),
            'size'          => strlen($plaintext),
            'sealed_at'     => time(),
            'cipher'        => SecretVault::encrypt($plaintext),
        ]);

        if (!is_string($envelope) || $envelope === '') {
            return ['success' => false, 'error' => __('Failed to encode quarantine envelope.', 'webcare-pro-security')];
        }

        $payload = $envelope . "\n";
        $tmpPath = $dest . '.tmp.' . bin2hex(random_bytes(4));
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Atomic encrypted quarantine write in isolated Vault directory.
        $written = @file_put_contents($tmpPath, $payload, LOCK_EX);
        if ($written !== strlen($payload)) {
            wp_delete_file($tmpPath);
            return ['success' => false, 'error' => __('Failed writing encrypted quarantine artifact.', 'webcare-pro-security')];
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Restrict quarantine blob permissions to owner-only.
        @chmod($tmpPath, 0600);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic move into quarantine vault.
        if (!@rename($tmpPath, $dest)) {
            wp_delete_file($tmpPath);
            return ['success' => false, 'error' => __('Atomic quarantine seal failed.', 'webcare-pro-security')];
        }

        return [
            'success' => true,
            'id'      => $id,
            'path'    => $dest,
            'sha256'  => hash('sha256', $plaintext),
        ];
    }

    /**
     * Decrypt and integrity-verify a `.qvault` sealed artifact.
     *
     * @return array{success: bool, plaintext?: string, original_path?: string, sha256?: string, error?: string}
     */
    public static function unsealBytes(string $vaultFilePath): array {
        if ($vaultFilePath === '' || is_link($vaultFilePath) || !is_file($vaultFilePath) || !is_readable($vaultFilePath)) {
            return ['success' => false, 'error' => __('Quarantine artifact not found.', 'webcare-pro-security')];
        }
        $vault_real = realpath($vaultFilePath);
        if (!is_string($vault_real) || !class_exists(\WebCareProScanner\Vault\VaultLocator::class)) {
            return ['success' => false, 'error' => __('Quarantine vault unavailable.', 'webcare-pro-security')];
        }
        $vault_root = realpath(\WebCareProScanner\Vault\VaultLocator::resolveRoot());
        if (!is_string($vault_root) || !\WebCareProScanner\Filesystem\PathValidator::is_inside_root($vault_real, $vault_root)) {
            return ['success' => false, 'error' => __('Quarantine artifact resolves outside the private vault.', 'webcare-pro-security')];
        }
        $max_bytes = 20 * 1024 * 1024;
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Bounded read of encrypted local Vault artifact.
        $raw = @file_get_contents($vault_real, false, null, 0, $max_bytes + 1);
        if (!is_string($raw) || $raw === '' || strlen($raw) > $max_bytes) {
            return ['success' => false, 'error' => __('Malformed or oversized quarantine vault artifact.', 'webcare-pro-security')];
        }

        $json = trim($raw);
        if ($json === '' || !json_validate($json)) {
            return ['success' => false, 'error' => __('Corrupted quarantine envelope JSON.', 'webcare-pro-security')];
        }

        $meta   = json_decode($json, true);
        $cipher = is_array($meta) ? (string) ($meta['cipher'] ?? '') : '';
        if ($cipher === '' || !\WebCareProScanner\Security\SecretVault::is_encrypted($cipher)) {
            return ['success' => false, 'error' => __('Quarantine artifact is not validly encrypted.', 'webcare-pro-security')];
        }
        $plain = \WebCareProScanner\Security\SecretVault::decrypt_required($cipher);
        if (!is_string($plain)) {
            return ['success' => false, 'error' => __('AEAD decryption failed for quarantine artifact.', 'webcare-pro-security')];
        }

        $expectedHash = (string) ($meta['sha256'] ?? '');
        $actualHash   = hash('sha256', $plain);
        if ($expectedHash === '' || !preg_match('/^[a-f0-9]{64}$/', $expectedHash) || !hash_equals($expectedHash, $actualHash)) {
            return ['success' => false, 'error' => __('Quarantine SHA-256 integrity mismatch.', 'webcare-pro-security')];
        }

        return [
            'success'       => true,
            'plaintext'     => $plain,
            'original_path' => (string) ($meta['original_path'] ?? ''),
            'sha256'        => $actualHash,
        ];
    }

    /**
     * Quarantine a file via QuarantineManager.
     *
     * @return mixed
     */
    public static function quarantineFile(string $filePath, ?int $scanId = null, ?int $issueId = null): mixed {
        return (new QuarantineManager())->quarantine_file($filePath, $scanId, $issueId);
    }

    /**
     * Restore a quarantined file via QuarantineManager.
     *
     * @return mixed
     */
    public static function restoreFile(string|int $quarantineId, bool $overwrite = false): mixed {
        return (new QuarantineManager())->restore_file($quarantineId, $overwrite, false);
    }

    /**
     * List all quarantine records.
     *
     * @return list<array<string, mixed>>
     */
    public static function listRecords(): array {
        return QuarantineManager::get_all();
    }
}
