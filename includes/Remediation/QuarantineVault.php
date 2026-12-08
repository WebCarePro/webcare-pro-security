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
 * Clean-slate Remediation facade providing encrypted `.qvault.php` quarantine
 * storage (AES-256-GCM AEAD via SecretVault + PHP `<?php exit; ?>` guard header)
 * inside the private Vault directory, unified with QuarantineManager records.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class QuarantineVault {

    public const string GUARD_PREFIX = "<?php http_response_code(403); exit; ?>\n";
    public const string FILE_EXT     = '.qvault.php';

    /**
     * Resolve the isolated quarantine directory inside the Vault root.
     */
    public static function getDirectory(): string {
        return VaultLocator::getQuarantineDir();
    }

    /**
     * Encrypt raw bytes into an unexecutable `.qvault.php` AES-256-GCM Vault file.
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

        $payload = self::GUARD_PREFIX . $envelope . "\n";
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
     * Decrypt and integrity-verify a `.qvault.php` sealed artifact.
     *
     * @return array{success: bool, plaintext?: string, original_path?: string, sha256?: string, error?: string}
     */
    public static function unsealBytes(string $vaultFilePath): array {
        if (!is_file($vaultFilePath) || !is_readable($vaultFilePath)) {
            return ['success' => false, 'error' => __('Quarantine artifact not found.', 'webcare-pro-security')];
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reading encrypted local Vault artifact.
        $raw = @file_get_contents($vaultFilePath);
        if (!is_string($raw) || !str_starts_with($raw, self::GUARD_PREFIX)) {
            return ['success' => false, 'error' => __('Malformed quarantine vault header.', 'webcare-pro-security')];
        }

        $json = trim(substr($raw, strlen(self::GUARD_PREFIX)));
        if ($json === '' || !json_validate($json)) {
            return ['success' => false, 'error' => __('Corrupted quarantine envelope JSON.', 'webcare-pro-security')];
        }

        $meta   = json_decode($json, true);
        $cipher = is_array($meta) ? (string) ($meta['cipher'] ?? '') : '';
        $plain  = $cipher !== '' ? SecretVault::decrypt($cipher) : false;
        if (!is_string($plain)) {
            return ['success' => false, 'error' => __('AEAD decryption failed for quarantine artifact.', 'webcare-pro-security')];
        }

        $expectedHash = (string) ($meta['sha256'] ?? '');
        $actualHash   = hash('sha256', $plain);
        if ($expectedHash !== '' && !hash_equals($expectedHash, $actualHash)) {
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
