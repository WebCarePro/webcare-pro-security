<?php
namespace WebCareProScanner\Integrity;

use WebCareProScanner\Security\SecretVault;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * FimVaultManager
 *
 * Enterprise-grade File Integrity Monitoring (FIM) Vault Engine.
 * Manages sharded, cryptographically authenticated filesystem manifests
 * in isolated storage (outside database) to support 1M+ file footprints.
 *
 * Features:
 * - Collects rich forensic metadata: Path, Type, Permissions, Owner, Group, Mtime, Ctime, Size, SHA-256
 * - HMAC-SHA256 authenticated tamper-detection for all manifest shards
 * - Gzip compression (.json.gz) maintaining low disk (< 1.5MB per 50k files) & memory footprint
 * - Scope sharding: Core, Plugins, Themes, Root Config, and Uploads Code
 * - Fail-closed security with instant tamper alarms if any shard is altered outside WebCare
 */
class FimVaultManager {

    const VAULT_FOLDER = 'webcare-pro-security/fim-vault';
    const MANIFEST_EXT = '.manifest.gz';
    const META_FILE    = 'fim_meta.json';
    const OPTION_STATUS = 'webcareproscan_fim_vault_status';

    const SCOPES = [
        'core'        => 'WordPress Core (wp-admin, wp-includes)',
        'core_root'   => 'WordPress Root & System Configs',
        'plugins'     => 'Active & Installed Plugins',
        'themes'      => 'Active & Installed Themes',
        'uploads'     => 'Uploads Directory Code & Executables',
    ];

    /**
     * Get or create the isolated, hardened vault directory in uploads.
     *
     * @return string Absolute directory path
     * @throws \RuntimeException
     */
    private const int MAX_DECOMPRESS_BYTES = 16777216; // 16 MiB cap

    public static function get_vault_dir(): string {
        $private_dir = class_exists(\WebCareProScanner\Firewall\Core\WafVaultManager::class)
            ? \WebCareProScanner\Firewall\Core\WafVaultManager::require_private_subdir('fim-vault')
            : null;
        if (is_string($private_dir) && $private_dir !== '') {
            self::lockdown_vault_directory($private_dir);
            return wp_normalize_path($private_dir);
        }

        $upload_dir = wp_upload_dir();
        if (!empty($upload_dir['error']) || empty($upload_dir['basedir'])) {
            $err = !empty($upload_dir['error']) ? $upload_dir['error'] : 'Uploads directory unavailable.';
            throw new \RuntimeException(esc_html("FIM Vault requires a functional WordPress uploads directory: {$err}"));
        }
        $base = $upload_dir['basedir'];
        $vault_dir = wp_normalize_path(rtrim($base, '/\\') . '/' . self::VAULT_FOLDER);

        if (!is_dir($vault_dir)) {
            if (!wp_mkdir_p($vault_dir)) {
                throw new \RuntimeException(esc_html("Failed to initialize FIM Vault directory at: {$vault_dir}"));
            }
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($vault_dir, 0750);

        self::lockdown_vault_directory($vault_dir);

        return $vault_dir;
    }

    /**
     * Ensure vault directory is fortified against direct HTTP exposure (with tamper repair).
     */
    private static function lockdown_vault_directory(string $dir): void {
        if (class_exists(\WebCareProScanner\Firewall\Core\WafVaultManager::class)) {
            \WebCareProScanner\Firewall\Core\WafVaultManager::ensure_subdir_secured($dir);
            return;
        }
        $htaccess = rtrim($dir, '/\\') . '/.htaccess';
        $rules = "# WebCare Pro Security Vault - Direct Access Prohibited\nOptions -Indexes\n<IfModule mod_authz_core.c>\n    AuthMerging And\n    Require all denied\n</IfModule>\n";
        if (!is_file($htaccess) || (string) @file_get_contents($htaccess) !== $rules) {
            @file_put_contents($htaccess, $rules, LOCK_EX);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($htaccess, 0600);
        }

        $index = rtrim($dir, '/\\') . '/index.html';
        if (!is_file($index)) {
            @file_put_contents($index, "<!-- Directory listing disabled. -->", LOCK_EX);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($index, 0600);
        }
    }

    private static function atomic_write_private(string $path, string $bytes): bool {
        if (is_link($path)) {
            return false;
        }
        $tmp = $path . '.tmp.' . bin2hex(random_bytes(8));
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fh = @fopen($tmp, 'xb');
        if (!is_resource($fh)) {
            return false;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($tmp, 0600);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
        $written = @fwrite($fh, $bytes);
        @fflush($fh);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
        @fclose($fh);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename
        if ($written !== strlen($bytes) || !@rename($tmp, $path)) {
            wp_delete_file($tmp);
            return false;
        }
        return true;
    }

    /**
     * Get path to a specific scope manifest file.
     */
    public static function get_shard_path(string $scope): string {
        $dir = self::get_vault_dir();
        $safe_scope = sanitize_key($scope);
        return rtrim($dir, '/\\') . "/fim_{$safe_scope}" . self::MANIFEST_EXT;
    }

    /**
     * Build and write an HMAC-sealed, gzip-compressed manifest shard.
     *
     * Format:
     * [64-char Hex HMAC-SHA256] + "\n" + [Binary Gzip-Compressed JSON Payload]
     *
     * @param string $scope Scope identifier
     * @param array $files_data Array of file metadata items
     * @return bool
     */
    public static function write_shard(string $scope, array $files_data): bool {
        $path = self::get_shard_path($scope);
        $json_payload = wp_json_encode($files_data);
        if ($json_payload === false) {
            return false;
        }

        $compressed = function_exists('gzencode') ? gzencode($json_payload, 9) : $json_payload;
        $key = SecretVault::get_key();
        $hmac = hash_hmac('sha256', $compressed, $key);

        $sealed = $hmac . "\n" . $compressed;
        return self::atomic_write_private($path, $sealed);
    }

    /**
     * Read and cryptographically verify an HMAC-sealed manifest shard.
     *
     * @param string $scope Scope identifier
     * @return array Array with ['valid' => bool, 'tampered' => bool, 'data' => array, 'count' => int]
     */
    public static function read_shard(string $scope): array {
        $path = self::get_shard_path($scope);
        if (!file_exists($path)) {
            return [
                'exists'   => false,
                'valid'    => false,
                'tampered' => false,
                'data'     => [],
                'count'    => 0,
            ];
        }

        if (is_link($path)) {
            return [
                'exists'   => true,
                'valid'    => false,
                'tampered' => true,
                'error'    => 'Refusing symlink manifest shard.',
                'data'     => [],
                'count'    => 0,
            ];
        }
        $raw = \WebCareProScanner\Core\MemoryGuard::assert_safe_file_read($path, self::MAX_DECOMPRESS_BYTES);
        if (!is_string($raw) || strlen($raw) < 66) {
            return [
                'exists'   => true,
                'valid'    => false,
                'tampered' => true,
                'error'    => 'Corrupted or truncated manifest shard file.',
                'data'     => [],
                'count'    => 0,
            ];
        }

        // Split HMAC line (first 64 chars + newline)
        $first_newline = strpos($raw, "\n");
        if ($first_newline !== 64) {
            return [
                'exists'   => true,
                'valid'    => false,
                'tampered' => true,
                'error'    => 'Invalid cryptographic HMAC signature header format.',
                'data'     => [],
                'count'    => 0,
            ];
        }

        $stored_hmac = substr($raw, 0, 64);
        $compressed  = substr($raw, 65);

        $key = SecretVault::get_key();
        $computed_hmac = hash_hmac('sha256', $compressed, $key);

        // Strict constant-time HMAC attestation
        if (!hash_equals($stored_hmac, $computed_hmac)) {
            return [
                'exists'   => true,
                'valid'    => false,
                'tampered' => true,
                'error'    => "Cryptographic attestation mismatch! Shard [{$scope}] has been altered or forged outside WebCare Vault.",
                'data'     => [],
                'count'    => 0,
            ];
        }

        $json = function_exists('gzdecode') ? @gzdecode($compressed, self::MAX_DECOMPRESS_BYTES) : $compressed;
        if ($json === false) {
            return [
                'exists'   => true,
                'valid'    => false,
                'tampered' => true,
                'error'    => "Gzip decompression failed for shard [{$scope}]. File may have been corrupted on disk.",
                'data'     => [],
                'count'    => 0,
            ];
        }

        $data = json_decode($json, true);
        if (!is_array($data)) {
            return [
                'exists'   => true,
                'valid'    => false,
                'tampered' => true,
                'error'    => "JSON parsing failed for verified shard [{$scope}].",
                'data'     => [],
                'count'    => 0,
            ];
        }

        return [
            'exists'   => true,
            'valid'    => true,
            'tampered' => false,
            'data'     => $data,
            'count'    => count($data),
        ];
    }

    /**
     * Get overall status across all FIM Vault shards.
     *
     * @return array
     */
    public static function get_vault_status(): array {
        $meta = self::get_meta();
        $shards_status = [];
        $has_tamper = false;
        $total_files = 0;
        $tampered_shards = [];
        $is_calibrated = !empty($meta['calibrated_at']);

        foreach (array_keys(self::SCOPES) as $scope) {
            $path = self::get_shard_path($scope);
            if (!file_exists($path)) {
                $shards_status[$scope] = [
                    'exists'   => false,
                    'count'    => 0,
                    'size'     => 0,
                    'tampered' => false,
                ];
                continue;
            }

            $res = self::read_shard($scope);
            if ($res['tampered']) {
                $has_tamper = true;
                $tampered_shards[] = $scope;
            }

            $total_files += $res['count'];
            $shards_status[$scope] = [
                'exists'   => true,
                'count'    => $res['count'],
                'size'     => @filesize($path),
                'tampered' => $res['tampered'],
                'error'    => $res['error'] ?? null,
            ];
        }

        return [
            'is_calibrated'    => $is_calibrated,
            'calibrated_at'    => $meta['calibrated_at'] ?? null,
            'calibrated_by'    => $meta['calibrated_by'] ?? 'admin',
            'last_verified_at' => $meta['last_verified_at'] ?? null,
            'has_tamper'       => $has_tamper,
            'tampered_shards'  => $tampered_shards,
            'total_files'      => $total_files,
            'shards'           => $shards_status,
            'vault_path'       => wp_normalize_path(self::get_vault_dir()),
        ];
    }

    /**
     * Retrieve metadata file content.
     */
    public static function get_meta(): array {
        $dir = self::get_vault_dir();
        $meta_file = rtrim($dir, '/\\') . '/' . self::META_FILE;
        if (!file_exists($meta_file)) {
            return [];
        }

        $content = @file_get_contents($meta_file);
        if (!$content) {
            return [];
        }

        $data = json_decode($content, true);
        return is_array($data) ? $data : [];
    }

    /**
     * Look up baseline forensic metadata for a specific relative file path across shards.
     *
     * @param string $relative_path File path relative to ABSPATH (e.g. 'wp-config.php' or 'wp-content/plugins/...')
     * @return array|null Returns baseline record or null if not found
     */
    public static function get_file_baseline_record(string $relative_path): ?array {
        $relative_path = ltrim(wp_normalize_path($relative_path), '/');

        // Determine scope
        $scope = 'core';
        if (strpos($relative_path, 'wp-content/plugins/') === 0) {
            $scope = 'plugins';
        } elseif (strpos($relative_path, 'wp-content/themes/') === 0) {
            $scope = 'themes';
        } elseif (strpos($relative_path, 'wp-content/uploads/') === 0) {
            $scope = 'uploads';
        } elseif (strpos($relative_path, '/') === false) {
            $scope = 'core_root';
        }

        $res = self::read_shard($scope);
        if (!empty($res['valid']) && isset($res['data'][$relative_path])) {
            $record = $res['data'][$relative_path];
            $record['scope'] = $scope;
            return $record;
        }

        // Fallback: check core_root or core if not found
        if ($scope !== 'core_root') {
            $root_res = self::read_shard('core_root');
            if (!empty($root_res['valid']) && isset($root_res['data'][$relative_path])) {
                $record = $root_res['data'][$relative_path];
                $record['scope'] = 'core_root';
                return $record;
            }
        }

        return null;
    }

    /**
     * Update metadata file with calibration details.
     *
     * @param array $meta_data Metadata dictionary
     * @return bool
     */
    public static function save_meta(array $meta_data): bool {
        $dir = self::get_vault_dir();
        $meta_file = rtrim($dir, '/\\') . '/' . self::META_FILE;
        $encoded = wp_json_encode($meta_data, JSON_PRETTY_PRINT);
        if (!is_string($encoded)) {
            return false;
        }
        return self::atomic_write_private($meta_file, $encoded);
    }

    /**
     * Store an encrypted, compressed baseline of a clean file for surgical in-file restoration.
     *
     * @param string $absolute_path
     * @return bool
     */
    public static function store_baseline(string $absolute_path): bool {
        if (is_link($absolute_path) || !file_exists($absolute_path) || !is_file($absolute_path)) {
            return false;
        }

        $content = \WebCareProScanner\Core\MemoryGuard::assert_safe_file_read($absolute_path, self::MAX_DECOMPRESS_BYTES);
        if (!is_string($content)) {
            return false;
        }

        $compressed = @gzcompress($content, 9);
        if (false === $compressed) {
            return false;
        }

        try {
            $sealed = SecretVault::encrypt($compressed);
        } catch (\Throwable $e) {
            return false;
        }

        $dir = self::get_vault_dir() . '/baselines';
        if (!is_dir($dir)) {
            wp_mkdir_p($dir);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($dir, 0750);
            self::lockdown_vault_directory($dir);
        }

        $vault_key = md5(wp_normalize_path($absolute_path));
        $vault_path = rtrim($dir, '/\\') . '/' . $vault_key . '.gz';

        return self::atomic_write_private($vault_path, $sealed);
    }

    /**
     * Restore a modified file from its encrypted compressed baseline in the vault.
     *
     * @param string $absolute_path
     * @return bool
     */
    public static function restore_from_baseline(string $absolute_path): bool {
        if (is_link($absolute_path) || !\WebCareProScanner\Filesystem\PathValidator::allows_direct_remediation($absolute_path)
            || !\WebCareProScanner\Filesystem\PathValidator::is_inside_root($absolute_path, ABSPATH)) {
            return false;
        }
        $content = self::get_baseline_content($absolute_path);
        if (!is_string($content)) {
            return false;
        }

        $orig_perms = is_file($absolute_path) ? (@fileperms($absolute_path) & 0755) : 0644;
        if ($orig_perms === 0) {
            $orig_perms = 0644;
        }

        $tmp = $absolute_path . '.webcare_fim_tmp_' . bin2hex(random_bytes(8));
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fh = @fopen($tmp, 'xb');
        if (!is_resource($fh)) {
            return false;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($tmp, $orig_perms);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
        $written = @fwrite($fh, $content);
        @fflush($fh);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
        @fclose($fh);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename
        if ($written !== strlen($content) || is_link($absolute_path) || !@rename($tmp, $absolute_path)) {
            wp_delete_file($tmp);
            return false;
        }
        return true;
    }

    /**
     * Retrieve the raw uncompressed content of a baseline snapshot from the vault.
     *
     * @param string $absolute_path
     * @return string|null Raw content or null if baseline not found or corrupted
     */
    public static function get_baseline_content(string $absolute_path): ?string {
        try {
            $dir = self::get_vault_dir() . '/baselines';
        } catch (\Throwable $e) {
            return null;
        }
        $vault_key = md5(wp_normalize_path($absolute_path));
        $vault_path = rtrim($dir, '/\\') . '/' . $vault_key . '.gz';

        if (is_link($vault_path) || !file_exists($vault_path)) {
            return null;
        }

        $raw = \WebCareProScanner\Core\MemoryGuard::assert_safe_file_read($vault_path, self::MAX_DECOMPRESS_BYTES * 2);
        if (!is_string($raw)) {
            return null;
        }
        if (SecretVault::is_encrypted($raw)) {
            $compressed = SecretVault::decrypt_required($raw);
            if ($compressed === false) {
                return null;
            }
        } else {
            return null;
        }

        $content = @gzuncompress($compressed, self::MAX_DECOMPRESS_BYTES);
        if (false === $content) {
            return null;
        }

        return $content;
    }
}
