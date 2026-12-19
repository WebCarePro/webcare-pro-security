<?php
declare(strict_types=1);

namespace WebCareProScanner\Scan;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Serializes browser and cron audit slices and publishes completed checkpoints atomically.
 */
final class DeepAuditCheckpoint {
    private string $path;
    /** @var resource */
    private $lock;

    public function __construct(int $scan_id) {
        $directory = ScanVaultManager::get_vault_dir();
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $lock = @fopen($directory . '/deep-audit.lock', 'cb');
        if ($lock === false) {
            throw new \RuntimeException('The deep audit lock could not be opened.');
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($directory . '/deep-audit.lock', 0600);
        $this->lock = $lock;
        $this->path = $directory . '/deep-audit-' . $scan_id . '.json';
    }

    /** Read only the fixed prefix of an atomically published checkpoint. Never lock or provision on GET. */
    public static function current_index(int $scan_id): ?int {
        $root = defined('WEBCARE_WAF_STORAGE_DIR') && is_string(WEBCARE_WAF_STORAGE_DIR)
            ? rtrim(wp_normalize_path(WEBCARE_WAF_STORAGE_DIR), '/') : ScanWorkspace::ownedRoot();
        if ($root === null || $root === '' || $scan_id <= 0 || !\WebCareProScanner\Vault\VaultLocator::isOutsideDocroot($root)) {
            return null;
        }
        $path = $root . '/scan-vault/deep-audit-' . $scan_id . '.json';
        if (!is_file($path) || realpath($path) !== $path) {
            return null;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Read only the single-digit stage index, never the private cursor.
        $header = @file_get_contents($path, false, null, 0, 32);
        return is_string($header) && preg_match('/^\{"index":([0-9]),"cursor":/', $header, $match)
            ? (int) $match[1] : null;
    }

    public function acquire(): bool {
        return flock($this->lock, LOCK_EX | LOCK_NB);
    }

    public function read(): array {
        if (!is_file($this->path)) {
            return [];
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
        $json = @file_get_contents($this->path, false, null, 0, 4194305);
        if (!is_string($json) || strlen($json) > 4194304) {
            throw new \RuntimeException('The deep audit checkpoint could not be read.');
        }
        $state = json_decode($json, true, 32, JSON_THROW_ON_ERROR);
        if (!is_array($state)) {
            throw new \RuntimeException('The deep audit checkpoint is invalid.');
        }
        return $state;
    }

    public function write(array $state): void {
        $json = json_encode($state, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE, 32);
        $tmp = $this->path . '.tmp.' . bin2hex(random_bytes(6));
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
        if (strlen($json) > 4194304 || @file_put_contents($tmp, $json, LOCK_EX) !== strlen($json)) {
            if (is_file($tmp)) {
                wp_delete_file($tmp);
            }
            throw new \RuntimeException('The deep audit checkpoint could not be written.');
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($tmp, 0600);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename
        if (!@rename($tmp, $this->path)) {
            wp_delete_file($tmp);
            throw new \RuntimeException('The deep audit checkpoint could not be published.');
        }
    }

    public function clear(): void {
        wp_delete_file($this->path);
    }

    public function __destruct() {
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
        fclose($this->lock);
    }
}
