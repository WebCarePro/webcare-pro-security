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
        $this->lock = $lock;
        $this->path = $directory . '/deep-audit-' . $scan_id . '.json';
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
        $tmp = $this->path . '.tmp';
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
        if (strlen($json) > 4194304 || @file_put_contents($tmp, $json) !== strlen($json)) {
            throw new \RuntimeException('The deep audit checkpoint could not be written.');
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($tmp, 0600);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename
        if (!@rename($tmp, $this->path)) {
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
