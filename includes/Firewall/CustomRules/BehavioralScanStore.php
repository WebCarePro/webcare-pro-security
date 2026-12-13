<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall\CustomRules;

use WebCareProScanner\Security\SecretVault;

if (!defined('ABSPATH')) {
    exit;
}

/** Local work pages. Only the committed cursor and counters belong in wp_options. */
final readonly class BehavioralScanStore {
    public const int PAGE_SIZE = 256;
    private const int MAX_BYTES = 4194304;
    private string $prefix;

    public function __construct(string $session) {
        if (!preg_match('/^scan_[a-f0-9]{32}$/D', $session)) {
            throw new \RuntimeException('Invalid behavioral scan session.');
        }
        $this->prefix = BehavioralVaultManager::get_vault_dir() . '/' . $session . '-';
    }

    /** Serialize browser, cron and control actions across the whole checkpoint. */
    public static function locked(callable $action, bool $batch = false): array {
        try {
            $path = BehavioralVaultManager::get_vault_dir() . '/scan.lock';
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- flock requires a local file descriptor shared across REST and cron.
            $lock = is_link($path) ? false : @fopen($path, 'c');
            if (!$lock) {
                throw new \RuntimeException('Cannot open scan lock.');
            }
            try {
                if (!flock($lock, LOCK_EX | LOCK_NB)) {
                    if ($batch) {
                        return ['busy' => true] + SiteBehavioralAnalyzer::get_scan_progress();
                    }
                    return self::error(__('A scan batch is still saving. Try again in a few seconds.', 'webcare-pro-security'));
                }
                return $action();
            } finally {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Release the local advisory lock even on an exception.
                fclose($lock);
            }
        } catch (\Throwable $error) {
            return self::error(__('The scan could not read or save its work. Check private storage, disk space and PHP memory, then run the scan again.', 'webcare-pro-security'));
        }
    }

    public static function error(string $message): array {
        return ['success' => false, 'status' => 'interrupted', 'is_completed' => false, 'message' => $message];
    }

    public static function save(array $state): void {
        if (!update_option(SiteBehavioralAnalyzer::OPTION_STATE, $state, false)
            && get_option(SiteBehavioralAnalyzer::OPTION_STATE, null) !== $state) {
            throw new \RuntimeException('Could not persist the scan checkpoint.');
        }
    }

    public function queue(iterable $files): int {
        $page = [];
        $total = 0;
        foreach ($files as $file) {
            $page[] = $file;
            $total++;
            if (count($page) === self::PAGE_SIZE) {
                $this->write('queue-' . intdiv($total - 1, self::PAGE_SIZE), $page);
                $page = [];
            }
        }
        if ($page) {
            $this->write('queue-' . intdiv($total - 1, self::PAGE_SIZE), $page);
        }
        return $total;
    }

    /** Each page is bound to its session, type and ordinal inside the authenticated payload. */
    public function write(string $key, array $records): void {
        $path = $this->path($key);
        $json = wp_json_encode([basename($path), $records], JSON_UNESCAPED_SLASHES);
        if (!is_string($json) || strlen($json) > self::MAX_BYTES) {
            throw new \RuntimeException('Scan page exceeds the storage limit.');
        }
        $bytes = SecretVault::encrypt($json);
        $temp = $path . '.tmp';
        if (is_link($temp) || is_link($path)) {
            throw new \RuntimeException('Unsafe scan page.');
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents, WordPress.WP.AlternativeFunctions.file_system_operations_chmod, WordPress.WP.AlternativeFunctions.rename_rename -- Verify byte count and owner-only permissions before atomic same-directory replacement.
        if (@file_put_contents($temp, $bytes, LOCK_EX) !== strlen($bytes) || !@chmod($temp, 0600) || !@rename($temp, $path)) {
            wp_delete_file($temp);
            throw new \RuntimeException('Cannot publish the scan page.');
        }
    }

    public function read(string $key): array {
        $path = $this->path($key);
        $limit = 2 * self::MAX_BYTES;
        $bytes = is_link($path) ? false : @file_get_contents($path, false, null, 0, $limit + 1);
        if (!is_string($bytes) || strlen($bytes) > $limit || !SecretVault::is_encrypted($bytes)) {
            throw new \RuntimeException('Missing or invalid scan page.');
        }
        $json = SecretVault::decrypt_secret($bytes);
        if (!is_string($json) || strlen($json) > self::MAX_BYTES) {
            throw new \RuntimeException('Invalid scan page authentication.');
        }
        $page = json_decode($json, true, 64, JSON_THROW_ON_ERROR);
        if (($page[0] ?? null) !== basename($path) || !is_array($page[1] ?? null)) {
            throw new \RuntimeException('Wrong scan page.');
        }
        return $page[1];
    }

    private function path(string $key): string {
        if (!preg_match('/^(?:inventory|(?:queue|results)-[0-9]+)$/D', $key)) {
            throw new \InvalidArgumentException('Invalid scan page name.');
        }
        return $this->prefix . $key . '.work';
    }

    /** Called only while holding the writer lock. Crash leftovers are removed on the next start. */
    public static function clean(?string $keep = null): void {
        $dir = BehavioralVaultManager::get_vault_dir();
        foreach (new \DirectoryIterator($dir) as $entry) {
            if (preg_match('/^(scan_[a-f0-9]{32})-(?:inventory|(?:queue|results)-[0-9]+)\.work(?:\.tmp)?$/D', $entry->getFilename(), $match)
                && $match[1] !== $keep && !$entry->isLink() && $entry->isFile()) {
                wp_delete_file($entry->getPathname());
            }
        }
    }
}
