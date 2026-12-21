<?php
declare(strict_types=1);

namespace WebCareProScanner\Security;

use WebCareProScanner\Core\MemoryGuard;
use WebCareProScanner\Firewall\Core\WafVaultManager;

if (!defined('ABSPATH')) {
    exit;
}

/** The only writer is the owner request holding the filesystem lock. No cron or remote dispatch. */
final class RotationJournal {
    private const int LIMIT = 3145728;
    private const array COPIES = ['primary.bin', 'mirror.bin'];
    private int $sequence = 0;
    public readonly string $directory;

    public function __construct(public readonly string $root) {
        $this->directory = $root . '/key-rotation';
    }

    public function run(bool $create, callable $work): array {
        if (MemoryGuard::get_remaining_budget_bytes(0.65) < 24 * 1048576) {
            throw new \RuntimeException('memory');
        }
        if (!file_exists($this->directory) && !is_link($this->directory)) {
            if (!$create) {
                return $work([]);
            }
            $location = WafVaultManager::resolve_isolated_subdir('key-rotation');
            if ($location['dir'] !== $this->directory || !$location['outside_docroot']
                || WafVaultManager::require_private_subdir('key-rotation') !== $this->directory) {
                throw new \RuntimeException('storage');
            }
        }
        if (!RotationInventory::private_path($this->directory, true)
            || stat($this->root)['dev'] !== stat($this->directory)['dev']) {
            throw new \RuntimeException('storage');
        }
        $path = $this->directory . '/writer.lock';
        $existing = file_exists($path);
        if (is_link($path) || ($existing && !RotationInventory::private_path($path))) {
            throw new \RuntimeException('storage');
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Persistent inode for short, exclusive local steps.
        $lock = @fopen($path, $existing ? 'r+b' : 'xb');
        if (!$lock) {
            throw new \RuntimeException('busy');
        }
        try {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Newly created lock only.
            if ((!$existing && !@chmod($path, 0600)) || !RotationInventory::private_path($path)
                || fstat($lock)['ino'] !== lstat($path)['ino']) {
                throw new \RuntimeException('storage');
            }
            if (!flock($lock, LOCK_EX | LOCK_NB)) {
                throw new \RuntimeException('busy');
            }
            return $work($this->load());
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing also releases the lock.
            fclose($lock);
        }
    }

    /** Accept a single authenticated copy if its twin was torn or the process died between renames. */
    private function load(): array {
        $found = false;
        $last = [];
        $binding = hash('sha256', $this->root);
        foreach (self::COPIES as $file) {
            $path = $this->directory . '/' . $file;
            if (!file_exists($path) && !is_link($path)) {
                continue;
            }
            $found = true;
            if (!RotationInventory::private_path($path)) {
                throw new \RuntimeException('storage');
            }
            try {
                $data = VaultKeyring::open(RotationFile::read($path, self::LIMIT), 'rotation', self::LIMIT);
            } catch (\Throwable $error) {
                if ($error->getMessage() === 'memory') {
                    throw $error;
                }
                continue;
            }
            if (($data['binding'] ?? '') !== $binding || !is_int($data['sequence'] ?? null)
                || !is_array($data['job'] ?? null) || !preg_match('/^[0-9a-f]{32}$/D', $data['job']['id'] ?? '')) {
                throw new \RuntimeException('journal');
            }
            if ($data['sequence'] > $this->sequence) {
                $this->sequence = $data['sequence'];
                $last = $data['job'];
            } elseif ($data['sequence'] === $this->sequence && $last !== $data['job']) {
                throw new \RuntimeException('journal');
            }
            unset($data);
        }
        if ($found && !$last) {
            throw new \RuntimeException('journal');
        }
        return $last;
    }

    /** Read back both copies before any subsequent live mutation. */
    public function checkpoint(array $job): void {
        if (MemoryGuard::get_remaining_budget_bytes(0.65) < 16 * 1048576) {
            throw new \RuntimeException('memory');
        }
        $entry = ['binding' => hash('sha256', $this->root), 'sequence' => ++$this->sequence, 'job' => $job];
        $bytes = VaultKeyring::seal($entry, 'rotation', self::LIMIT);
        if (VaultKeyring::open($bytes, 'rotation', self::LIMIT) !== $entry) {
            throw new \RuntimeException('journal');
        }
        foreach (self::COPIES as $file) {
            $path = $this->directory . '/' . $file;
            RotationFile::write($path, $bytes);
            if (RotationFile::read($path, self::LIMIT) !== $bytes) {
                throw new \RuntimeException('journal');
            }
        }
    }

    public function base(array $job, int $position): string {
        return $this->directory . '/' . $job['id'] . '-' . $position;
    }

    /** Retry-safe removal of the current job's copies. The sealed receipt remains. */
    public function release(array $job, int $position): void {
        foreach (['.before', '.after', '.before.pending', '.after.pending'] as $suffix) {
            $path = $this->base($job, $position) . $suffix;
            if (!file_exists($path) && !is_link($path)) {
                continue;
            }
            if (!RotationInventory::private_path($path)) {
                throw new \RuntimeException('storage');
            }
            wp_delete_file($path);
            clearstatcache(true, $path);
            if (file_exists($path) || is_link($path)) {
                throw new \RuntimeException('storage');
            }
        }
    }
}
