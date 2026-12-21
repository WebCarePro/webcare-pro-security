<?php
declare(strict_types=1);

namespace WebCareProScanner\Security;

use WebCareProScanner\Core\MemoryGuard;
use WebCareProScanner\Firewall\Core\WafVaultManager;
use WebCareProScanner\Vault\SqliteVault;
use WebCareProScanner\Vault\VaultLocator;

if (!defined('ABSPATH')) {
    exit;
}

/** Only current, plugin-owned encrypted archives are eligible. Unknown data stops the job. */
final class RotationInventory {
    public const int MAX_FILES = 512;
    public const int MAX_BYTES = 1073741824;
    private const array FOLDERS = [
        'quarantine', 'file-backups', 'transactions', 'surgical-snapshots', 'remediation-backups', 'server-snapshots', 'fim-vault/baselines',
    ];

    public static function root(): string {
        $root = VaultLocator::resolveRoot();
        if (!WafVaultManager::is_path_outside_docroot($root) || !self::private_path($root, true)) {
            throw new \RuntimeException('storage');
        }
        return $root;
    }

    /** Check existing components without following symlinks or changing their permissions. */
    public static function private_path(string $path, bool $directory = false): bool {
        clearstatcache(true, $path);
        $info = @lstat($path);
        return $info && !is_link($path) && realpath($path) === $path && is_readable($path)
            && ($directory ? is_dir($path) : (is_file($path) && $info['nlink'] === 1))
            && ($info['mode'] & ($directory ? 0027 : 0077)) === 0
            && (!function_exists('posix_geteuid') || $info['uid'] === posix_geteuid());
    }

    public static function path(string $root, string $name): string {
        if (self::format($name) === '' || !self::private_path($root . '/' . $name)) {
            throw new \RuntimeException('changed');
        }
        return $root . '/' . $name;
    }

    public static function format(string $name): string {
        return match (true) {
            preg_match('~^quarantine/[a-f0-9]{32}_[0-9]{9,12}\.quarantine$~D', $name) === 1,
            preg_match('~^file-backups/[a-f0-9]{32}\.bak$~D', $name) === 1,
            preg_match('~^transactions/tx_[0-9]{8}_[0-9]{6}_[a-zA-Z0-9]+/files/f_[0-9]+_[a-f0-9]{32}\.wcpvault$~D', $name) === 1 => 'stream',
            preg_match('~^quarantine/qv_[a-f0-9]{24}\.qvault$~D', $name) === 1 => 'envelope',
            preg_match('~^server-snapshots/\.htaccess\.vault\.[1-5]\.enc$~D', $name) === 1 => 'server',
            preg_match('~^transactions/tx_[0-9]{8}_[0-9]{6}_[a-zA-Z0-9]+/manifest\.json$~D', $name) === 1 => 'manifest',
            preg_match('~^remediation-backups/user_[1-9][0-9]{0,18}_[0-9]{8}_[0-9]{6}_[A-Za-z0-9]{8,32}\.json$~D', $name) === 1 => 'account',
            preg_match('~^fim-vault/baselines/[a-f0-9]{32}\.gz$~D', $name) === 1 => 'baseline',
            preg_match('~^remediation-backups/db_[a-f0-9]{32}\.json$~D', $name) === 1 => 'row',
            preg_match('~^transactions/repair_[a-f0-9]{32}\.wcpvault$~D', $name) === 1,
            preg_match('~^surgical-snapshots/snap_[a-f0-9]{32}\.wcpbak$~D', $name) === 1 => 'record',
            default => '',
        };
    }

    public static function collect(string $root): array {
        if (MemoryGuard::get_remaining_budget_bytes(0.65) < 24 * 1048576) {
            throw new \RuntimeException('memory');
        }
        $index = self::references();
        $files = [];
        $bytes = 0;
        $seen = 0;
        $base = @stat($root);
        if (!$base) {
            throw new \RuntimeException('storage');
        }
        $dev = $base['dev'];
        foreach (self::FOLDERS as $folder) {
            if (!file_exists($root . '/' . $folder) && !is_link($root . '/' . $folder)) {
                continue;
            }
            foreach (self::paths($root, $folder, $index, $seen) as $name) {
                $format = self::format($name);
                if (!$format) {
                    throw new \RuntimeException('unknown');
                }
                $path = self::path($root, $name);
                $info = @stat($path);
                if (!$info || $info['dev'] !== $dev || !wp_is_writable(dirname($path))) {
                    throw new \RuntimeException('storage');
                }
                $bytes += $info['size'];
                if (count($files) >= self::MAX_FILES || $bytes > self::MAX_BYTES || $info['size'] <= 0
                    || ($format !== 'stream' && $info['size'] > RotationFile::INLINE_LIMIT)) {
                    throw new \LengthException('capacity');
                }
                $sha = @hash_file('sha256', $path);
                if ($sha === false) {
                    throw new \RuntimeException('storage');
                }
                if ($format === 'stream') {
                    $meta = SecretVault::inspect_vault_file($path);
                    if (empty($meta['valid']) || (isset($index[$name]) && $meta['orig_sha256'] !== $index[$name])) {
                        throw new \RuntimeException('integrity');
                    }
                }
                $files[$name] = ['size' => $info['size'], 'before' => $sha];
                unset($index[$name]);
            }
        }
        if ($index) {
            throw new \RuntimeException('missing');
        }
        ksort($files);
        return $files;
    }

    private static function references(): array {
        $index = [];
        $page = 1;
        do {
            $list = SqliteVault::quarantinePage('quarantined', '', $page);
            if ($list['total'] > self::MAX_FILES || $list['page'] !== $page) {
                throw new \RuntimeException('capacity');
            }
            foreach ($list['records'] as $row) {
                $index['quarantine/' . $row['quarantine_filename']] = $row['sha256'];
            }
            ++$page;
        } while (($page - 1) * $list['limit'] < $list['total']);
        $backups = get_option('webcareproscan_remediation_backups', []);
        if (!is_array($backups) || count($backups) > self::MAX_FILES) {
            throw new \RuntimeException('capacity');
        }
        foreach ($backups as $backup) {
            $index['file-backups/' . ($backup['backup_file'] ?? '')] = $backup['sha256'] ?? '';
        }
        return $index;
    }

    private static function paths(string $root, string $folder, array &$index, int &$seen): \Generator {
        $directory = $root . '/' . $folder;
        if (!self::private_path($directory, true)) {
            throw new \RuntimeException('storage');
        }
        $transaction = str_starts_with($folder, 'transactions/tx_') && !str_ends_with($folder, '/files');
        if ($transaction) {
            $file = $directory . '/manifest.json';
            if (!self::private_path($file)) {
                throw new \RuntimeException('missing');
            }
            $manifest = PrivateSnapshot::read($file);
            if (!is_array($manifest) || ($manifest['tx_id'] ?? '') !== basename($folder) || !is_array($manifest['items'] ?? null)) {
                throw new \RuntimeException('integrity');
            }
            if (in_array($manifest['status'], ['in_progress', 'rollback_applying'], true)) {
                throw new \RuntimeException('editing');
            }
            foreach ($manifest['items'] as $item) {
                if (($item['type'] ?? '') === 'file') {
                    $index[$folder . '/files/' . ($item['backup_filename'] ?? '')] = $item['original_hash'] ?? '';
                } elseif (($item['type'] ?? '') === 'user') {
                    $index['remediation-backups/' . ($item['backup_filename'] ?? '')] = '';
                } elseif (($item['type'] ?? '') === 'database') {
                    $index['remediation-backups/' . ($item['backup_id'] ?? '') . '.json'] = '';
                } elseif (($item['type'] ?? '') === 'author' && !empty($item['post_id'])) {
                    // The complete previous reference lives inside the encrypted manifest.
                    continue;
                } else {
                    throw new \RuntimeException('unknown');
                }
            }
        }
        foreach (new \FilesystemIterator($directory, \FilesystemIterator::SKIP_DOTS) as $entry) {
            $leaf = $entry->getFilename();
            if (++$seen > 3072 || strlen($leaf) > 255) {
                throw new \LengthException('capacity');
            }
            if ($entry->isLink()) {
                throw new \RuntimeException('storage');
            }
            $name = $folder . '/' . $leaf;
            if ($entry->isDir()) {
                if (($folder === 'transactions' && preg_match('/^tx_[0-9]{8}_[0-9]{6}_[a-zA-Z0-9]+$/D', $leaf))
                    || ($transaction && $leaf === 'files')) {
                    yield from self::paths($root, $name, $index, $seen);
                    continue;
                }
                throw new \RuntimeException('unknown');
            }
            if (in_array($leaf, ['.htaccess', 'index.php', 'index.html', 'web.config'], true)
                || ($transaction && $leaf === 'manifest.lock')
                || $name === 'server-snapshots/.htaccess.emergency-clean'
                || preg_match('~^quarantine/\.restore-lock-[a-f0-9]{2}$~D', $name)) {
                continue;
            }
            yield $name;
        }
    }
}
