<?php
declare(strict_types=1);

namespace WebCareProScanner\Vault;

use WebCareProScanner\Security\SecretVault;

if (!defined('ABSPATH')) {
    exit;
}

/** One encrypted, bounded checkpoint per job type. The lock inode survives replacement. */
final readonly class PrivateJobState {
    public const string EDGE = 'edge-journal';
    public const string EDGE_REQUEST = 'edge-request';
    public const string ALERTS = 'webhook-outbox';
    public const string FINDINGS = 'finding-exceptions';
    public const string PRIVACY = 'privacy-ledger';
    private const int MAX_BYTES = 196608;

    private function __construct(private string $path, private string $name) {}

    /** Null indicates unavailable storage, contention or an unreadable checkpoint. */
    public static function locked(string $name, callable $operation): mixed {
        if (!in_array($name, [self::EDGE, self::EDGE_REQUEST, self::ALERTS, self::PRIVACY, self::FINDINGS], true)) {
            return null;
        }
        try {
            $root = VaultLocator::resolveRoot();
            if (is_link($root) || !VaultLocator::isOutsideDocroot($root)) {
                return null;
            }
            $dir = VaultLocator::getStateDir();
        } catch (\RuntimeException) {
            return null;
        }
        if (is_link($dir) || !is_dir($dir) || !VaultLocator::isOutsideDocroot($dir)) {
            return null;
        }

        $path = $dir . '/' . $name;
        $lock = $path . '.lock';
        if (is_link($lock) || is_link($path)) {
            return null;
        }
        // phpcs:disable WordPress.WP.AlternativeFunctions -- Native nonblocking inode lock, never wait on another worker.
        $handle = @fopen($lock, 'c+b');
        if (!$handle) {
            return null;
        }
        try {
            if (!flock($handle, LOCK_EX | LOCK_NB) || !@chmod($lock, 0600)) {
                return null;
            }
            clearstatcache(true, $path);
            $data = [];
            if (file_exists($path)) {
                if (!is_file($path) || is_link($path)) {
                    return null;
                }
                $bytes = @file_get_contents($path, false, null, 0, self::MAX_BYTES + 1);
                if (!is_string($bytes) || strlen($bytes) > self::MAX_BYTES || !SecretVault::is_encrypted($bytes)) {
                    return null;
                }
                $json = SecretVault::decrypt_secret($bytes);
                $snapshot = is_string($json) ? json_decode($json, true, 24) : null;
                if (($snapshot['job'] ?? null) !== $name || !is_array($snapshot['data'] ?? null)) {
                    return null;
                }
                $data = $snapshot['data'];
            }
            return $operation(new self($path, $name), $data);
        } finally {
            fclose($handle);
        }
        // phpcs:enable
    }

    /** Call only inside locked(). Never advance after a failed write. */
    public function save(array $data): bool {
        $json = wp_json_encode(['job' => $this->name, 'data' => $data], 0, 24);
        if (!is_string($json) || strlen($json) > 131072) {
            return false;
        }
        $bytes = SecretVault::encrypt_secret($json);
        if (!$bytes || strlen($bytes) > self::MAX_BYTES || !SecretVault::is_encrypted($bytes)
            || SecretVault::decrypt_secret($bytes) !== $json) {
            return false;
        }
        // The exclusive lock also protects cleanup of a staged write after process death.
        $tmp = $this->path . '.pending';
        if (is_link($tmp)) {
            return false;
        }
        if (is_file($tmp)) {
            wp_delete_file($tmp);
        }
        // phpcs:disable WordPress.WP.AlternativeFunctions -- Exclusive creation, fsync and same-directory atomic replacement.
        $file = @fopen($tmp, 'xb');
        if (!$file) {
            return false;
        }
        try {
            $ok = @chmod($tmp, 0600) && @fwrite($file, $bytes) === strlen($bytes) && @fsync($file);
            fclose($file);
            return $ok && @file_get_contents($tmp, false, null, 0, self::MAX_BYTES + 1) === $bytes && @rename($tmp, $this->path);
        } finally {
            if (is_file($tmp)) {
                wp_delete_file($tmp);
            }
        }
        // phpcs:enable
    }
}
