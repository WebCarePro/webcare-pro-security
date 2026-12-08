<?php
declare(strict_types=1);

namespace WebCareProScanner\Vault;

use WebCareProScanner\Firewall\Core\FastLocalStore;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * FastStateStore
 *
 * Clean-slate Vault domain 3-tier zero-MySQL hot-path key/value and
 * atomic sliding-window counter store:
 *   Tier 1: External persistent object cache (Redis / Memcached)
 *   Tier 2: Shared-memory APCu
 *   Tier 3: 64-shard atomic flock(LOCK_EX) vault files
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class FastStateStore {

    public static function get(string $namespace, string $key, mixed $default = null): mixed {
        return FastLocalStore::get($namespace, $key, $default);
    }

    public static function set(string $namespace, string $key, mixed $value, int $ttlSeconds): bool {
        return FastLocalStore::set($namespace, $key, $value, $ttlSeconds);
    }

    /**
     * @return array{count: int, reset_at: int, ttl: int}
     */
    public static function increment(string $namespace, string $key, int $ttlSeconds, int $delta = 1): array {
        return FastLocalStore::increment($namespace, $key, $ttlSeconds, $delta);
    }

    public static function delete(string $namespace, string $key): bool {
        return FastLocalStore::delete($namespace, $key);
    }

    public static function setTestStateDir(?string $dir): void {
        FastLocalStore::set_test_state_dir($dir);
    }

    public static function setForceFileTierForTesting(bool $force): void {
        FastLocalStore::set_force_file_tier_for_testing($force);
    }
}
