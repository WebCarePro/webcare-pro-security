<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall\Core;

use WebCareProScanner\Core\PrivacyGate;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * FastLocalStore
 *
 * 3-Tier Zero-MySQL hot-path key/value & atomic counter store for WAF evaluators:
 *   Tier 1: External persistent object cache (Redis/Memcached via wp_cache_*) when wp_using_ext_object_cache() is true
 *   Tier 2: In-memory APCu (apcu_fetch / apcu_store / apcu_inc / apcu_delete) when apcu_enabled() is true
 *   Tier 3: 64-shard atomic flock(LOCK_EX) JSON files inside the isolated WAF vault directory (0750 dir / 0600 files)
 *
 * Guarantees zero wp_options / $wpdb transient contention on live public WAF traffic.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class FastLocalStore {

    private const string CACHE_GROUP     = 'webcareproscan_waf';
    private const int    SHARD_COUNT     = 64;
    private const int    MAX_KEYS_SHARD  = 250;
    private const int    MAX_SHARD_BYTES = 65536; // 64 KB hard cap per shard

    /**
     * Optional override directory for deterministic isolated unit tests.
     */
    private static ?string $test_state_dir = null;

    /**
     * When true in unit tests, bypasses APCu/ext-object-cache to exercise Tier 3 flock shards directly.
     */
    private static bool $force_file_tier_for_testing = false;

    /**
     * Retrieve a value from the fastest available zero-DB tier.
     */
    public static function get(string $namespace, string $key, mixed $default = null): mixed {
        $full_key = self::build_key($namespace, $key);

        if (self::use_ext_object_cache()) {
            $found = false;
            $val   = wp_cache_get($full_key, self::CACHE_GROUP, false, $found);
            if ($found) {
                return $val;
            }
            return $default;
        }

        if (self::use_apcu()) {
            $success = false;
            $val     = \apcu_fetch($full_key, $success);
            if ($success) {
                return $val;
            }
            return $default;
        }

        return self::shard_get($full_key, $default);
    }

    /**
     * Store a value with TTL in the fastest available zero-DB tier.
     */
    public static function set(string $namespace, string $key, mixed $value, int $ttl_seconds): bool {
        $ttl_seconds = max(1, $ttl_seconds);
        $full_key    = self::build_key($namespace, $key);

        if (self::use_ext_object_cache()) {
            return (bool) wp_cache_set($full_key, $value, self::CACHE_GROUP, $ttl_seconds);
        }

        if (self::use_apcu()) {
            return (bool) \apcu_store($full_key, $value, $ttl_seconds);
        }

        return self::shard_set($full_key, $value, $ttl_seconds);
    }

    /**
     * Atomically increment a sliding/fixed-window counter and return count, reset_at, and remaining TTL.
     *
     * @return array{count: int, reset_at: int, ttl: int}
     */
    public static function increment(string $namespace, string $key, int $ttl_seconds, int $delta = 1): array {
        $ttl_seconds = max(1, $ttl_seconds);
        $delta       = max(1, $delta);
        $now         = time();
        $full_key    = self::build_key($namespace, $key);

        if (self::use_ext_object_cache()) {
            $meta_key = $full_key . ':meta';
            $reset_at = $now + $ttl_seconds;
            // Atomic add-first initialization prevents lost counts between concurrent cold writers (O1)
            if (function_exists('wp_cache_add') && wp_cache_add($full_key, $delta, self::CACHE_GROUP, $ttl_seconds)) {
                wp_cache_set($meta_key, $reset_at, self::CACHE_GROUP, $ttl_seconds);
                return ['count' => $delta, 'reset_at' => $reset_at, 'ttl' => $ttl_seconds];
            }

            $new_count = wp_cache_incr($full_key, $delta, self::CACHE_GROUP);
            if (!is_int($new_count)) {
                $existing = wp_cache_get($full_key, self::CACHE_GROUP);
                $new_count = (is_numeric($existing) ? (int) $existing : 0) + $delta;
                wp_cache_set($full_key, $new_count, self::CACHE_GROUP, $ttl_seconds);
            }
            $stored_reset = (int) wp_cache_get($meta_key, self::CACHE_GROUP);
            if ($stored_reset > $now) {
                $reset_at = $stored_reset;
            }
            return ['count' => $new_count, 'reset_at' => $reset_at, 'ttl' => max(1, $reset_at - $now)];
        }

        if (self::use_apcu()) {
            $meta_key = $full_key . ':meta';
            $success  = false;
            $new_val  = \apcu_inc($full_key, $delta, $success, $ttl_seconds);
            if (!$success || !is_int($new_val)) {
                $reset_at = $now + $ttl_seconds;
                \apcu_store($full_key, $delta, $ttl_seconds);
                \apcu_store($meta_key, $reset_at, $ttl_seconds);
                return ['count' => $delta, 'reset_at' => $reset_at, 'ttl' => $ttl_seconds];
            }
            $meta_ok  = false;
            $reset_at = (int) \apcu_fetch($meta_key, $meta_ok);
            if (!$meta_ok || $reset_at <= $now) {
                $reset_at = $now + $ttl_seconds;
                \apcu_store($meta_key, $reset_at, $ttl_seconds);
            }
            return ['count' => $new_val, 'reset_at' => $reset_at, 'ttl' => max(1, $reset_at - $now)];
        }

        return self::shard_increment($full_key, $ttl_seconds, $delta);
    }

    /**
     * Resume an absolute counter for a single, caller-scoped observation window.
     * Only the worker that creates a missing entry may credit the checkpoint.
     * An ambiguous result must never be retried as a second observation.
     */
    public static function increment_from_checkpoint(string $namespace, string $key, int $saved, int $expires, bool $recover_local = false): ?int {
        $ttl = $expires - time();
        if ($ttl < 1 || $ttl > DAY_IN_SECONDS || $saved < 0 || $saved >= PHP_INT_MAX) {
            return null;
        }
        $full_key = self::build_key($namespace, $key);
        if (self::use_ext_object_cache()) {
            if (!function_exists('wp_cache_add') || !function_exists('wp_cache_incr')) {
                return null;
            }
            $count = wp_cache_add($full_key, $saved + 1, self::CACHE_GROUP, $ttl)
                ? $saved + 1
                : wp_cache_incr($full_key, 1, self::CACHE_GROUP);
        } elseif (self::use_apcu()) {
            $success = true;
            if ($recover_local && !\apcu_exists($full_key)) {
                $floor = self::shard_get($full_key, null);
                if (is_int($floor) && $floor > $saved && $floor < PHP_INT_MAX) {
                    $saved = $floor;
                }
            }
            $count = \apcu_add($full_key, $saved + 1, $ttl)
                ? $saved + 1
                : \apcu_inc($full_key, 1, $success, $ttl);
            if (!$success) {
                return null;
            }
        } else {
            $count = self::shard_increment($full_key, $ttl, 1, $saved)['count'];
        }
        return is_int($count) && $count > $saved && time() < $expires ? $count : null;
    }

    /**
     * Delete a key from the active zero-DB tier.
     */
    public static function delete(string $namespace, string $key): bool {
        $full_key = self::build_key($namespace, $key);

        if (self::use_ext_object_cache()) {
            wp_cache_delete($full_key . ':meta', self::CACHE_GROUP);
            return (bool) wp_cache_delete($full_key, self::CACHE_GROUP);
        }

        if (self::use_apcu()) {
            \apcu_delete($full_key . ':meta');
            return (bool) \apcu_delete($full_key);
        }

        return self::shard_delete($full_key);
    }

    /**
     * Prune expired entries from up to $max_shards Tier-3 vault shard files using a rotating cursor
     * so all 64 shards (0x00..0x3f) are swept deterministically instead of starving higher shards.
     *
     * @return int Number of expired keys removed.
     */
    public static function prune_expired(int $max_shards = 8): int {
        $dir = self::get_state_directory();
        if ($dir === '' || !is_dir($dir)) {
            return 0;
        }

        $max_shards  = max(1, min(self::SHARD_COUNT, $max_shards));
        $cursor_path = $dir . '/prune_cursor.dat';
        $cursor      = 0;
        if (is_file($cursor_path) && is_readable($cursor_path)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
            $raw_cursor = (string) @file_get_contents($cursor_path, false, null, 0, 3);
            if (strlen($raw_cursor) <= 2 && ctype_digit($raw_cursor)) {
                $cursor = ((int) $raw_cursor) % self::SHARD_COUNT;
            }
        }

        $removed   = 0;
        $checked   = 0;
        $now       = time();
        $last_idx  = ($cursor + self::SHARD_COUNT - 1) % self::SHARD_COUNT;

        for ($offset = 0; $offset < self::SHARD_COUNT && $checked < $max_shards; $offset++) {
            $i        = ($cursor + $offset) % self::SHARD_COUNT;
            $last_idx = $i;
            $path     = sprintf('%s/shard_%02x.json', $dir, $i);
            if (!file_exists($path)) {
                continue;
            }
            $checked++;

            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
            $fh = @fopen($path, 'c+b');
            if (!is_resource($fh)) {
                continue;
            }

            try {
                if (@flock($fh, LOCK_EX)) {
                    $entries = self::read_shard_from_handle($fh);
                    $before  = count($entries);
                    foreach ($entries as $k => $row) {
                        if (!is_array($row) || (int) ($row['exp'] ?? 0) <= $now) {
                            unset($entries[$k]);
                        }
                    }
                    $delta = $before - count($entries);
                    if ($delta > 0 && self::write_shard_to_handle($fh, $entries)) {
                        $removed += $delta;
                    }
                    @flock($fh, LOCK_UN);
                }
            } finally {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                fclose($fh);
            }
        }

        $next_cursor = ($last_idx + 1) % self::SHARD_COUNT;
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
        if (@file_put_contents($cursor_path, (string) $next_cursor, LOCK_EX) !== false) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($cursor_path, 0600);
        }

        return $removed;
    }

    /**
     * Resolve the isolated state directory (respecting WEBCARE_WAF_STORAGE_DIR).
     */
    public static function get_state_directory(): string {
        if (self::$test_state_dir !== null) {
            return self::$test_state_dir;
        }

        $root = PrivacyGate::resolve_storage_root();
        if ($root === '') {
            return '';
        }

        return $root . '/state';
    }

    /**
     * Override the state directory for deterministic isolated unit tests.
     */
    public static function set_test_state_dir(?string $dir): void {
        self::$test_state_dir = ($dir !== null && $dir !== '')
            ? rtrim(str_replace('\\', '/', $dir), '/')
            : null;
    }

    /**
     * Force Tier 3 flock file storage in unit tests.
     */
    public static function set_force_file_tier_for_testing(bool $force): void {
        self::$force_file_tier_for_testing = $force;
    }

    /**
     * Reset store state for deterministic unit tests.
     */
    public static function reset_for_testing(?string $custom_dir = null, bool $force_file_tier = true): void {
        self::$force_file_tier_for_testing = $force_file_tier;
        self::$test_state_dir              = ($custom_dir !== null && $custom_dir !== '')
            ? rtrim(str_replace('\\', '/', $custom_dir), '/')
            : null;

        $dir = self::get_state_directory();
        if ($dir !== '' && is_dir($dir)) {
            $files = glob($dir . '/shard_*.json');
            if (is_array($files)) {
                foreach ($files as $f) {
                    if (function_exists('wp_delete_file')) {
                        wp_delete_file($f);
                    } else {
                        // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
                        @unlink($f);
                    }
                }
            }
            $cursor_file = $dir . '/prune_cursor.dat';
            if (is_file($cursor_file)) {
                if (function_exists('wp_delete_file')) {
                    wp_delete_file($cursor_file);
                } else {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
                    @unlink($cursor_file);
                }
            }
        }
    }

    /**
     * Build a canonical site-scoped collision-safe key (isolates shared APCu/Redis segments) (O1).
     */
    private static function build_key(string $namespace, string $key): string {
        static $site_scope = null;
        if ($site_scope === null) {
            $site_id = (defined('ABSPATH') ? ABSPATH : '') . '|' . (function_exists('home_url') ? (string) home_url() : '');
            $site_scope = substr(sha1($site_id), 0, 10);
        }
        $ns = preg_replace('/[^a-z0-9_\-]/i', '_', $namespace) ?: 'waf';
        return 'wcp_' . $site_scope . '_' . $ns . '_' . sha1($key);
    }

    /** Persist only bounded, window-specific counts. Shared cache installations keep the shared checkpoint. */
    public static function save_local_count(string $namespace, string $key, int $count, int $expires): bool {
        $ttl = $expires - time();
        if ($ttl < 1 || $ttl > DAY_IN_SECONDS || $count < 1 || self::use_ext_object_cache()) {
            return false;
        }
        // The file counter already committed this increment under the shard lock.
        return !self::use_apcu() || self::shard_set(self::build_key($namespace, $key), $count, $ttl);
    }

    public static function local_count(string $namespace, string $key): ?int {
        if (self::use_ext_object_cache()) {
            return null;
        }
        $value = self::get($namespace, $key);
        if ($value === null && self::use_apcu()) {
            $value = self::shard_get(self::build_key($namespace, $key), null);
        }
        return is_int($value) && $value > 0 ? $value : null;
    }

    private static function use_ext_object_cache(): bool {
        if (self::$force_file_tier_for_testing) {
            return false;
        }
        return function_exists('wp_using_ext_object_cache')
            && wp_using_ext_object_cache()
            && function_exists('wp_cache_get')
            && function_exists('wp_cache_set');
    }

    private static function use_apcu(): bool {
        if (self::$force_file_tier_for_testing) {
            return false;
        }
        return function_exists('apcu_enabled') && \apcu_enabled();
    }

    private static function get_shard_path(string $full_key): string {
        $dir = self::get_state_directory();
        if ($dir === '') {
            return '';
        }
        $bucket = hexdec(substr(hash('fnv1a32', $full_key), 0, 2)) % self::SHARD_COUNT;
        return sprintf('%s/shard_%02x.json', $dir, $bucket);
    }

    private static function shard_get(string $full_key, mixed $default): mixed {
        $path = self::get_shard_path($full_key);
        if ($path === '' || !is_readable($path)) {
            return $default;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fh = @fopen($path, 'rb');
        if (!is_resource($fh)) {
            return $default;
        }

        try {
            if (@flock($fh, LOCK_SH)) {
                $entries = self::read_shard_from_handle($fh);
                @flock($fh, LOCK_UN);
                if (isset($entries[$full_key]) && is_array($entries[$full_key])) {
                    $exp = $entries[$full_key]['exp'] ?? null;
                    if (is_int($exp) && $exp > time()) {
                        return $entries[$full_key]['v'] ?? $default;
                    }
                }
            }
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            fclose($fh);
        }

        return $default;
    }

    private static function shard_set(string $full_key, mixed $value, int $ttl_seconds): bool {
        $path = self::get_shard_path($full_key);
        if ($path === '') {
            return false;
        }

        self::ensure_state_dir(dirname($path));

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fh = @fopen($path, 'c+b');
        if (!is_resource($fh)) {
            return false;
        }

        $ok = false;
        try {
            if (@flock($fh, LOCK_EX)) {
                $now     = time();
                $entries = self::prune_shard_map(self::read_shard_from_handle($fh), $now);
                unset($entries[$full_key]); // Keep the new write last during size-based eviction.
                $entries[$full_key] = [
                    'v'   => $value,
                    'exp' => $now + $ttl_seconds,
                    'ts'  => $now,
                ];
                $entries = self::enforce_shard_bounds($entries);
                $ok      = self::write_shard_to_handle($fh, $entries);
                @flock($fh, LOCK_UN);
            }
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            fclose($fh);
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($path, 0600);
        return $ok;
    }

    /**
     * @return array{count: int, reset_at: int, ttl: int}
     */
    private static function shard_increment(string $full_key, int $ttl_seconds, int $delta, ?int $checkpoint = null): array {
        $now      = time();
        $fallback = ['count' => $checkpoint === null ? $delta : 0, 'reset_at' => $now + $ttl_seconds, 'ttl' => $ttl_seconds];
        $path     = self::get_shard_path($full_key);
        if ($path === '') {
            return $fallback;
        }

        self::ensure_state_dir(dirname($path));

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fh = @fopen($path, 'c+b');
        if (!is_resource($fh)) {
            return $fallback;
        }

        $result = $fallback;
        try {
            if (@flock($fh, LOCK_EX)) {
                $entries = self::prune_shard_map(self::read_shard_from_handle($fh), $now);
                if (isset($entries[$full_key])) {
                    if ($checkpoint !== null && (!is_int($entries[$full_key]['v'] ?? null)
                        || $entries[$full_key]['v'] < $checkpoint || $entries[$full_key]['v'] >= PHP_INT_MAX)) {
                        return $fallback;
                    }
                    $count    = (int) ($entries[$full_key]['v'] ?? 0) + $delta;
                    $reset_at = (int) $entries[$full_key]['exp'];
                } else {
                    $count    = ($checkpoint ?? 0) + $delta;
                    $reset_at = $now + $ttl_seconds;
                }

                unset($entries[$full_key]);
                $entries[$full_key] = [
                    'v'   => $count,
                    'exp' => $reset_at,
                    'ts'  => $now,
                ];
                $entries = self::enforce_shard_bounds($entries);
                $written = self::write_shard_to_handle($fh, $entries);
                @flock($fh, LOCK_UN);

                $result = $checkpoint !== null && (!$written || !isset($entries[$full_key])) ? $fallback : [
                    'count'    => $count,
                    'reset_at' => $reset_at,
                    'ttl'      => max(1, $reset_at - $now),
                ];
            }
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            fclose($fh);
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($path, 0600);
        return $result;
    }

    private static function shard_delete(string $full_key): bool {
        $path = self::get_shard_path($full_key);
        if ($path === '' || !file_exists($path)) {
            return true;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fh = @fopen($path, 'c+b');
        if (!is_resource($fh)) {
            return false;
        }

        try {
            if (@flock($fh, LOCK_EX)) {
                $entries = self::read_shard_from_handle($fh);
                if (array_key_exists($full_key, $entries)) {
                    unset($entries[$full_key]);
                    self::write_shard_to_handle($fh, $entries);
                }
                @flock($fh, LOCK_UN);
            }
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            fclose($fh);
        }

        return true;
    }

    /**
     * @param resource $fh
     * @return array<array-key, mixed> Unvalidated JSON values until the caller checks each entry.
     */
    private static function read_shard_from_handle($fh): array {
        rewind($fh);
        $raw = stream_get_contents($fh, self::MAX_SHARD_BYTES + 1);
        if (!is_string($raw) || $raw === '' || strlen($raw) > self::MAX_SHARD_BYTES) {
            return [];
        }
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : [];
    }

    /**
     * @param resource                                          $fh
     * @param array<array-key, mixed> $entries
     */
    private static function write_shard_to_handle($fh, array $entries): bool {
        $encoded = json_encode($entries, JSON_UNESCAPED_SLASHES);
        while (is_string($encoded) && strlen($encoded) > self::MAX_SHARD_BYTES && count($entries) > 1) {
            array_shift($entries);
            $encoded = json_encode($entries, JSON_UNESCAPED_SLASHES);
        }
        if (!is_string($encoded) || strlen($encoded) > self::MAX_SHARD_BYTES || !rewind($fh) || !ftruncate($fh, 0)) {
            return false;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
        $written = fwrite($fh, $encoded);
        return $written === strlen($encoded) && fflush($fh);
    }

    /**
     * @param array<array-key, mixed> $entries
     * @return array<string, array{v: mixed, exp: int, ts: int}>
     */
    private static function prune_shard_map(array $entries, int $now): array {
        foreach ($entries as $k => $row) {
            if (!is_string($k) || !is_array($row) || !is_int($row['exp'] ?? null) || $row['exp'] <= $now
                || !is_int($row['ts'] ?? null) || !array_key_exists('v', $row)) {
                unset($entries[$k]);
            }
        }
        return $entries;
    }

    /**
     * @param array<string, array{v: mixed, exp: int, ts: int}> $entries
     * @return array<string, array{v: mixed, exp: int, ts: int}>
     */
    private static function enforce_shard_bounds(array $entries): array {
        if (count($entries) <= self::MAX_KEYS_SHARD) {
            return $entries;
        }
        uasort($entries, static fn(array $a, array $b): int => $a['ts'] <=> $b['ts']);
        return array_slice($entries, -self::MAX_KEYS_SHARD, null, true);
    }

    private static function ensure_state_dir(string $dir): void {
        if (!is_dir($dir)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir
            @mkdir($dir, 0750, true);
        }
        if (!is_dir($dir)) {
            return;
        }

        $htaccess = $dir . '/.htaccess';
        if (!file_exists($htaccess)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
            @file_put_contents($htaccess, "Options -Indexes\n<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n");
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($htaccess, 0600);
        }

        $index = $dir . '/index.html';
        if (!file_exists($index)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
            @file_put_contents($index, "<!-- Directory listing disabled. -->");
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($index, 0600);
        }
    }
}
