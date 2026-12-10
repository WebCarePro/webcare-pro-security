<?php
declare(strict_types=1);

namespace WebCareProScanner\Vault;

if (!defined('ABSPATH')) {
    exit;
}

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose, WordPress.WP.AlternativeFunctions.file_system_operations_chmod, WordPress.WP.AlternativeFunctions.file_system_operations_mkdir, WordPress.WP.AlternativeFunctions.file_system_operations_is_writable, WordPress.WP.AlternativeFunctions.rename_rename, WordPress.WP.AlternativeFunctions.unlink_unlink -- Zero-MySQL atomic replay nonce store outside WordPress MySQL database.

/**
 * AtomicNonce
 *
 * Zero-SQL single-use replay protection store:
 *   Tier 1: External persistent object cache (wp_cache_add)
 *   Tier 2: Shared-memory APCu (apcu_add)
 *   Tier 3: 16-way sharded POSIX O_CREAT|O_EXCL ('xb') + flock(LOCK_EX)
 *           .use.php files prefixed with GuardedRingBuffer::PHP_GUARD_HEADER.
 *
 * Eliminates all wp_options INSERT/DELETE churn across scan ticks, webhooks,
 * Cloudflare flushes, TOTP verification, and WebAuthn challenges.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class AtomicNonce {

    public const int    MIN_TTL             = 5;
    public const int    MAX_TTL             = 86400;
    private const string CACHE_GROUP        = 'webcare_nonces';
    private const int    PRUNE_INTERVAL_SEC = 60;
    private const int    PRUNE_BATCH_LIMIT  = 128;

    private static bool $forceFileTierForTesting = false;
    private static ?int $testNowOverride         = null;

    public static function setForceFileTierForTesting(bool $force): void {
        self::$forceFileTierForTesting = $force;
    }

    public static function setTestNowOverride(?int $timestamp): void {
        self::$testNowOverride = $timestamp;
    }

    public static function resetForTesting(): void {
        self::$forceFileTierForTesting = false;
        self::$testNowOverride         = null;
        self::resetPruneThrottle();
    }

    /**
     * Atomically consume a single-use nonce.
     *
     * @throws \InvalidArgumentException When TTL is not a positive integer.
     */
    public static function consume(
        string $namespace,
        string $nonce,
        int $ttlSeconds = 300,
        ?string $nonceDir = null
    ): bool {
        if ($ttlSeconds <= 0) {
            throw new \InvalidArgumentException('AtomicNonceStore TTL must be a positive integer.');
        }

        if ($namespace === '' || $nonce === '') {
            return false;
        }

        $ttl    = min(self::MAX_TTL, max(self::MIN_TTL, $ttlSeconds));
        $now    = self::now();
        $expAt  = $now + $ttl;
        $digest = self::digest($namespace, $nonce);
        $key    = 'webcareproscan_n_' . $digest;

        // Tier 1: External persistent object cache (Redis / Memcached)
        if (self::useExtObjectCache()) {
            return (bool) wp_cache_add($key, $expAt, self::CACHE_GROUP, $ttl);
        }

        // Tier 2: Shared-memory APCu
        if (self::useApcu()) {
            return (bool) \apcu_add($key, $expAt, $ttl);
        }

        // Tier 3: Sharded POSIX atomic lock files inside private Vault
        $dir    = self::resolveDir($nonceDir);
        $subDir = $dir . '/' . substr($digest, 0, 2);
        if (!is_dir($subDir) && !@mkdir($subDir, 0700, true) && !is_dir($subDir)) {
            return false;
        }

        $file = $subDir . '/' . $digest . '.use.php';

        // Fast path: exclusive atomic creation (O_CREAT | O_EXCL)
        $fp = @fopen($file, 'xb');
        if ($fp !== false) {
            try {
                @flock($fp, LOCK_EX);
                $payload = GuardedRingBuffer::PHP_GUARD_HEADER . (string) $expAt;
                $written = @fwrite($fp, $payload);
                @fflush($fp);
                @flock($fp, LOCK_UN);
                @chmod($file, 0600);
                if ($written !== strlen($payload)) {
                    @unlink($file);
                    return false;
                }
            } finally {
                @fclose($fp);
            }

            self::maybePruneExpired($dir, $now);
            return true;
        }

        // Collision path: open existing file and reclaim strictly under LOCK_EX (zero unlink TOCTOU race)
        $fp = @fopen($file, 'c+b');
        if ($fp === false) {
            return false;
        }

        try {
            if (!@flock($fp, LOCK_EX)) {
                return false;
            }

            $storedExp = self::readExpiryFromHandle($fp);
            if ($storedExp > $now) {
                return false;
            }

            @ftruncate($fp, 0);
            @rewind($fp);
            $payload = GuardedRingBuffer::PHP_GUARD_HEADER . (string) $expAt;
            $written = @fwrite($fp, $payload);
            @fflush($fp);
            @chmod($file, 0600);
            if ($written !== strlen($payload)) {
                return false;
            }
        } finally {
            @flock($fp, LOCK_UN);
            @fclose($fp);
        }

        self::maybePruneExpired($dir, $now);
        return true;
    }

    /**
     * Check without consuming whether a nonce is currently active (already consumed and unexpired).
     */
    public static function isConsumed(string $namespace, string $nonce, ?string $nonceDir = null): bool {
        if ($namespace === '' || $nonce === '') {
            return false;
        }

        $now    = self::now();
        $digest = self::digest($namespace, $nonce);
        $key    = 'webcareproscan_n_' . $digest;

        if (self::useExtObjectCache()) {
            $found = false;
            $val   = wp_cache_get($key, self::CACHE_GROUP, false, $found);
            if (!$found) {
                return false;
            }
            return !is_numeric($val) || (int) $val > $now;
        }

        if (self::useApcu()) {
            $ok  = false;
            $val = \apcu_fetch($key, $ok);
            if (!$ok) {
                return false;
            }
            return !is_numeric($val) || (int) $val > $now;
        }

        $exp = self::getStoredExpiry($namespace, $nonce, $nonceDir);
        return $exp !== null && $exp > $now;
    }

    /**
     * Read the stored expiration Unix timestamp for a nonce (returns null if absent).
     */
    public static function getStoredExpiry(string $namespace, string $nonce, ?string $nonceDir = null): ?int {
        if ($namespace === '' || $nonce === '') {
            return null;
        }

        $digest = self::digest($namespace, $nonce);
        $key    = 'webcareproscan_n_' . $digest;

        if (self::useExtObjectCache()) {
            $found = false;
            $val   = wp_cache_get($key, self::CACHE_GROUP, false, $found);
            return ($found && is_numeric($val)) ? (int) $val : null;
        }

        if (self::useApcu()) {
            $ok  = false;
            $val = \apcu_fetch($key, $ok);
            return ($ok && is_numeric($val)) ? (int) $val : null;
        }

        $dir  = self::resolveDir($nonceDir);
        $file = $dir . '/' . substr($digest, 0, 2) . '/' . $digest . '.use.php';
        if (!is_file($file)) {
            return null;
        }

        $fp = @fopen($file, 'rb');
        if ($fp === false) {
            return null;
        }

        try {
            if (!@flock($fp, LOCK_SH)) {
                return null;
            }
            $exp = self::readExpiryFromHandle($fp);
            return $exp > 0 ? $exp : null;
        } finally {
            @flock($fp, LOCK_UN);
            @fclose($fp);
        }
    }

    /**
     * Bounded sweep deleting expired Tier 3 .use.php files.
     */
    public static function pruneExpired(?int $now = null, int $limit = self::PRUNE_BATCH_LIMIT, ?string $nonceDir = null): int {
        $ts  = $now ?? self::now();
        $dir = self::resolveDir($nonceDir);
        if (!is_dir($dir)) {
            return 0;
        }

        $cap     = max(1, min(1000, $limit));
        $pruned  = 0;
        $subDirs = glob($dir . '/??', GLOB_ONLYDIR) ?: [];

        foreach ($subDirs as $subDir) {
            $files = glob($subDir . '/*.use.php') ?: [];
            foreach ($files as $file) {
                if ($pruned >= $cap) {
                    return $pruned;
                }
                if (!is_file($file)) {
                    continue;
                }
                $fp = @fopen($file, 'c+b');
                if ($fp === false) {
                    continue;
                }
                $shouldDelete = false;
                try {
                    if (@flock($fp, LOCK_EX | LOCK_NB)) {
                        $exp = self::readExpiryFromHandle($fp);
                        if ($exp <= $ts) {
                            $shouldDelete = true;
                        }
                        @flock($fp, LOCK_UN);
                    }
                } finally {
                    @fclose($fp);
                }

                if ($shouldDelete && @unlink($file)) {
                    $pruned++;
                }
            }
        }

        return $pruned;
    }

    /**
     * Reset the opportunistic file pruning throttle marker.
     */
    public static function resetPruneThrottle(?string $nonceDir = null): void {
        $dir    = self::resolveDir($nonceDir);
        $marker = $dir . '/.prune-ts.php';
        if (is_file($marker)) {
            @unlink($marker);
        }
    }

    private static function maybePruneExpired(string $dir, int $now): void {
        $marker = $dir . '/.prune-ts.php';
        $fp     = @fopen($marker, 'c+b');
        if ($fp === false) {
            return;
        }

        $shouldRun = false;
        try {
            if (!@flock($fp, LOCK_EX | LOCK_NB)) {
                return;
            }
            $nextAllowed = self::readExpiryFromHandle($fp);
            if ($nextAllowed <= $now) {
                @ftruncate($fp, 0);
                @rewind($fp);
                @fwrite($fp, GuardedRingBuffer::PHP_GUARD_HEADER . (string) ($now + self::PRUNE_INTERVAL_SEC));
                @fflush($fp);
                @chmod($marker, 0600);
                $shouldRun = true;
            }
        } finally {
            @flock($fp, LOCK_UN);
            @fclose($fp);
        }

        if ($shouldRun) {
            self::pruneExpired($now, self::PRUNE_BATCH_LIMIT, $dir);
        }
    }

    /**
     * @param resource $fp
     */
    private static function readExpiryFromHandle($fp): int {
        @rewind($fp);
        $raw = @fread($fp, GuardedRingBuffer::HEADER_LEN + 32);
        if (!is_string($raw) || strlen($raw) <= GuardedRingBuffer::HEADER_LEN) {
            return 0;
        }
        $body = trim(substr($raw, GuardedRingBuffer::HEADER_LEN));
        return ctype_digit($body) ? (int) $body : 0;
    }

    private static function digest(string $namespace, string $nonce): string {
        return substr(hash('sha256', $namespace . '|' . $nonce), 0, 40);
    }

    private static function resolveDir(?string $nonceDir): string {
        $dir = ($nonceDir !== null && $nonceDir !== '')
            ? rtrim(str_replace('\\', '/', $nonceDir), '/')
            : VaultLocator::getNoncesDir();
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
        }
        return $dir;
    }

    private static function useExtObjectCache(): bool {
        return !self::$forceFileTierForTesting
            && function_exists('wp_using_ext_object_cache')
            && wp_using_ext_object_cache()
            && function_exists('wp_cache_add')
            && function_exists('wp_cache_get');
    }

    private static function useApcu(): bool {
        return !self::$forceFileTierForTesting
            && function_exists('apcu_enabled')
            && \apcu_enabled()
            && function_exists('apcu_add')
            && function_exists('apcu_fetch');
    }

    private static function now(): int {
        return self::$testNowOverride ?? time();
    }
}

// phpcs:enable
