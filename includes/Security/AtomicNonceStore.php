<?php
declare(strict_types=1);

namespace WebCareProScanner\Security;

use WebCareProScanner\Vault\AtomicNonce;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Atomic Single-Use Nonce Store.
 *
 * Delegates 100% to the Zero-MySQL WebCareProScanner\Vault\AtomicNonce engine
 * (Tier 1 External Object Cache -> Tier 2 APCu -> Tier 3 sharded O_CREAT|O_EXCL
 * .use.php lock files). Zero wp_options SQL queries are executed.
 *
 * @package WebCareProScanner\Security
 * @author  Mir Alamin (WebCare Pro)
 */
final class AtomicNonceStore {

    public const int    MIN_TTL                = AtomicNonce::MIN_TTL;
    public const int    MAX_TTL                = AtomicNonce::MAX_TTL;
    public const int    PRUNE_BATCH_LIMIT      = 128;
    public const int    PRUNE_THROTTLE_SECONDS = 60;
    public const string PRUNE_THROTTLE_KEY     = 'webcareproscan_nonce_prune_last_run';

    /**
     * Atomically consume a nonce.
     *
     * @throws \InvalidArgumentException When $ttl <= 0.
     */
    public static function consume(string $namespace, string $nonce, int $ttl = 300): bool {
        return AtomicNonce::consume($namespace, $nonce, $ttl);
    }

    /**
     * Check non-destructively whether a nonce has already been consumed and is still active.
     */
    public static function is_consumed(string $namespace, string $nonce): bool {
        if ($nonce === '') {
            return true;
        }
        return AtomicNonce::isConsumed($namespace, $nonce);
    }

    /**
     * Reset opportunistic pruning throttle state (used for deterministic test isolation).
     */
    public static function reset_prune_throttle(): void {
        AtomicNonce::resetPruneThrottle();
    }

    /**
     * Execute bounded cleanup of expired Tier 3 vault nonce lock files.
     */
    public static function prune_expired_db_nonces(
        int $now,
        string $exclude_key = '',
        int $limit = self::PRUNE_BATCH_LIMIT
    ): int {
        return AtomicNonce::pruneExpired($now, $limit);
    }
}
