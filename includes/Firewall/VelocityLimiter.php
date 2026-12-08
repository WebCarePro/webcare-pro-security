<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall;

use WebCareProScanner\Vault\FastStateStore;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * VelocityLimiter
 *
 * Clean-slate Firewall domain multi-identity sliding-window rate limiter
 * backed by Vault\FastStateStore (zero MySQL writes).
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class VelocityLimiter {

    /**
     * Increment and check a bounded rate-limit window for a scope + identity pair.
     *
     * @return array{allowed: bool, count: int, limit: int, remaining: int, reset_at: int, retry_after: int}
     */
    public static function checkWindow(
        string $scope,
        string $identity,
        int $limit,
        int $windowSeconds
    ): array {
        $safeLimit  = max(1, $limit);
        $safeWindow = max(1, $windowSeconds);
        $state      = FastStateStore::increment('vel_' . sanitize_key($scope), $identity, $safeWindow, 1);
        $count      = (int) ($state['count'] ?? 1);
        $resetAt    = (int) ($state['reset_at'] ?? (time() + $safeWindow));
        $ttl        = max(1, (int) ($state['ttl'] ?? max(1, $resetAt - time())));

        return [
            'allowed'     => $count <= $safeLimit,
            'count'       => $count,
            'limit'       => $safeLimit,
            'remaining'   => max(0, $safeLimit - $count),
            'reset_at'    => $resetAt,
            'retry_after' => $count > $safeLimit ? $ttl : 0,
        ];
    }

    public static function resetWindow(string $scope, string $identity): bool {
        return FastStateStore::delete('vel_' . sanitize_key($scope), $identity);
    }
}
