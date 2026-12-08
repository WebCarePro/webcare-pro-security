<?php
declare(strict_types=1);

namespace WebCareProScanner\Identity;

use WebCareProScanner\Auth\SessionSentinel;
use WebCareProScanner\Vault\GuardedRingBuffer;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * SessionGuard
 *
 * Clean-slate Identity facade enforcing privileged-only session forensics
 * (never incurring write amplification for Subscriber/Customer traffic) and
 * recording privileged session telemetry into the guarded `activity` ring buffer.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class SessionGuard {

    public const string RING_STREAM = 'activity';

    /**
     * Capabilities considered privileged for session device forensics recording.
     *
     * @var list<string>
     */
    public const array PRIVILEGED_CAPABILITIES = [
        'manage_options',
        'manage_woocommerce',
        'edit_posts',
    ];

    public static function register(): void {
        SessionSentinel::init();
    }

    /**
     * Check whether a user ID holds privileged capabilities eligible for device forensics.
     */
    public static function isPrivilegedUser(int $userId): bool {
        if ($userId <= 0 || !function_exists('user_can')) {
            return false;
        }
        foreach (self::PRIVILEGED_CAPABILITIES as $cap) {
            if (user_can($userId, $cap)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Record a privileged session event into the zero-MySQL guarded activity ring buffer.
     * Silently skips non-privileged roles (e.g. Subscriber / WooCommerce Customer).
     *
     * @param array<string, mixed> $context
     */
    public static function recordPrivilegedEvent(int $userId, string $eventType, array $context = []): bool {
        if (!self::isPrivilegedUser($userId)) {
            return false;
        }
        $payload = [
            'ts'         => time(),
            'user_id'    => $userId,
            'event_type' => sanitize_key($eventType),
            'ip_hash'    => isset($context['ip']) ? substr(hash('sha256', (string) $context['ip']), 0, 16) : '',
            'ua_hash'    => isset($context['ua']) ? substr(hash('sha256', (string) $context['ua']), 0, 16) : '',
        ];
        return GuardedRingBuffer::append(self::RING_STREAM, $payload);
    }

    /**
     * Retrieve active tracked sessions from SessionSentinel.
     *
     * @return array<int|string, mixed>
     */
    public static function getActiveSessions(): array {
        return SessionSentinel::get_active_sessions();
    }
}
