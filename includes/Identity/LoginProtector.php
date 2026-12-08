<?php
declare(strict_types=1);

namespace WebCareProScanner\Identity;

use WebCareProScanner\Auth\LoginHardening;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * LoginProtector
 *
 * Clean-slate Identity facade unifying brute-force lockouts, distributed
 * password-spray PoW correlation, and IP lockout administration.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class LoginProtector {

    public static function register(): void {
        LoginHardening::init();
    }

    /**
     * Retrieve currently locked IPs and remaining TTLs.
     *
     * @return array<string, mixed>
     */
    public static function getLockedIps(): array {
        return LoginHardening::get_locked_ips();
    }

    /**
     * Manually unlock an IP address from login brute-force lockout.
     */
    public static function unlockIp(string $ip): bool {
        return LoginHardening::unlock_ip($ip);
    }

    /**
     * Clear all active login IP lockouts.
     */
    public static function clearAllLockouts(): bool {
        return LoginHardening::clear_all_lockouts();
    }

    /**
     * Return login protection counters and active lockout telemetry.
     *
     * @return array<string, mixed>
     */
    public static function getStats(): array {
        return LoginHardening::get_stats();
    }

    /**
     * Determine whether a distributed password-spray PoW challenge is required for a username+IP pair.
     *
     * @return array<string, mixed>
     */
    public static function isSprayPowRequired(string $username, string $ip): array {
        return LoginHardening::is_spray_pow_required_for($username, $ip);
    }
}
