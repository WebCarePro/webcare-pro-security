<?php
declare(strict_types=1);

namespace WebCareProScanner\Identity;

use WebCareProScanner\Auth\TwoFactorAuth;
use WebCareProScanner\Vault\AtomicNonce;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * TotpProvider
 *
 * Clean-slate Identity facade for RFC 6238 TOTP generation, verification,
 * single-use AtomicNonce replay suppression, and administrator compliance checks.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class TotpProvider {

    public const string REPLAY_NAMESPACE = 'totp_replay';
    public const int REPLAY_TTL_SECONDS  = 90;

    public static function register(): void {
        TwoFactorAuth::init();
    }

    public static function generateSecret(int $length = 16): string {
        return TwoFactorAuth::generate_secret($length);
    }

    public static function calculateCode(string $secret, ?int $timestamp = null, string $algo = 'sha1', int $digits = 6): string {
        return TwoFactorAuth::calculate_code($secret, $timestamp, $algo, $digits);
    }

    /**
     * Verify a TOTP code and enforce single-use replay protection via AtomicNonce.
     */
    public static function verifyOnce(int $userId, string $secret, string $code, int $window = 1, string $algo = 'sha1', int $digits = 6): bool {
        $normalized = preg_replace('/\D+/', '', $code) ?? '';
        if ($normalized === '' || $secret === '') {
            return false;
        }
        $now = time();
        $matchedStep = null;
        for ($i = -$window; $i <= $window; $i++) {
            $step = (int) floor(($now + ($i * 30)) / 30);
            $expected = TwoFactorAuth::calculate_code($secret, $step * 30, $algo, $digits);
            if (hash_equals($expected, $normalized)) {
                $matchedStep = $step;
                break;
            }
        }
        if ($matchedStep === null) {
            return false;
        }
        // Key replay nonce strictly on the matched TOTP timestep so codes cannot replay across step boundaries.
        $nonce = hash('sha256', $userId . '|' . $matchedStep);
        return AtomicNonce::consume(self::REPLAY_NAMESPACE, $nonce, self::REPLAY_TTL_SECONDS);
    }

    /**
     * Delegate full user TOTP verification (including backup codes & lockouts) to TwoFactorAuth.
     *
     * @return array<string, mixed>
     */
    public static function verifyUserAttempt(int $userId, string $code): array {
        return TwoFactorAuth::verify_totp_attempt($userId, $code);
    }

    /**
     * Return 2FA compliance status for a WordPress user.
     *
     * @return array<string, mixed>
     */
    public static function getComplianceStatus(int $userId): array {
        return TwoFactorAuth::get_user_compliance_status($userId);
    }
}
