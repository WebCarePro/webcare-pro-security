<?php
declare(strict_types=1);

namespace WebCareProScanner\Identity;

use WebCareProScanner\Auth\WebAuthnManager;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * PasskeyWebAuthn
 *
 * Clean-slate Identity facade wrapping W3C WebAuthn Level 2/3 passkey
 * registration, counter-monotonicity enforcement (synced passkey 0-counter safe),
 * and relying-party origin normalization.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class PasskeyWebAuthn {

    public static function register(): void {
        WebAuthnManager::init();
    }

    public static function getRelyingPartyId(): string {
        return WebAuthnManager::get_rp_id();
    }

    public static function normalizeOrigin(string $url): string {
        return WebAuthnManager::normalize_origin($url);
    }

    public static function credentialIdsMatch(string $id1, string $id2): bool {
        return WebAuthnManager::credential_ids_match($id1, $id2);
    }

    /**
     * Validate W3C WebAuthn Level 2/3 signature counter rules:
     * - Synced passkeys may legitimately emit `0` (allow without incrementing).
     * - When both stored and incoming counters are non-zero, incoming counter must strictly exceed stored counter.
     */
    public static function validateSignCounter(int $storedCounter, int $incomingCounter): bool {
        if ($storedCounter === 0 || $incomingCounter === 0) {
            return true;
        }
        return $incomingCounter > $storedCounter;
    }
}
