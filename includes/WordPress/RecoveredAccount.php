<?php
declare(strict_types=1);

namespace WebCareProScanner\WordPress;

if (!defined('ABSPATH')) {
    exit;
}

/** A recreated account has no usable password until WordPress saves a replacement. */
final class RecoveredAccount {
    public const string RESET = 'webcareproscan_recovery_reset_required';

    public static function pending(int $id): bool {
        return $id > 0 && get_user_meta($id, self::RESET, true) === '1';
    }

    public static function authenticate(mixed $result): mixed {
        if ($result instanceof \WP_User && self::pending((int) $result->ID)) {
            return new \WP_Error('webcareproscan_reset_required', __('Reset your password through WordPress before signing in to this restored account.', 'webcare-pro-security'));
        }
        return $result;
    }

    public static function cookies(bool $send, int $expires, int $expiration, int $id): bool {
        return $send && !self::pending($id);
    }

    public static function applications(bool $allowed, \WP_User $user): bool {
        return $allowed && !self::pending((int) $user->ID);
    }

    /** wp_set_password passes the password first. Only the account and before/after records are consulted. */
    public static function password_saved(#[\SensitiveParameter] mixed $unused, int $id, mixed $old): void {
        if (!($old instanceof \WP_User) || (int) $old->ID !== $id || !self::pending($id)) {
            return;
        }
        clean_user_cache($id);
        $fresh = get_userdata($id);
        if ($fresh && $fresh->user_login === $old->user_login && $fresh->user_registered === $old->user_registered
            && $fresh->user_pass !== '' && $fresh->user_pass !== $old->user_pass) {
            delete_user_meta($id, self::RESET, '1');
        }
    }
}
