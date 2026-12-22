<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall;

use WebCareProScanner\Security\SecretVault;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * A bounded, private list of administrator exemptions for the optional host launcher.
 * Only WordPress can issue one. Neither login cookies nor reusable session tokens are stored.
 */
final class PreloadAdminGrants {
    private const int MAX_GRANTS = 128;
    private const int MAX_BYTES = 32768;
    private const int LIFETIME = 900;

    private static function has_grants(): bool {
        $file = MicroWafCompiler::get_compiled_file_path() . '.grants';
        return is_file($file) && !is_link($file);
    }

    private static function keypair(): string {
        $seed = hash_hmac('sha256', 'preload-grants-v1|' . MicroWafCompiler::get_compiled_file_path(), SecretVault::get_key(), true);
        $pair = sodium_crypto_sign_seed_keypair($seed);
        sodium_memzero($seed);
        return $pair;
    }

    public static function public_key(): string {
        $pair = self::keypair();
        $public = sodium_crypto_sign_publickey($pair);
        sodium_memzero($pair);
        return bin2hex($public);
    }

    private static function tag(string $value): string {
        return hash_hmac('sha256', $value, MicroWafCompiler::get_preload_auth_key());
    }

    public static function refresh(): void {
        if (!defined('LOGGED_IN_COOKIE') || !isset($_COOKIE[LOGGED_IN_COOKIE]) || !is_string($_COOKIE[LOGGED_IN_COOKIE])
            || (defined('WEBCAREPRO_PRELOAD_ADMIN_UNTIL') && WEBCAREPRO_PRELOAD_ADMIN_UNTIL > time() + 300)
            || !is_user_logged_in() || !current_user_can('manage_options')) {
            return;
        }
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- WordPress must verify the exact signed cookie.
        self::issue(wp_unslash($_COOKIE[LOGGED_IN_COOKIE]), 0, 0, get_current_user_id());
    }

    public static function issue(#[\SensitiveParameter] string $cookie, int $expire, int $expiration, int $uid): void {
        if ($uid < 1 || $cookie === '' || strlen($cookie) > 4096 || !MicroWafCompiler::is_directive_installed()
            || !user_can($uid, 'manage_options')) {
            return;
        }
        $ip = MicroWafCompiler::verified_visitor();
        $parts = wp_parse_auth_cookie($cookie, 'logged_in');
        if ($ip === '' || !$parts || empty($parts['token']) || wp_validate_auth_cookie($cookie, 'logged_in') !== $uid) {
            return;
        }
        // External session managers may not emit session_tokens updates. Never cache their authority.
        $verifier = hash('sha256', $parts['token']);
        $sessions = get_user_meta($uid, 'session_tokens', true);
        $until = min(time() + self::LIFETIME, (int) $parts['expiration'], (int) ($sessions[$verifier]['expiration'] ?? 0));
        if ($until <= time()) {
            return;
        }
        $binding = self::tag('cookie|' . $ip . '|' . $cookie);
        $user = self::tag('user|' . $uid);
        $session = self::tag('session|' . $verifier);
        self::edit(static function (array $rows) use ($binding, $user, $session, $until): array {
            foreach ($rows as $id => $row) {
                if ($row[1] === $session) {
                    unset($rows[$id]);
                }
            }
            if (count($rows) < self::MAX_GRANTS) {
                $rows[$binding] = [$user, $session, $until];
            }
            return $rows;
        }, true);
    }

    public static function logout(): void {
        if (!self::has_grants()) {
            return;
        }
        $token = wp_get_session_token();
        if ($token !== '') {
            $session = self::tag('session|' . hash('sha256', $token));
            self::edit(static fn(array $rows): array => array_filter($rows, static fn(array $r): bool => $r[1] !== $session));
        }
    }

    public static function password_changed(#[\SensitiveParameter] mixed $password, int $uid): void {
        self::revoke_user($uid);
    }

    public static function revoke_user(int $uid): void {
        if (!self::has_grants()) {
            return;
        }
        $user = self::tag('user|' . $uid);
        self::edit(static fn(array $rows): array => array_filter($rows, static fn(array $r): bool => $r[0] !== $user));
    }

    public static function deleted_metadata(mixed $ids, int $uid, string $key): void {
        self::metadata($ids, $uid, $key, []);
    }

    public static function metadata(mixed $ids, int $uid, string $key, mixed $value): void {
        global $wpdb;
        if ($key === ($wpdb->prefix ?? '') . 'capabilities') {
            self::revoke_user($uid);
        } elseif ($key === 'session_tokens' && self::has_grants()) {
            if ($uid === 0) {
                self::discard();
                return;
            }
            $user = self::tag('user|' . $uid);
            $live = [];
            if (is_array($value) && count($value) <= 512) {
                $secret = MicroWafCompiler::get_preload_auth_key();
                foreach ($value as $verifier => $session) {
                    $live[hash_hmac('sha256', 'session|' . $verifier, $secret)] = (int) ($session['expiration'] ?? 0);
                }
            }
            self::edit(static fn(array $rows): array => array_filter($rows,
                static fn(array $r): bool => $r[0] !== $user || ($live[$r[1]] ?? 0) >= $r[2]));
        }
    }

    public static function discard(): void {
        self::edit(static fn(array $rows): array => [], false, true);
    }

    /** @param resource $stream Verify ownership even before a timeout invalidates the registry. */
    private static function read_rows($stream, bool $created): ?array {
        $stat = fstat($stream);
        if (!$stat || ($stat['mode'] & 0170777) !== 0100600 || $stat['nlink'] !== 1 || $stat['size'] > self::MAX_BYTES) {
            return null;
        }
        if ($created && $stat['size'] === 0) {
            return [];
        }
        $bytes = stream_get_contents($stream, self::MAX_BYTES);
        if (!is_string($bytes) || strlen($bytes) <= 64 || strlen($bytes) !== $stat['size']
            || !sodium_crypto_sign_verify_detached(substr($bytes, 0, 64), substr($bytes, 64), hex2bin(self::public_key()))) {
            return null;
        }
        $rows = json_decode(substr($bytes, 64), true, 4);
        return is_array($rows) ? $rows : null;
    }

    /** Exclusive updates serialize grants and revocations. Unsigned, partial or busy reads grant nothing. */
    private static function edit(callable $change, bool $issue = false, bool $discard = false): void {
        $file = MicroWafCompiler::get_compiled_file_path() . '.grants';
        clearstatcache(true, $file);
        $exists = is_file($file);
        if ((!$exists && !$issue) || !MicroWafCompiler::is_storage_outside_docroot(dirname($file))
            || realpath(dirname($file)) !== dirname($file) || is_link($file)) {
            return;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Need a private, lockable file with exclusive creation.
        $stream = @fopen($file, $exists ? 'r+b' : 'x+b');
        if (!$stream) {
            return;
        }
        try {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Restrict before writing any records.
            if (!$exists && !chmod($file, 0600)) {
                return;
            }
            $deadline = hrtime(true) + 25_000_000;
            while (!flock($stream, LOCK_EX | LOCK_NB)) {
                if (hrtime(true) >= $deadline) {
                    if (!$issue && self::read_rows($stream, false) !== null) {
                        // A stuck writer must not keep serving revoked exemptions after unlocking.
                        wp_delete_file($file);
                    }
                    return;
                }
                usleep(1000);
            }
            $before = self::read_rows($stream, !$exists);
            if ($before === null) {
                return;
            }
            if ($discard) {
                wp_delete_file($file);
                return;
            }
            $rows = $change(array_filter($before, static fn(array $r): bool => $r[2] > time()));
            if ($rows === $before) {
                return;
            }
            $json = wp_json_encode($rows);
            if (!is_string($json) || strlen($json) + 64 > self::MAX_BYTES) {
                return;
            }
            $pair = self::keypair();
            $secret = sodium_crypto_sign_secretkey($pair);
            sodium_memzero($pair);
            $bytes = sodium_crypto_sign_detached($json, $secret) . $json;
            sodium_memzero($secret);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Lock covers truncation and durable write.
            if (!rewind($stream) || !ftruncate($stream, 0) || fwrite($stream, $bytes) !== strlen($bytes) || !fflush($stream) || !fsync($stream)) {
                wp_delete_file($file);
            }
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Release the advisory lock and stream together.
            fclose($stream);
        }
    }
}
