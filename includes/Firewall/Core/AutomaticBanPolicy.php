<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall\Core;

use WebCareProScanner\Core\CompiledStackManifest;
use WebCareProScanner\Firewall\AdaptiveRateLimiter;

if (!defined('ABSPATH')) {
    exit;
}

final class AutomaticBanPolicy {
    private const string STRIKE_BUCKET = 'confirmed_request_strikes';
    private const int STRIKE_WINDOW = 900;
    private const int STRIKE_THRESHOLD = 3;
    public const int MAX_BAN_SECONDS = 3600;

    public static function uses_scoped_enforcement(): bool {
        $ecosystems = CompiledStackManifest::load_for_request()['ecosystems'] ?? null;
        return !is_array($ecosystems) || !empty($ecosystems['commerce']) || !empty($ecosystems['lms']);
    }

    public static function is_customer_site(): bool {
        $ecosystems = CompiledStackManifest::load_for_request()['ecosystems'] ?? [];
        return !empty($ecosystems['commerce']) || !empty($ecosystems['lms']);
    }

    public static function admit(string $ip, string $current_ip, bool $confirmed): bool {
        if (
            !$confirmed
            || $ip !== $current_ip
            || !filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE)
            || self::uses_scoped_enforcement()
            || ClientIpResolver::is_unverified_cloudflare_peer($ip)
            || CommerceSessionGuard::is_exempt_from_operational_ban()
        ) {
            return false;
        }

        return self::record_confirmed_request($ip);
    }

    private static function record_confirmed_request(string $ip): bool {
        // PHP assigns this timestamp before the request reaches plugin hooks. The PID
        // distinguishes simultaneous requests on workers with identical timestamps.
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- PHP supplies this float before parsing request headers. A strict type check follows.
        $started = $_SERVER['REQUEST_TIME_FLOAT'] ?? null;
        if (!is_float($started) || $started <= 0) {
            return false;
        }
        $request_hash = hash('sha256', sprintf('%d:%.6F', getmypid(), $started));
        $result = AdaptiveRateLimiter::record_sliding_member_atomic(
            self::STRIKE_BUCKET,
            $ip,
            $request_hash,
            self::STRIKE_WINDOW,
            self::STRIKE_THRESHOLD
        );

        return ($result['members_count'] ?? 0) >= self::STRIKE_THRESHOLD
            && empty($result['already_logged'])
            && AdaptiveRateLimiter::mark_sliding_bucket_logged_atomic(self::STRIKE_BUCKET, $ip, self::STRIKE_WINDOW);
    }
}
