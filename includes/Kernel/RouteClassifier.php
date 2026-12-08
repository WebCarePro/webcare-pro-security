<?php
declare(strict_types=1);

namespace WebCareProScanner\Kernel;

use WebCareProScanner\Contracts\RouteClass;
use WebCareProScanner\Core\RouteClassifier as CoreRouteClassifier;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * RouteClassifier
 *
 * Clean-slate Kernel domain route classifier mapping HTTP requests to typed
 * RouteClass buckets without touching the database, plus CLI/Cron/Heartbeat helpers.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class RouteClassifier {

    /**
     * Classify an incoming request into a deterministic RouteClass.
     *
     * @param array<string, mixed>|null $server Optional $_SERVER override.
     */
    public static function classify(?array $server = null): RouteClass {
        return CoreRouteClassifier::classify($server ?? $_SERVER);
    }

    public static function isCli(): bool {
        return PHP_SAPI === 'cli' || (defined('WP_CLI') && WP_CLI);
    }

    public static function isCron(): bool {
        return (defined('DOING_CRON') && DOING_CRON)
            || (function_exists('wp_doing_cron') && wp_doing_cron());
    }

    /**
     * Determine whether the current request is a legitimate WordPress / Elementor
     * Heartbeat AJAX pulse (`admin-ajax.php` with action=heartbeat and zero GET/POST
     * action-smuggling conflict).
     *
     * @param array<string, mixed>|null $server
     * @param array<string, mixed>|null $get
     * @param array<string, mixed>|null $post
     */
    public static function isHeartbeatRequest(
        ?array $server = null,
        ?array $get = null,
        ?array $post = null
    ): bool {
        $srv = $server ?? $_SERVER;
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only route classification for WordPress Heartbeat exemption.
        $g = $get ?? $_GET;
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Read-only route classification for WordPress Heartbeat exemption.
        $p = $post ?? $_POST;

        $uriRaw = isset($srv['REQUEST_URI']) && is_string($srv['REQUEST_URI']) ? $srv['REQUEST_URI'] : '';
        $path   = strtolower((string) (wp_parse_url($uriRaw, PHP_URL_PATH) ?: $uriRaw));
        $isAjax = (function_exists('wp_doing_ajax') && wp_doing_ajax())
            || str_contains($path, 'admin-ajax.php');

        if (!$isAjax) {
            return false;
        }

        $hasGet  = array_key_exists('action', $g);
        $hasPost = array_key_exists('action', $p);

        $getAct  = null;
        $postAct = null;

        if ($hasGet) {
            if (!is_scalar($g['action'])) {
                return false;
            }
            $getAct = strtolower(trim(sanitize_key(wp_unslash((string) $g['action']))));
        }

        if ($hasPost) {
            if (!is_scalar($p['action'])) {
                return false;
            }
            $postAct = strtolower(trim(sanitize_key(wp_unslash((string) $p['action']))));
        }

        // Reject conflicting GET vs POST action smuggling
        if ($getAct !== null && $postAct !== null && $getAct !== $postAct) {
            return false;
        }

        $resolved = $postAct ?? $getAct ?? '';
        if ($resolved === '') {
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only route classification fallback.
            if (isset($_REQUEST['action']) && is_scalar($_REQUEST['action'])) {
                // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only route classification fallback.
                $resolved = strtolower(trim(sanitize_key(wp_unslash((string) $_REQUEST['action']))));
            }
        }

        return $resolved === 'heartbeat';
    }
}
