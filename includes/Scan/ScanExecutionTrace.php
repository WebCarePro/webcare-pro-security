<?php
declare(strict_types=1);

namespace WebCareProScanner\Scan;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * ScanExecutionTrace
 *
 * Lightweight ring-buffered per-scan flight recorder capturing lifecycle,
 * browser handoff, background loopback, lock-contention, shutdown recovery,
 * and abort events so prematurely halted scans explain their root cause.
 */
final class ScanExecutionTrace {

    public const TRANSIENT_PREFIX = 'webcareproscan_scan_trace_';
    public const MAX_EVENTS = 25;

    /**
     * Append a diagnostic event to the scan's bounded flight-recorder trace.
     *
     * @param int                  $scan_id Target scan ID.
     * @param string               $event   Machine event slug (e.g. 'loopback_dispatched').
     * @param string               $detail  Short human-readable description.
     * @param array<string, mixed> $meta    Optional scalar telemetry fields (no raw IPs or secret tokens).
     */
    public static function log(int $scan_id, string $event, string $detail = '', array $meta = []): void {
        if ($scan_id <= 0) {
            return;
        }

        $key       = self::TRANSIENT_PREFIX . $scan_id;
        $event_key = sanitize_key($event) ?: 'event';
        if ($event_key === 'scan_started') {
            $events = [];
        } else {
            $events = get_transient($key);
            if (!is_array($events)) {
                $events = [];
            }
        }

        $clean_meta = [];
        foreach ($meta as $mk => $mv) {
            $sk = sanitize_key((string) $mk);
            if ($sk === '') {
                continue;
            }
            if (is_scalar($mv) || $mv === null) {
                $clean_meta[$sk] = is_string($mv) ? substr($mv, 0, 180) : $mv;
            }
        }

        $events[] = [
            'ts'     => gmdate('H:i:s') . ' UTC',
            'unix'   => round(microtime(true), 2),
            'event'  => sanitize_key($event) ?: 'event',
            'detail' => substr(trim($detail), 0, 260),
            'sapi'   => (string) (php_sapi_name() ?: 'unknown'),
            'mem_mb' => round(memory_get_usage(true) / 1048576, 1),
            'meta'   => $clean_meta,
        ];

        if (count($events) > self::MAX_EVENTS) {
            $events = array_slice($events, -self::MAX_EVENTS);
        }

        $ttl = defined('DAY_IN_SECONDS') ? DAY_IN_SECONDS : 86400;
        set_transient($key, $events, $ttl);
    }

    /**
     * Retrieve recorded execution events for a scan.
     *
     * @param int $scan_id
     * @return array<int, array<string, mixed>>
     */
    public static function get(int $scan_id): array {
        if ($scan_id <= 0) {
            return [];
        }
        $events = get_transient(self::TRANSIENT_PREFIX . $scan_id);
        return is_array($events) ? array_values($events) : [];
    }

    /**
     * Delete recorded trace transient for a scan.
     *
     * @param int $scan_id
     */
    public static function delete(int $scan_id): void {
        if ($scan_id > 0) {
            delete_transient(self::TRANSIENT_PREFIX . $scan_id);
        }
    }

    /**
     * Capture safe non-PII/non-IP actor & request context for abort/interruption forensics.
     *
     * @param string $source Logical caller source (e.g. 'rest_abort_endpoint', 'wp_cron', 'cli').
     * @return array<string, mixed>
     */
    public static function capture_actor_context(string $source = 'rest_api'): array {
        $user_id = function_exists('get_current_user_id') ? (int) get_current_user_id() : 0;
        $user_login = '';
        if ($user_id > 0 && function_exists('wp_get_current_user')) {
            $user_obj = wp_get_current_user();
            if ($user_obj && !empty($user_obj->user_login)) {
                $user_login = (string) $user_obj->user_login;
            }
        }

        $req_method = isset($_SERVER['REQUEST_METHOD'])
            ? strtoupper(sanitize_text_field(wp_unslash((string) $_SERVER['REQUEST_METHOD'])))
            : (defined('WP_CLI') && WP_CLI ? 'CLI' : 'INTERNAL');
        $req_uri = isset($_SERVER['REQUEST_URI'])
            ? sanitize_text_field(wp_unslash((string) $_SERVER['REQUEST_URI']))
            : '';
        if ($req_uri !== '') {
            // Strip query string parameters so nonces (_wpnonce), tokens, or secrets in URLs never persist into traces.
            $q_pos = strpos($req_uri, '?');
            if ($q_pos !== false) {
                $req_uri = substr($req_uri, 0, $q_pos);
            }
            if (strlen($req_uri) > 160) {
                $req_uri = substr($req_uri, 0, 160);
            }
        }

        $ua = isset($_SERVER['HTTP_USER_AGENT'])
            ? sanitize_text_field(wp_unslash((string) $_SERVER['HTTP_USER_AGENT']))
            : '';
        if ($ua !== '' && strlen($ua) > 120) {
            $ua = substr($ua, 0, 120);
        }

        return [
            'source'         => sanitize_key($source) ?: 'unknown',
            'user_id'        => $user_id,
            'user_login'     => $user_login !== '' ? $user_login : ($user_id > 0 ? "user #{$user_id}" : 'system/cron'),
            'request_method' => $req_method,
            'request_uri'    => $req_uri,
            'user_agent'     => $ua,
            'sapi'           => (string) (php_sapi_name() ?: 'unknown'),
        ];
    }
}
