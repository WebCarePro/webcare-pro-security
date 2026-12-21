<?php
declare(strict_types=1);

namespace WebCareProScanner\Scan;

use WebCareProScanner\Api\Controllers\ScanController;
use WebCareProScanner\Firewall\Core\FastLocalStore;
use WebCareProScanner\System\Cron\CronControlCenter;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * ScanBackgroundWorker
 *
 * Autonomous background continuation worker for the WebCare Pro Security Scanner.
 * Automatically executes chunked file batches in server-side WP-Cron ticks when the
 * admin navigates away or closes their browser tab.
 *
 * Features:
 * - Zero Memory Accumulation: Runs each batch with an independent, strictly bounded memory footprint.
 * - Dynamic Resource Guard: Micro-yields before hitting FastCGI / PHP timeout boundaries.
 * - Auto-Healing Heartbeat: Refreshes ScanLock cryptographic lease so scans are never marked interrupted.
 * - Live UI Re-attachment: Seamlessly yields execution when the browser tab returns and resumes polling.
 *
 * Author: Mir Alamin (WebCare Pro)
 * Senior Linux SysAdmin & WordPress Security Engineer
 *
 * @package WebCareProScanner\Scan
 */
final class ScanBackgroundWorker {

    public const CRON_HOOK = 'webcareproscan_scan_step_worker';
    public const AJAX_ACTION = 'webcare_scan_bg_tick';

    /**
     * Minimum idle seconds since the last browser batch before the background cron worker takes over.
     */
    public const BROWSER_IDLE_THRESHOLD_SECONDS = 8.0;

    /**
     * Maximum execution window per background cron tick (in seconds) to stay safely under FastCGI/PHP limits.
     */
    public const MAX_CRON_SLICE_SECONDS = 8.0;

    /**
     * Maximum cumulative execution window (in seconds) when running detached inline fallback slices
     * inside an already-flushed PHP worker (e.g. Strict Local Mode or loopback-blocked hosts).
     */
    public const MAX_DETACHED_INLINE_SECONDS = 6.0;

    /**
     * Cooldown window (in seconds) between self-healing continuation dispatches during status polls.
     */
    public const SELF_HEAL_COOLDOWN_SECONDS = 10;

    /**
     * Read a transient directly from underlying storage after clearing stale in-process
     * WordPress object-cache entries during multi-slice loops or after sleep().
     */
    public static function get_fresh_transient(string $name): mixed {
        if (wp_using_ext_object_cache()) {
            // The cache entry is the stored transient. Refresh without deleting shared worker state.
            return wp_cache_get($name, 'transient', true);
        }

        if (function_exists('wp_cache_delete')) {
            wp_cache_delete('_transient_' . $name, 'options');
            wp_cache_delete('_transient_timeout_' . $name, 'options');
            if (function_exists('wp_cache_get') && function_exists('wp_cache_set')) {
                $notoptions = wp_cache_get('notoptions', 'options');
                if (is_array($notoptions)) {
                    $changed = false;
                    foreach (['_transient_' . $name, '_transient_timeout_' . $name] as $opt_key) {
                        if (isset($notoptions[$opt_key])) {
                            unset($notoptions[$opt_key]);
                            $changed = true;
                        }
                    }
                    if ($changed) {
                        wp_cache_set('notoptions', $notoptions, 'options');
                    }
                }
            }
        }

        return get_transient($name);
    }

    /** A recent heartbeat and a scheduled event are different observations. Neither proves completion. */
    public static function continuation_status(int $scan_id): string {
        $heartbeat = get_transient("webcareproscan_bg_worker_active_{$scan_id}");
        $ts = is_array($heartbeat) ? ($heartbeat['ts'] ?? null) : null;
        $age = is_numeric($ts) ? microtime(true) - (float) $ts : null;
        if ($age !== null && $age >= 0 && $age < 25) {
            return 'recent_worker';
        }
        $next = wp_next_scheduled(self::CRON_HOOK);
        if ($next === false) {
            return 'unscheduled';
        }
        if ($next > time()) {
            return 'scheduled';
        }
        $lock = get_transient('doing_cron');
        $age = is_numeric($lock) ? microtime(true) - (float) $lock : null;
        $timeout = defined('WP_CRON_LOCK_TIMEOUT') ? (int) WP_CRON_LOCK_TIMEOUT : 60;
        return $age !== null && $age >= 0 && $age < $timeout ? 'cron_busy' : 'due';
    }

    /**
     * Check whether an active background worker heartbeat transient exists for $scan_id.
     */
    private static function is_background_worker_active(int $scan_id, ?string $exclude_token = null): bool {
        $rec = self::get_fresh_transient("webcareproscan_bg_worker_active_{$scan_id}");
        if (!is_array($rec)) {
            return false;
        }
        $ts = (float) ($rec['ts'] ?? 0.0);
        if ($ts <= 0.0 || (microtime(true) - $ts) >= 25.0) {
            return false;
        }
        if ($exclude_token !== null && hash_equals((string) ($rec['token'] ?? ''), $exclude_token)) {
            return false;
        }
        return true;
    }

    /**
     * Check whether ScanLock's per-batch lock is currently actively held by $scan_id.
     */
    private static function is_batch_lock_actively_held(int $scan_id): bool {
        $holder = ScanLock::get_batch_lock_holder();
        if (!is_array($holder) || (int) ($holder['scan_id'] ?? 0) !== $scan_id) {
            return false;
        }
        $age = $holder['age_seconds'] ?? null;
        $ttl = (int) ($holder['ttl_seconds'] ?? ScanLock::BATCH_LOCK_TTL_SECONDS);
        return is_int($age) && $age < $ttl;
    }

    public static function recover_missing_step(): void {
        $id = ScanLock::get_locked_scan_id();
        if (!$id || wp_next_scheduled(self::CRON_HOOK) || !CronControlCenter::is_task_enabled(self::CRON_HOOK)
            || !ScanWorkspace::canWriteAsOwner() || self::is_background_worker_active($id)
            || self::get_fresh_transient("webcareproscan_scan_cancelled_{$id}")) {
            return;
        }
        // Keep the next wake-up in place before entering the ordinary monitored worker.
        self::schedule_continuation(10);
        if (ScanLock::get_locked_scan_id() === $id && wp_next_scheduled(self::CRON_HOOK)) {
            ScanExecutionTrace::log($id, 'continuation_recovered', 'Restored the missing scheduled scan step.');
            CronControlCenter::invoke_task_handler(self::CRON_HOOK, 'wp_cron');
        }
    }

    /**
     * Register WP-Cron action handlers and AJAX loopback handler for scan background continuation.
     */
    public static function register(): void {
        // A single event can disappear if PHP stops after cron dequeues it. Use the existing
        // minute maintenance tick to re-arm a missing event without polling visitor requests.
        add_action(\WebCareProScanner\System\Scheduler::VAULT_COMPACT_HOOK, [self::class, 'recover_missing_step'], 5);
        if (class_exists(CronControlCenter::class)) {
            add_action(self::CRON_HOOK, static function (): void {
                CronControlCenter::invoke_task_handler(self::CRON_HOOK, 'wp_cron');
            });
        } else {
            add_action(self::CRON_HOOK, static function (): void {
                self::run_background_step();
            });
        }

        // Loopback AJAX handler for autonomous zero-traffic background continuation
        add_action('wp_ajax_nopriv_' . self::AJAX_ACTION, [__CLASS__, 'handle_loopback_tick']);
        add_action('wp_ajax_' . self::AJAX_ACTION, [__CLASS__, 'handle_loopback_tick']);
    }

    /**
     * Build a cryptographically signed, single-use loopback token for background tick dispatch.
     *
     * @param int  $scan_id           Target scan ID.
     * @param bool $bypass_idle_check Whether the loopback worker may bypass the browser idle check.
     * @return string|null Signed token string or null when signing key is unavailable.
     */
    public static function build_loopback_token(int $scan_id, bool $bypass_idle_check = false): ?string {
        if ($scan_id <= 0) {
            return null;
        }

        $salt = class_exists(\WebCareProScanner\Security\SecretVault::class)
            ? \WebCareProScanner\Security\SecretVault::get_key()
            : (defined('AUTH_KEY') && AUTH_KEY !== '' ? AUTH_KEY : '');
        if ($salt === '') {
            return null;
        }

        $now = time();
        $random_nonce = function_exists('wp_generate_password') ? wp_generate_password(16, false) : bin2hex(random_bytes(8));
        $bypass_flag = $bypass_idle_check ? '1' : '0';
        $signature = hash_hmac('sha256', "scan_tick|{$scan_id}|{$now}|{$random_nonce}|{$bypass_flag}", $salt);

        return "{$scan_id}:{$now}:{$random_nonce}:{$bypass_flag}:{$signature}";
    }

    /**
     * Cryptographically verify a loopback tick token (structure, timestamp window, HMAC signature,
     * and single-use nonce freshness).
     *
     * @param string $token         Raw loopback token from POST body.
     * @param bool   $consume_nonce True when handling the request; false for non-mutating WAF inspection.
     * @return array{scan_id: int, timestamp: int, nonce: string, bypass_idle_check: bool}|\WP_Error
     */
    public static function verify_loopback_token(string $token, bool $consume_nonce = false): array|\WP_Error {
        $parts = explode(':', $token, 5);
        if (count($parts) !== 5) {
            return new \WP_Error('malformed_loopback_token', 'Malformed loopback token.', ['status' => 403]);
        }

        [$scan_id_raw, $timestamp_raw, $rand_nonce, $bypass_flag, $sig] = $parts;
        if (
            !ctype_digit($scan_id_raw)
            || (int) $scan_id_raw <= 0
            || !ctype_digit($timestamp_raw)
            || $rand_nonce === ''
            || !in_array($bypass_flag, ['0', '1'], true)
            || $sig === ''
        ) {
            return new \WP_Error('malformed_loopback_token', 'Malformed loopback token.', ['status' => 403]);
        }

        $scan_id = (int) $scan_id_raw;
        $timestamp = (int) $timestamp_raw;

        // 5-minute replay/drift protection window
        if (abs(time() - $timestamp) > 300) {
            return new \WP_Error('expired_loopback_token', 'Expired loopback token.', ['status' => 403, 'scan_id' => $scan_id]);
        }

        $salt = class_exists(\WebCareProScanner\Security\SecretVault::class)
            ? \WebCareProScanner\Security\SecretVault::get_key()
            : (defined('AUTH_KEY') && AUTH_KEY !== '' ? AUTH_KEY : '');
        if ($salt === '') {
            return new \WP_Error('secret_vault_unavailable', 'Secret vault unavailable.', ['status' => 403, 'scan_id' => $scan_id]);
        }

        $expected_sig = hash_hmac('sha256', "scan_tick|{$scan_id}|{$timestamp}|{$rand_nonce}|{$bypass_flag}", $salt);
        if (!hash_equals($expected_sig, $sig)) {
            return new \WP_Error('invalid_loopback_signature', 'Invalid loopback signature.', ['status' => 403, 'scan_id' => $scan_id]);
        }

        if (!class_exists(\WebCareProScanner\Security\AtomicNonceStore::class)) {
            return new \WP_Error('replayed_loopback_nonce', 'Replayed or invalid loopback token.', ['status' => 403, 'scan_id' => $scan_id]);
        }

        $nonce_ok = $consume_nonce
            ? \WebCareProScanner\Security\AtomicNonceStore::consume('scan_tick', $rand_nonce, 300)
            : !\WebCareProScanner\Security\AtomicNonceStore::is_consumed('scan_tick', $rand_nonce);
        if (!$nonce_ok) {
            return new \WP_Error('replayed_loopback_nonce', 'Replayed or invalid loopback token.', ['status' => 403, 'scan_id' => $scan_id]);
        }

        return [
            'scan_id'           => $scan_id,
            'timestamp'         => $timestamp,
            'nonce'             => $rand_nonce,
            'bypass_idle_check' => ($bypass_flag === '1'),
        ];
    }

    /**
     * Dispatch a cryptographically authenticated HTTP POST to this site's own admin-ajax.php
     * using wp_safe_remote_post() with host/port validation strictly scoped to the exact own-site URL.
     *
     * @param array<string, mixed> $body            POST form body fields.
     * @param float                $timeout_seconds Request timeout in seconds.
     * @return array<string, mixed>|\WP_Error
     */
    public static function send_self_loopback_post(array $body, float $timeout_seconds = 6.0, bool $force_origin_resolve = false): array|\WP_Error {
        if (!function_exists('wp_safe_remote_post')) {
            return new \WP_Error('http_unavailable', 'WordPress HTTP API is unavailable.');
        }

        $ajax_url = admin_url('admin-ajax.php');
        if (!\WebCareProScanner\Core\PrivacyGate::is_same_origin_loopback($ajax_url)) {
            return new \WP_Error('webcare_privacy_blocked', __('Self-loopback dispatch refused: target URL is not same-origin.', 'webcare-pro-security'));
        }
        $is_testing = defined('WEBCAREPROSCAN_TESTING') ? (bool) WEBCAREPROSCAN_TESTING : false;

        // Scope WordPress HTTP safe-URL filters strictly to our exact own admin-ajax.php URL because wp_safe_remote_post()
        // forcibly sets reject_unsafe_urls=true (which blocks split-DNS/Docker/Plesk internal IPs and non-standard ports).
        $target_host = strtolower((string) (wp_parse_url($ajax_url, PHP_URL_HOST) ?? ''));
        $target_port = (int) (wp_parse_url($ajax_url, PHP_URL_PORT) ?: 0);
        $allow_self_host = static function (bool $external, string $host, string $url) use ($target_host, $ajax_url): bool {
            return $external || ($target_host !== '' && strtolower($host) === $target_host && $url === $ajax_url);
        };
        $allow_self_port = static function (array $ports, string $host = '', string $url = '') use ($target_port, $target_host, $ajax_url): array {
            if ($target_port > 0 && $target_host !== '' && strtolower($host) === $target_host && $url === $ajax_url && !in_array($target_port, $ports, true)) {
                $ports[] = $target_port;
            }
            return $ports;
        };

        $pin_origin_resolve = null;
        $server_addr = isset($_SERVER['SERVER_ADDR']) ? trim((string) sanitize_text_field(wp_unslash($_SERVER['SERVER_ADDR']))) : '';
        if ($force_origin_resolve && $target_host !== '' && $server_addr !== '' && filter_var($server_addr, FILTER_VALIDATE_IP) !== false) {
            $effective_port = $target_port > 0 ? $target_port : (str_starts_with(strtolower($ajax_url), 'https://') ? 443 : 80);
            $pin_origin_resolve = static function ($handle) use ($target_host, $effective_port, $server_addr): void {
                if (defined('CURLOPT_RESOLVE')) {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt -- Pin origin IP via CURLOPT_RESOLVE on self-loopback when Cloudflare Managed Challenge blocks edge loopback
                    @curl_setopt($handle, CURLOPT_RESOLVE, ["{$target_host}:{$effective_port}:{$server_addr}"]);
                }
            };
        }

        if (function_exists('add_filter')) {
            add_filter('http_request_host_is_external', $allow_self_host, 99, 3);
            if ($target_port > 0) {
                add_filter('http_allowed_safe_ports', $allow_self_port, 99, 3);
            }
            if ($pin_origin_resolve !== null) {
                // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Standard WordPress core cURL hook for origin-pinned loopback bypass
                add_action('http_api_curl', $pin_origin_resolve, 99, 1);
            }
        }
        try {
            $resp = \WebCareProScanner\Kernel\PrivacyGateway::httpRequest(
                '',
                $ajax_url,
                [
                    'method'      => 'POST',
                    'timeout'     => $is_testing ? 1 : max(1.0, $timeout_seconds),
                    'blocking'    => !$is_testing,
                    'redirection' => 0,
                    // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Standard WordPress core filter for local loopback requests
                    'sslverify'   => apply_filters('https_local_ssl_verify', false),
                    'headers'     => [
                        'X-WebCare-Loopback' => '1',
                        'User-Agent'         => 'WordPress/' . ($GLOBALS['wp_version'] ?? '7.0') . '; ' . (function_exists('home_url') ? home_url('/') : 'localhost'),
                    ],
                    'body'        => $body,
                ],
                true
            );

            // Docker / reverse-proxy fallback: if localhost:<non-80-port> fails with cURL error 7 (connection refused),
            // retry internally against port 80 using SERVER_ADDR (when same-origin) or the parsed host without the mapped port.
            if (
                is_wp_error($resp)
                && !$is_testing
                && $target_port > 0
                && !in_array($target_port, [80, 443], true)
                && in_array($target_host, ['localhost', '127.0.0.1', '::1'], true)
                && str_contains(strtolower($resp->get_error_message()), 'curl error 7')
            ) {
                $parsed_ajax   = wp_parse_url($ajax_url);
                $ajax_scheme   = (is_array($parsed_ajax) && !empty($parsed_ajax['scheme'])) ? strtolower((string) $parsed_ajax['scheme']) : 'http';
                $ajax_path     = (is_array($parsed_ajax) && !empty($parsed_ajax['path'])) ? (string) $parsed_ajax['path'] : '/wp-admin/admin-ajax.php';
                $server_addr   = isset($_SERVER['SERVER_ADDR']) ? trim((string) sanitize_text_field(wp_unslash($_SERVER['SERVER_ADDR']))) : '';
                $internal_host = $target_host;
                if ($server_addr !== '' && filter_var($server_addr, FILTER_VALIDATE_IP) !== false) {
                    $candidate_host = str_contains($server_addr, ':') ? '[' . $server_addr . ']' : $server_addr;
                    $candidate_url  = $ajax_scheme . '://' . $candidate_host . $ajax_path;
                    if (\WebCareProScanner\Core\PrivacyGate::is_same_origin_loopback($candidate_url)) {
                        $internal_host = $candidate_host;
                    }
                }
                $internal_url = $ajax_scheme . '://' . $internal_host . $ajax_path;
                if (\WebCareProScanner\Core\PrivacyGate::is_same_origin_loopback($internal_url)) {
                    $host_header = $target_host . ':' . $target_port;
                    $resp        = \WebCareProScanner\Kernel\PrivacyGateway::httpRequest(
                        '',
                        $internal_url,
                        [
                            'method'      => 'POST',
                            'timeout'     => max(1.0, $timeout_seconds),
                            'blocking'    => true,
                            'redirection' => 0,
                            // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Standard WordPress core filter for local loopback requests
                            'sslverify'   => false,
                            'headers'     => [
                                'Host'               => $host_header,
                                'X-WebCare-Loopback' => '1',
                            ],
                            'body'        => $body,
                        ],
                        true
                    );
                }
            }

            return $resp;
        } finally {
            if (function_exists('remove_filter')) {
                remove_filter('http_request_host_is_external', $allow_self_host, 99);
                if ($target_port > 0) {
                    remove_filter('http_allowed_safe_ports', $allow_self_port, 99);
                }
                if ($pin_origin_resolve !== null && function_exists('remove_action')) {
                    remove_action('http_api_curl', $pin_origin_resolve, 99);
                }
            }
        }
    }

    /**
     * Trigger immediate non-blocking loopback request to advance the background scan
     * without relying on incoming site visitors or WP-Cron's 60-second lock.
     *
     * @param int  $scan_id           Target scan ID.
     * @param bool $bypass_idle_check Whether the loopback worker should bypass the 8s browser idle grace check.
     * @param bool $bypass_debounce   Whether to bypass the short anti-storm debounce (used for sequential worker chaining).
     * @return bool True if the loopback request returned a 2xx status or test mode is active.
     */
    public static function trigger_loopback_tick(int $scan_id, bool $bypass_idle_check = false, bool $bypass_debounce = false): bool {
        if ($scan_id <= 0 || !function_exists('wp_safe_remote_post')
            || \WebCareProScanner\Kernel\PrivacyGateway::isStrictLocalMode()) {
            return false;
        }

        // Use a brief blocking POST (6.0s) on live servers because handle_loopback_tick() detaches
        // immediately via litespeed_finish_request()/fastcgi_finish_request(), preventing Cloudflare/HTTPS TLS drop-offs
        // caused by WP's 'blocking' => false 10ms curl cancellation while tolerating loaded TLS/origin handshakes.
        $is_testing = defined('WEBCAREPROSCAN_TESTING') ? (bool) WEBCAREPROSCAN_TESTING : false;
        if (!$is_testing && class_exists(FastLocalStore::class)) {
            $cf_cached = FastLocalStore::get('scan_cf_challenge_active', 'loopback');
            if (is_array($cf_cached) && !empty($cf_cached['active'])) {
                return false;
            }
            if (!$bypass_debounce) {
                $debounce_key = $scan_id . ':' . ($bypass_idle_check ? 'urgent' : 'standby');
                $debounce = FastLocalStore::increment('scan_loopback_debounce', $debounce_key, 2);
                if ($debounce['count'] > 1) {
                    return true;
                }
            }
        }
        $max_attempts = $is_testing ? 1 : 2;
        $use_origin_resolve = false;
        $saw_cf_challenge = false;

        for ($attempt = 1; $attempt <= $max_attempts; $attempt++) {
            $token = self::build_loopback_token($scan_id, $bypass_idle_check);
            if ($token === null) {
                return false;
            }

            $resp = self::send_self_loopback_post([
                'action' => self::AJAX_ACTION,
                'token'  => $token,
            ], 6.0, $use_origin_resolve);

            if ($is_testing) {
                return true;
            }

            if (is_wp_error($resp)) {
                $use_origin_resolve = true;
                if (class_exists(ScanExecutionTrace::class)) {
                    ScanExecutionTrace::log($scan_id, 'loopback_http_error', sprintf('Loopback transport failed on attempt %d.', $attempt), [
                        'attempt'    => $attempt,
                        'error_code' => $resp->get_error_code(),
                    ]);
                }
            } else {
                $http_code = (int) wp_remote_retrieve_response_code($resp);
                if ($http_code < 200 || $http_code >= 300) {
                    $use_origin_resolve = true;
                    $raw_body     = (string) wp_remote_retrieve_body($resp);
                    $cf_mitigated = strtolower((string) wp_remote_retrieve_header($resp, 'cf-mitigated'));
                    $is_cf_challenge = ($http_code === 403) && (
                        str_contains($cf_mitigated, 'challenge')
                        || stripos($raw_body, 'Just a moment') !== false
                        || stripos($raw_body, 'Enable JavaScript and cookies') !== false
                    );
                    if ($is_cf_challenge) {
                        $saw_cf_challenge = true;
                    }
                    if (class_exists(ScanExecutionTrace::class)) {
                        $snippet = wp_strip_all_tags($raw_body);
                        ScanExecutionTrace::log($scan_id, 'loopback_http_error', sprintf('Loopback HTTP %d response from admin-ajax.php (attempt %d)', $http_code, $attempt), [
                            'attempt'     => $attempt,
                            'http_status' => $http_code,
                            'preview'     => substr(trim((string) preg_replace('/\s+/', ' ', $snippet)), 0, 120),
                        ]);
                    }
                } else {
                    if (class_exists(ScanExecutionTrace::class)) {
                        ScanExecutionTrace::log($scan_id, 'loopback_dispatched', sprintf('Loopback POST accepted (HTTP %d)', $http_code), [
                            'attempt'     => $attempt,
                            'http_status' => $http_code,
                            'bypass_idle' => $bypass_idle_check ? 1 : 0,
                        ]);
                    }
                    return true;
                }
            }

            if ($attempt < $max_attempts) {
                usleep(500000);
            }
        }

        if ($saw_cf_challenge && class_exists(FastLocalStore::class)) {
            FastLocalStore::set('scan_cf_challenge_active', 'loopback', ['active' => true], 120);
        }

        return false;
    }

    /**
     * Handle non-blocking loopback tick request with HMAC authentication and replay protection.
     */
    public static function handle_loopback_tick(): void {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $token = isset($_POST['token']) ? sanitize_text_field(wp_unslash($_POST['token'])) : '';
        $auth = self::verify_loopback_token($token, true);
        if (is_wp_error($auth)) {
            $err_data = $auth->get_error_data();
            $err_scan_id = is_array($err_data) ? (int) ($err_data['scan_id'] ?? 0) : 0;
            if ($err_scan_id > 0 && $auth->get_error_code() !== 'malformed_loopback_token' && class_exists(ScanExecutionTrace::class)) {
                ScanExecutionTrace::log($err_scan_id, 'loopback_rejected', $auth->get_error_message());
            }
            wp_send_json_error(['message' => $auth->get_error_message()], 403);
        }

        $scan_id = (int) $auth['scan_id'];
        $bypass_idle_check = (bool) $auth['bypass_idle_check'];

        // Verify that target scan is still active and locked
        $locked_id = ScanLock::get_locked_scan_id();
        if ($locked_id === null || $locked_id !== $scan_id) {
            if (class_exists(ScanExecutionTrace::class)) {
                ScanExecutionTrace::log($scan_id, 'loopback_rejected', sprintf('Lock mismatch (locked_id=%s).', $locked_id === null ? 'none' : (string) $locked_id));
            }
            wp_send_json_error(['message' => 'Target scan is no longer active or locked.'], 409);
        }

        $flush_mode = function_exists('litespeed_finish_request')
            ? 'litespeed_finish_request'
            : (function_exists('fastcgi_finish_request') ? 'fastcgi_finish_request' : 'sync');
        if (class_exists(ScanExecutionTrace::class)) {
            ScanExecutionTrace::log($scan_id, 'loopback_accepted', "Loopback worker accepted ({$flush_mode}).", [
                'flush_mode'  => $flush_mode,
                'bypass_idle' => $bypass_idle_check ? 1 : 0,
            ]);
        }

        // Detach the HTTP client immediately on LiteSpeed / PHP-FPM so caller returns in <100ms
        // while the scan slice runs reliably in the background with ignore_user_abort(true).
        if (function_exists('ignore_user_abort')) {
            // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged
            @ignore_user_abort(true);
        }
        if (function_exists('session_status') && session_status() === PHP_SESSION_ACTIVE) {
            @session_write_close();
        }
        $can_finish_early = function_exists('litespeed_finish_request') || function_exists('fastcgi_finish_request');
        if ($can_finish_early && !(defined('WEBCAREPROSCAN_TESTING') ? (bool) WEBCAREPROSCAN_TESTING : false)) {
            $ack_body = wp_json_encode([
                'success' => true,
                'data'    => [
                    'accepted' => true,
                    'scan_id'  => $scan_id,
                ],
            ]);
            if (!headers_sent()) {
                status_header(200);
                header('Content-Type: application/json; charset=utf-8');
                header('Cache-Control: no-store, no-cache, must-revalidate');
                header('X-Accel-Buffering: no');
                header('Connection: close');
                $zlib_compressed = filter_var((string) ini_get('zlib.output_compression'), FILTER_VALIDATE_BOOLEAN);
                if (is_string($ack_body) && !$zlib_compressed) {
                    header('Content-Length: ' . strlen($ack_body));
                }
            }
            if (is_string($ack_body)) {
                // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
                echo $ack_body;
            }
            while (ob_get_level() > 0) {
                @ob_end_flush();
            }
            @flush();
            if (function_exists('litespeed_finish_request')) {
                @litespeed_finish_request();
            } elseif (function_exists('fastcgi_finish_request')) {
                @fastcgi_finish_request();
            }

            $step_result = self::run_background_step($bypass_idle_check, $scan_id, false, false);
            if (!empty($step_result['needs_continuation']) && ScanLock::get_locked_scan_id() === $scan_id) {
                $keep_bypass     = !empty($step_result['keep_bypass']);
                $bypass_debounce = (($step_result['status'] ?? '') === 'success');
                $chained         = self::trigger_loopback_tick($scan_id, $keep_bypass, $bypass_debounce);
                if (!$chained && ScanLock::get_locked_scan_id() === $scan_id) {
                    if (class_exists(ScanExecutionTrace::class)) {
                        ScanExecutionTrace::log($scan_id, 'loopback_inline_fallback', 'Chained loopback HTTP failed/blocked; continuing in detached inline slice loop.');
                    }
                    self::run_background_step(true, $scan_id, true, false);
                }
            }
            exit;
        }

        // Advance scan by running background step synchronously when early finish is unavailable
        $result = self::run_background_step($bypass_idle_check, $scan_id);
        wp_send_json_success($result);
    }

    /**
     * Execute internal background worker option/transient mutations under RuntimeSqlRaspEngine's re-entrancy guard.
     */
    private static function run_internal_db(callable $callback): mixed {
        if (class_exists(\WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::class)) {
            return \WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::run_internal_query($callback);
        }
        return $callback();
    }

    /**
     * Schedule a delayed background continuation tick if one is not already queued.
     *
     * @param int $delay_seconds Delay in seconds before running (default: 5s).
     */
    public static function schedule_continuation(int $delay_seconds = 5): void {
        self::run_internal_db(static function () use ($delay_seconds): void {
            if (class_exists(CronControlCenter::class) && !CronControlCenter::is_task_enabled(self::CRON_HOOK)) {
                self::unschedule_continuation();
                return;
            }

            $next_ts = wp_next_scheduled(self::CRON_HOOK);
            // Clear stale overdue WP-Cron entries stuck more than 60s in the past so a fresh continuation can be queued
            if (is_int($next_ts) && $next_ts > 0 && $next_ts < (time() - 60)) {
                wp_unschedule_event($next_ts, self::CRON_HOOK);
                $next_ts = wp_next_scheduled(self::CRON_HOOK);
            }

            if (!$next_ts) {
                wp_schedule_single_event(time() + max(2, $delay_seconds), self::CRON_HOOK);
            }
            if ($delay_seconds <= 5 && !\WebCareProScanner\Kernel\PrivacyGateway::isStrictLocalMode()
                && !(defined('WEBCAREPROSCAN_TESTING') ? (bool) WEBCAREPROSCAN_TESTING : false) && function_exists('spawn_cron')) {
                @spawn_cron();
            }
        });
    }

    /**
     * Dispatch non-blocking background continuation only after the current request & CronControlCenter lock finish.
     *
     * @param int  $scan_id                   Target scan ID.
     * @param bool $bypass_idle_check         Whether the deferred loopback worker may bypass the 8s browser idle check.
     * @param bool $inline_fallback_on_fail   When true (e.g. unload handoff), falls back inline in the already-detached
     *                                        PHP worker if outbound HTTP loopback is blocked by host/proxy.
     */
    public static function dispatch_deferred_tick(int $scan_id, bool $bypass_idle_check = false, bool $inline_fallback_on_fail = false): void {
        if ($scan_id <= 0 || (defined('WEBCAREPROSCAN_TESTING') ? (bool) WEBCAREPROSCAN_TESTING : false)) {
            return;
        }
        static $queued_opts = [];
        $already_registered = isset($queued_opts[$scan_id]);
        $queued_opts[$scan_id] = [
            'bypass'   => !empty($queued_opts[$scan_id]['bypass']) || $bypass_idle_check,
            'fallback' => !empty($queued_opts[$scan_id]['fallback']) || $inline_fallback_on_fail,
        ];
        if ($already_registered) {
            return;
        }
        register_shutdown_function(static function () use ($scan_id, &$queued_opts): void {
            $opts = $queued_opts[$scan_id] ?? ['bypass' => false, 'fallback' => false];
            unset($queued_opts[$scan_id]);
            if (ScanLock::get_locked_scan_id() !== $scan_id) {
                return;
            }
            $use_bypass = !empty($opts['bypass']);
            $allow_fallback = !empty($opts['fallback']);
            if (!CronControlCenter::is_task_enabled(self::CRON_HOOK)) {
                return;
            }

            // Detach client response before triggering outbound loopback / inline fallback
            if ($allow_fallback && (function_exists('litespeed_finish_request') || function_exists('fastcgi_finish_request'))) {
                if (function_exists('ignore_user_abort')) {
                    // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged
                    @ignore_user_abort(true);
                }
                if (function_exists('session_status') && session_status() === PHP_SESSION_ACTIVE) {
                    @session_write_close();
                }
                while (ob_get_level() > 0) {
                    if (!@ob_end_flush()) {
                        break;
                    }
                }
                @flush();
                if (function_exists('litespeed_finish_request')) {
                    @litespeed_finish_request();
                } elseif (function_exists('fastcgi_finish_request')) {
                    @fastcgi_finish_request();
                }
            }

            $dispatch_started = microtime(true);
            $dispatched = self::trigger_loopback_tick($scan_id, $use_bypass, $use_bypass);
            if (function_exists('spawn_cron') && !\WebCareProScanner\Kernel\PrivacyGateway::isStrictLocalMode()) {
                @spawn_cron();
            }

            if (!$dispatched && $allow_fallback && ScanLock::get_locked_scan_id() === $scan_id && (function_exists('litespeed_finish_request') || function_exists('fastcgi_finish_request'))) {
                // Skip inline fallback only if another background worker already started/ticked after dispatch began;
                // never treat a closing browser batch lock as an active background worker.
                $recent_bg_tick = (float) self::get_fresh_transient("webcareproscan_bg_last_tick_{$scan_id}");
                $worker_already_running = self::is_background_worker_active($scan_id)
                    || ($recent_bg_tick >= $dispatch_started);
                if (!$worker_already_running) {
                    if (class_exists(ScanExecutionTrace::class)) {
                        $local = \WebCareProScanner\Kernel\PrivacyGateway::isStrictLocalMode();
                        ScanExecutionTrace::log($scan_id, $local ? 'local_worker' : 'loopback_inline_fallback',
                            $local ? 'Strict Local Mode skipped HTTP. Trying a local worker after the response.'
                                : 'Loopback unavailable. Trying a local worker after the response.');
                    }
                    self::run_background_step($use_bypass, $scan_id, true, false);
                }
            }
        });
    }

    /**
     * Self-heal an active background scan when status polling observes idle browser & worker heartbeats.
     */
    public static function maybe_advance_stalled_scan(int $scan_id): bool {
        if ($scan_id <= 0 || (class_exists(CronControlCenter::class) && !CronControlCenter::is_task_enabled(self::CRON_HOOK))) {
            return false;
        }
        if (ScanLock::get_locked_scan_id() !== $scan_id) {
            return false;
        }

        $now = microtime(true);
        $last_browser = (float) self::get_fresh_transient("webcareproscan_active_scan_last_browser_touch_{$scan_id}");
        if ($last_browser > 0 && ($now - $last_browser) < self::BROWSER_IDLE_THRESHOLD_SECONDS) {
            return false;
        }

        $last_bg_tick = (float) self::get_fresh_transient("webcareproscan_bg_last_tick_{$scan_id}");
        if ($last_bg_tick > 0 && ($now - $last_bg_tick) < 12.0) {
            return false;
        }

        $cooldown_key = "webcareproscan_bg_advance_cooldown_{$scan_id}";
        if (self::get_fresh_transient($cooldown_key)) {
            return false;
        }
        set_transient($cooldown_key, 1, self::SELF_HEAL_COOLDOWN_SECONDS);

        self::schedule_continuation(5);
        // An idle scanner can also resume after a status response on LiteSpeed or FPM.
        self::dispatch_deferred_tick($scan_id, false, true);
        return true;
    }

    /**
     * Cancel and remove any scheduled background scan continuation events.
     */
    public static function unschedule_continuation(): void {
        self::run_internal_db(static function (): void {
            $ts = wp_next_scheduled(self::CRON_HOOK);
            while ($ts) {
                if (!wp_unschedule_event($ts, self::CRON_HOOK)) {
                    break;
                }
                $ts = wp_next_scheduled(self::CRON_HOOK);
            }
            if (function_exists('wp_clear_scheduled_hook')) {
                wp_clear_scheduled_hook(self::CRON_HOOK);
            }
        });
    }

    /**
     * WP-Cron / Loopback Worker: advances an active running scan in the background when no browser is polling.
     *
     * @param bool     $bypass_idle_check If true, ignores browser idle wait and processes a batch immediately.
     * @param int|null $expected_scan_id  Optional expected scan ID for strict loopback token binding.
     * @param bool     $allow_inline_loop When true in an already-detached HTTP worker, loops slices across up to MAX_DETACHED_INLINE_SECONDS.
     * @param bool     $defer_chaining    When true, registers a shutdown deferred loopback tick when more slices remain.
     * @return array<string, mixed> Execution status report.
     */
    public static function run_background_step(
        bool $bypass_idle_check = false,
        ?int $expected_scan_id = null,
        bool $allow_inline_loop = false,
        bool $defer_chaining = true
    ): array {
        return self::run_internal_db(
            static fn(): array => self::run_background_step_internal(
                $bypass_idle_check,
                $expected_scan_id,
                $allow_inline_loop,
                $defer_chaining
            )
        );
    }

    /**
     * Internal background worker slice runner executed under RuntimeSqlRaspEngine re-entrancy guard.
     *
     * @return array<string, mixed>
     */
    private static function run_background_step_internal(
        bool $bypass_idle_check = false,
        ?int $expected_scan_id = null,
        bool $allow_inline_loop = false,
        bool $defer_chaining = true
    ): array {
        $locked_id = ScanLock::get_locked_scan_id();
        if (!$locked_id) {
            self::unschedule_continuation();
            return [
                'status'             => 'skipped',
                'needs_continuation' => false,
                'summary'            => __('No active scan lock held.', 'webcare-pro-security'),
            ];
        }

        // Strict loopback scan ID binding enforcement:
        // Guarantees token cannot advance a different scan if lock changed
        if ($expected_scan_id !== null && $locked_id !== $expected_scan_id) {
            return [
                'success'            => false,
                'status'             => 'scan_id_mismatch',
                'needs_continuation' => false,
                'message'            => __('Active scan ID no longer matches loopback token.', 'webcare-pro-security'),
            ];
        }

        if (!ScanWorkspace::canWriteAsOwner()) {
            return [
                'success'            => false,
                'status'             => 'scan_storage_owner_mismatch',
                'needs_continuation' => false,
                'summary'            => __('Run scheduled scans as the WordPress file owner. Open Scanner to continue this scan.', 'webcare-pro-security'),
            ];
        }

        $lease_token = ScanLock::get_active_lease_token($locked_id);
        if (empty($lease_token)) {
            self::unschedule_continuation();
            return [
                'status'             => 'skipped',
                'needs_continuation' => false,
                'summary'            => __('No valid lease token found for active scan.', 'webcare-pro-security'),
            ];
        }

        $scan_row = \WebCareProScanner\Vault\SqliteVault::getScan((int) $locked_id);

        if (!$scan_row || ($scan_row['status'] ?? '') !== 'running') {
            self::unschedule_continuation();
            return [
                'status'             => 'skipped',
                'needs_continuation' => false,
                'summary'            => __('Scan is not in running status.', 'webcare-pro-security'),
            ];
        }

        // Check if browser actively polled recently (unless handoff occurred after last touch)
        if (!hash_equals((string) ($scan_row['generation_token'] ?? ''), $lease_token)) {
            if (ScanLock::release($locked_id, $lease_token) && !ScanLock::get_locked_scan_id()) {
                self::unschedule_continuation();
            }
            return [
                'status' => 'error',
                'needs_continuation' => false,
                'summary' => __('The scan changed ownership. This worker has stopped.', 'webcare-pro-security'),
            ];
        }
        $is_testing = defined('WEBCAREPROSCAN_TESTING') ? (bool) WEBCAREPROSCAN_TESTING : false;
        $last_touch = (float) self::get_fresh_transient("webcareproscan_active_scan_last_browser_touch_{$locked_id}");
        $handoff_at = (float) self::get_fresh_transient("webcareproscan_bg_handoff_at_{$locked_id}");
        $handoff_supersedes_touch = ($handoff_at > 0.0 && $handoff_at >= $last_touch);

        if (!$bypass_idle_check && !$handoff_supersedes_touch && $last_touch > 0.0) {
            $touch_age = microtime(true) - $last_touch;
            if ($touch_age < self::BROWSER_IDLE_THRESHOLD_SECONDS) {
                // Leave an idle-window retry without occupying a shared PHP worker in sleep().
                self::schedule_continuation(10);
                return [
                    'status' => 'skipped',
                    'needs_continuation' => false,
                    'summary' => __('Browser tab is actively driving scan batches.', 'webcare-pro-security'),
                ];
            }
        }
        // Yield immediately if another active background worker already owns execution + batch lock
        if (!$is_testing && self::is_background_worker_active($locked_id) && self::is_batch_lock_actively_held($locked_id)) {
            if (class_exists(ScanExecutionTrace::class)) {
                ScanExecutionTrace::log($locked_id, 'bg_duplicate_worker_yield', 'Duplicate background worker yielded to already-active worker.');
            }
            self::schedule_continuation(12);
            return [
                'status'             => 'yielded',
                'needs_continuation' => false,
                'keep_bypass'        => false,
                'summary'            => __('Another background worker is already advancing this scan.', 'webcare-pro-security'),
            ];
        }

        // Memory, abort & execution safeguards
        if (function_exists('ignore_user_abort')) {
            // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged
            @ignore_user_abort(true);
        }
        $start_time = microtime(true);
        $php_max_exec = (int) ini_get('max_execution_time');
        $slice_budget = $allow_inline_loop ? self::MAX_DETACHED_INLINE_SECONDS : self::MAX_CRON_SLICE_SECONDS;
        if ($php_max_exec > 0) {
            $slice_budget = min($slice_budget, max(1.0, (float) ($php_max_exec - 5)));
        }
        // Fast sites can finish more checkpoints per wake-up. The time and memory
        // guards below still run before every slice, including detached requests.
        $max_slices = $allow_inline_loop ? 20 : 40;

        $total_processed_in_tick = 0;
        $audit_saved = false;
        $configured_batch = (int) \WebCareProScanner\System\SettingsManager::get('scan_batch_size', 50);
        $batch_size = max(25, min(100, $configured_batch));

        $slices = 0;

        // Transients report activity, but a simultaneous cache miss cannot grant two workers ownership.
        try {
            $lock_path = ScanVaultManager::get_vault_dir() . '/background-worker.lock';
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Persistent inode for cross-process advisory locking.
            $worker_lock = @fopen($lock_path, 'cb');
        } catch (\RuntimeException $e) {
            $worker_lock = false;
        }
        if (!$worker_lock || !flock($worker_lock, LOCK_EX | LOCK_NB)) {
            if ($worker_lock) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Release the unclaimed descriptor.
                fclose($worker_lock);
            }
            self::schedule_continuation(10);
            return [
                'status' => 'yielded',
                'needs_continuation' => false,
                'keep_bypass' => false,
                'summary' => __('The background lock is unavailable. The scan will retry on a later tick.', 'webcare-pro-security'),
            ];
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Private coordination file.
        @chmod($lock_path, 0600);

        $worker_uid = bin2hex(random_bytes(8));
        $worker_active_key = "webcareproscan_bg_worker_active_{$locked_id}";
        $claimed_worker_slot = false;
        if (!self::is_background_worker_active($locked_id)) {
            set_transient($worker_active_key, [
                'token'  => $worker_uid,
                'ts'     => microtime(true),
                'inline' => $allow_inline_loop ? 1 : 0,
            ], 45);
            $claimed_worker_slot = true;
        }

        try {
            // Leave a successor before processing in case PHP stops during this tick.
            self::schedule_continuation(10);
            while ($slices < $max_slices && (microtime(true) - $start_time) < $slice_budget) {
                if (\WebCareProScanner\Core\MemoryGuard::is_over_budget(\WebCareProScanner\Core\MemoryGuard::DEFAULT_CEILING_RATIO)) {
                    \WebCareProScanner\Core\MemoryGuard::gc_sweep();
                    if (\WebCareProScanner\Core\MemoryGuard::is_over_budget(\WebCareProScanner\Core\MemoryGuard::DEFAULT_CEILING_RATIO)) {
                        break;
                    }
                }
                if ($slices > 0 && ($slice_budget - (microtime(true) - $start_time)) < 4.0) {
                    break;
                }
                if ($slices > 0) {
                    if (ScanLock::get_locked_scan_id() !== $locked_id || self::get_fresh_transient("webcareproscan_scan_cancelled_{$locked_id}")) {
                        break;
                    }
                    if ($allow_inline_loop || !$bypass_idle_check) {
                        $fresh_touch   = (float) self::get_fresh_transient("webcareproscan_active_scan_last_browser_touch_{$locked_id}");
                        $fresh_handoff = (float) self::get_fresh_transient("webcareproscan_bg_handoff_at_{$locked_id}");
                        if ($fresh_touch > $start_time && ($fresh_handoff <= 0.0 || $fresh_touch > $fresh_handoff)) {
                            if (class_exists(ScanExecutionTrace::class)) {
                                ScanExecutionTrace::log($locked_id, 'bg_yielded_to_browser', 'Background worker yielded because the browser reattached.');
                            }
                            self::schedule_continuation(10);
                            return [
                                'status'             => 'yielded',
                                'needs_continuation' => false,
                                'keep_bypass'        => false,
                                'summary'            => __('Browser tab reattached to scan.', 'webcare-pro-security'),
                            ];
                        }
                    }
                }
                $slices++;
                set_transient("webcareproscan_bg_last_tick_{$locked_id}", microtime(true), 600);
                if ($claimed_worker_slot || !self::is_background_worker_active($locked_id, $worker_uid)) {
                    set_transient($worker_active_key, [
                        'token'  => $worker_uid,
                        'ts'     => microtime(true),
                        'inline' => $allow_inline_loop ? 1 : 0,
                    ], 45);
                    $claimed_worker_slot = true;
                }

                // Create synthetic WP_REST_Request for ScanController::process_batch()
                $request = new \WP_REST_Request('POST', '/webcare-pro-security/v1/scan/batch');
                $request->set_param('scan_id', $locked_id);
                $request->set_param('lease_token', $lease_token);
                $request->set_param('batch_size', $batch_size);

                $batch_res = ScanController::process_batch($request, $total_processed_in_tick > 0);
                if (is_wp_error($batch_res)) {
                    $err_code = $batch_res->get_error_code();
                    if ($err_code === 'scan_lock_conflict') {
                        // Leave the next attempt to a scheduled worker instead of sleeping here.
                        $cur_scan = \WebCareProScanner\Vault\SqliteVault::getScan((int) $locked_id);
                        if (!$cur_scan || ($cur_scan['status'] ?? '') !== 'running') {
                            self::unschedule_continuation();
                            return [
                                'status'             => 'skipped',
                                'needs_continuation' => false,
                                'keep_bypass'        => false,
                                'summary'            => __('Scan is no longer in running status.', 'webcare-pro-security'),
                            ];
                        }
                        $conflict_retries = (int) self::get_fresh_transient("webcareproscan_bg_conflict_retries_{$locked_id}");
                        set_transient("webcareproscan_bg_conflict_retries_{$locked_id}", $conflict_retries + 1, 300);
                        if (class_exists(ScanExecutionTrace::class)) {
                            ScanExecutionTrace::log($locked_id, 'bg_batch_error', 'Background batch yielded on lock conflict: ' . $batch_res->get_error_message(), [
                                'error_code' => $err_code,
                                'retries'    => $conflict_retries + 1,
                            ]);
                        }
                        $other_bg_active = self::is_background_worker_active($locked_id, $worker_uid)
                            && self::is_batch_lock_actively_held($locked_id);
                        $fresh_touch     = (float) self::get_fresh_transient("webcareproscan_active_scan_last_browser_touch_{$locked_id}");
                        $fresh_handoff   = (float) self::get_fresh_transient("webcareproscan_bg_handoff_at_{$locked_id}");
                        $keep_bypass     = $bypass_idle_check || ($fresh_handoff > 0.0 && $fresh_handoff >= $fresh_touch);
                        $should_continue = !$other_bg_active
                            && ($keep_bypass || $fresh_touch <= 0.0 || (microtime(true) - $fresh_touch) >= self::BROWSER_IDLE_THRESHOLD_SECONDS);
                        self::schedule_continuation($other_bg_active ? 12 : 8);
                        if ($defer_chaining && $should_continue) {
                            self::dispatch_deferred_tick($locked_id, $keep_bypass, false);
                        }
                        return [
                            'status'             => 'yielded',
                            'needs_continuation' => $should_continue,
                            'keep_bypass'        => $keep_bypass,
                            'summary'            => __('Batch lock currently held by another worker.', 'webcare-pro-security'),
                        ];
                    }
                    if (class_exists(ScanExecutionTrace::class)) {
                        ScanExecutionTrace::log($locked_id, 'bg_batch_error', 'Background batch error: ' . $batch_res->get_error_message(), [
                            'error_code' => $err_code,
                        ]);
                    }
                    $cur_scan = \WebCareProScanner\Vault\SqliteVault::getScan((int) $locked_id);
                    if (
                        in_array($err_code, ['scan_ownership_lost', 'scan_aborted', 'scan_not_found'], true)
                        || str_starts_with((string) $err_code, 'scan_queue_')
                        || !$cur_scan
                        || ($cur_scan['status'] ?? '') !== 'running'
                    ) {
                        self::unschedule_continuation();
                        return [
                            'status'             => 'error',
                            'needs_continuation' => false,
                            'keep_bypass'        => false,
                            'summary'            => $batch_res->get_error_message(),
                        ];
                    }
                    break;
                }

                $data = $batch_res instanceof \WP_REST_Response ? $batch_res->get_data() : (array) $batch_res;
                $processed = (int) ($data['processed'] ?? 0);
                $total_processed_in_tick += $processed;
                if ($processed > 0) {
                    delete_transient("webcareproscan_bg_conflict_retries_{$locked_id}");
                }

                if (!empty($data['retry_with_fresh_memory'])) {
                    break;
                }

                if (!empty($data['is_finished'])) {
                    delete_transient("webcareproscan_bg_handoff_at_{$locked_id}");
                    delete_transient("webcareproscan_bg_conflict_retries_{$locked_id}");
                    set_transient($worker_active_key, [
                        'token'  => $worker_uid,
                        'ts'     => microtime(true),
                        'inline' => $allow_inline_loop ? 1 : 0,
                    ], 45);
                    // Filesystem queue is complete! Trigger deep audit
                    $audit_request = new \WP_REST_Request('POST', '/webcare-pro-security/v1/scan/deep-audit');
                    $audit_request->set_param('scan_id', $locked_id);
                    $audit_request->set_param('lease_token', $lease_token);
                    $audit_request->set_param('target', $scan_row['scan_target'] ?? 'full');
                    $audit_request->set_param('background_mode', true);

                    $audit_res  = ScanController::run_deep_audit($audit_request);
                    $audit_data = $audit_res instanceof \WP_REST_Response
                        ? $audit_res->get_data()
                        : (is_array($audit_res) ? $audit_res : []);
                    $audit_saved = ($audit_data['success'] ?? false) === true && ($audit_data['status'] ?? '') === 'running';
                    // A saved audit checkpoint is one slice, not a reason to wait a full cron interval.
                    // Re-enter through the normal memory, deadline, cancellation and lease checks.
                    if ($audit_saved && $slices < $max_slices && ($slice_budget - (microtime(true) - $start_time)) >= 4.0) {
                        continue;
                    }
                    if (($audit_data['status'] ?? '') !== 'completed') {
                        $still_running = ScanLock::get_locked_scan_id() === $locked_id;
                        $fresh_touch   = (float) self::get_fresh_transient("webcareproscan_active_scan_last_browser_touch_{$locked_id}");
                        $fresh_handoff = (float) self::get_fresh_transient("webcareproscan_bg_handoff_at_{$locked_id}");
                        $keep_bypass   = $bypass_idle_check || ($fresh_handoff > 0.0 && $fresh_handoff >= $fresh_touch);
                        if ($still_running) {
                            self::schedule_continuation(10);
                            if ($defer_chaining) {
                                self::dispatch_deferred_tick($locked_id, $keep_bypass);
                            }
                        } else {
                            self::unschedule_continuation();
                        }
                        return [
                            'status'             => $still_running ? 'yielded' : 'error',
                            'needs_continuation' => $still_running,
                            'keep_bypass'        => $keep_bypass,
                            'summary'            => is_wp_error($audit_res)
                                ? $audit_res->get_error_message()
                                : __('Deep audit progress saved.', 'webcare-pro-security'),
                        ];
                    }
                    self::unschedule_continuation();

                    return [
                        'status'             => 'success',
                        'needs_continuation' => false,
                        'keep_bypass'        => false,
                        'summary'            => sprintf(
                            /* translators: 1: scan ID, 2: files processed in tick */
                            __('Background scan #%1$d finished completely (%2$d files in final tick).', 'webcare-pro-security'),
                            $locked_id,
                            $total_processed_in_tick
                        ),
                        'metrics'            => [
                            'scan_id'   => $locked_id,
                            'completed' => true,
                        ],
                    ];
                }

                if ($processed === 0) {
                    break;
                }
            }

            // Check if scan is still running; if so, schedule fallback & chain next tick AFTER CronControlCenter releases its lock
            $is_still_running = ScanLock::get_locked_scan_id() === $locked_id;
            $fresh_touch      = (float) self::get_fresh_transient("webcareproscan_active_scan_last_browser_touch_{$locked_id}");
            $fresh_handoff    = (float) self::get_fresh_transient("webcareproscan_bg_handoff_at_{$locked_id}");
            $keep_bypass      = $bypass_idle_check || ($fresh_handoff > 0.0 && $fresh_handoff >= $fresh_touch);
            if ($is_still_running) {
                set_transient("webcareproscan_bg_last_tick_{$locked_id}", microtime(true), 600);

                if ($total_processed_in_tick === 0 && !$audit_saved) {
                    // Back off via WP-Cron instead of tight loopback chaining when no forward progress was made.
                    self::schedule_continuation(15);
                    return [
                        'status'             => 'stalled',
                        'needs_continuation' => false,
                        'keep_bypass'        => false,
                        'summary'            => sprintf(
                            /* translators: %d: scan ID */
                            __('Background worker made no progress on scan #%d; backed off for retry.', 'webcare-pro-security'),
                            $locked_id
                        ),
                        'metrics'            => [
                            'scan_id'   => $locked_id,
                            'processed' => 0,
                        ],
                    ];
                }

                // 1. Schedule WP-Cron fallback at 10s in case loopback HTTP is blocked by host/proxy
                self::schedule_continuation(10);

                // 2. Defer non-blocking loopback & spawn_cron until shutdown so CronControlCenter's transient mutex never skips our chained tick
                if ($defer_chaining) {
                    self::dispatch_deferred_tick($locked_id, $keep_bypass);
                }
            } else {
                self::unschedule_continuation();
            }

            return [
                'status'             => 'success',
                'needs_continuation' => $is_still_running,
                'keep_bypass'        => $keep_bypass,
                'summary'            => sprintf(
                    /* translators: 1: files processed in tick, 2: scan ID */
                    __('Background worker advanced scan #%2$d by %1$d files.', 'webcare-pro-security'),
                    $total_processed_in_tick,
                    $locked_id
                ),
                'metrics'            => [
                    'scan_id'   => $locked_id,
                    'processed' => $total_processed_in_tick,
                ],
            ];
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Release even on cancellation or lease loss.
            fclose($worker_lock);
            $held_worker = self::get_fresh_transient($worker_active_key);
            if (is_array($held_worker) && hash_equals((string) ($held_worker['token'] ?? ''), $worker_uid)) {
                delete_transient($worker_active_key);
            }
            if (($total_processed_in_tick > 0 || $audit_saved) && ScanLock::get_locked_scan_id() === $locked_id) {
                ScanExecutionTrace::log($locked_id, 'background_progress',
                    $audit_saved ? 'Background worker saved a final check.' : 'Background worker saved file progress.',
                    ['files' => $total_processed_in_tick]);
            }
        }
    }
}
