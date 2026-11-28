<?php
declare(strict_types=1);

namespace WebCareProScanner\Scan;

use WebCareProScanner\Api\Controllers\ScanController;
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
    public const MAX_CRON_SLICE_SECONDS = 20.0;

    /**
     * Cooldown window (in seconds) between self-healing continuation dispatches during status polls.
     */
    public const SELF_HEAL_COOLDOWN_SECONDS = 10;

    /**
     * Register WP-Cron action handlers and AJAX loopback handler for scan background continuation.
     */
    public static function register(): void {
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
     * Trigger immediate non-blocking loopback request to advance the background scan
     * without relying on incoming site visitors or WP-Cron's 60-second lock.
     *
     * @param int $scan_id Target scan ID.
     */
    public static function trigger_loopback_tick(int $scan_id): void {
        $now = time();
        $random_nonce = function_exists('wp_generate_password') ? wp_generate_password(16, false) : bin2hex(random_bytes(8));
        $salt = class_exists(\WebCareProScanner\Security\SecretVault::class)
            ? \WebCareProScanner\Security\SecretVault::get_key()
            : (defined('AUTH_KEY') && AUTH_KEY !== '' ? AUTH_KEY : '');
        if ($salt === '') {
            return;
        }

        $signature = hash_hmac('sha256', "scan_tick|{$scan_id}|{$now}|{$random_nonce}", $salt);
        $token = "{$scan_id}:{$now}:{$random_nonce}:{$signature}";

        if (!function_exists('wp_safe_remote_post')) {
            return;
        }

        $ajax_url = admin_url('admin-ajax.php');
        // Use a brief blocking POST (2.5s) on live servers because handle_loopback_tick() detaches
        // immediately via litespeed_finish_request()/fastcgi_finish_request(), preventing Cloudflare/HTTPS TLS drop-offs
        // caused by WP's 'blocking' => false 10ms curl cancellation.
        $is_testing = defined('WEBCAREPROSCAN_TESTING') && WEBCAREPROSCAN_TESTING;
        $resp = wp_safe_remote_post($ajax_url, [
            'timeout'             => $is_testing ? 1 : 2.5,
            'blocking'            => !$is_testing,
            // Strictly allow internal/loopback IP resolution for admin-ajax on Docker / localhost / private IP VPS
            'reject_unsafe_urls'  => false,
            // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Standard WordPress core filter for local loopback requests
            'sslverify'           => apply_filters('https_local_ssl_verify', false),
            'headers'             => [
                'X-WebCare-Loopback' => '1',
            ],
            'body'                => [
                'action' => self::AJAX_ACTION,
                'token'  => $token,
            ],
        ]);

        if (!$is_testing && class_exists(ScanExecutionTrace::class)) {
            if (is_wp_error($resp)) {
                ScanExecutionTrace::log($scan_id, 'loopback_http_error', 'Loopback POST failed: ' . $resp->get_error_message(), [
                    'error_code' => $resp->get_error_code(),
                ]);
            } else {
                $http_code = (int) wp_remote_retrieve_response_code($resp);
                if ($http_code >= 400 || $http_code === 0) {
                    $snippet = wp_strip_all_tags((string) wp_remote_retrieve_body($resp));
                    ScanExecutionTrace::log($scan_id, 'loopback_http_error', sprintf('Loopback HTTP %d response from admin-ajax.php', $http_code), [
                        'http_status' => $http_code,
                        'preview'     => substr(trim((string) preg_replace('/\s+/', ' ', $snippet)), 0, 120),
                    ]);
                } else {
                    ScanExecutionTrace::log($scan_id, 'loopback_dispatched', sprintf('Loopback POST accepted (HTTP %d)', $http_code), [
                        'http_status' => $http_code,
                    ]);
                }
            }
        }
    }

    /**
     * Handle non-blocking loopback tick request with HMAC authentication and replay protection.
     */
    public static function handle_loopback_tick(): void {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $token = isset($_POST['token']) ? sanitize_text_field(wp_unslash($_POST['token'])) : '';
        $parts = explode(':', $token, 4);
        if (count($parts) !== 4) {
            wp_send_json_error(['message' => 'Malformed loopback token.'], 403);
        }

        [$scan_id_raw, $timestamp, $rand_nonce, $sig] = $parts;
        $scan_id = (int) $scan_id_raw;
        $now = time();

        // 5-minute replay/drift protection window
        if (abs($now - (int) $timestamp) > 300) {
            if (class_exists(ScanExecutionTrace::class)) {
                ScanExecutionTrace::log($scan_id, 'loopback_rejected', 'Expired loopback token (>300s drift).');
            }
            wp_send_json_error(['message' => 'Expired loopback token.'], 403);
        }

        $salt = class_exists(\WebCareProScanner\Security\SecretVault::class)
            ? \WebCareProScanner\Security\SecretVault::get_key()
            : (defined('AUTH_KEY') && AUTH_KEY !== '' ? AUTH_KEY : '');
        if ($salt === '') {
            if (class_exists(ScanExecutionTrace::class)) {
                ScanExecutionTrace::log($scan_id, 'loopback_rejected', 'Secret vault unavailable during loopback check.');
            }
            wp_send_json_error(['message' => 'Secret vault unavailable.'], 403);
        }

        $expected_sig = hash_hmac('sha256', "scan_tick|{$scan_id}|{$timestamp}|{$rand_nonce}", $salt);
        if (!hash_equals($expected_sig, $sig)) {
            if (class_exists(ScanExecutionTrace::class)) {
                ScanExecutionTrace::log($scan_id, 'loopback_rejected', 'Invalid loopback HMAC signature.');
            }
            wp_send_json_error(['message' => 'Invalid loopback signature.'], 403);
        }

        // Prevent token replay attacks via AtomicNonceStore
        if (!class_exists(\WebCareProScanner\Security\AtomicNonceStore::class) || !\WebCareProScanner\Security\AtomicNonceStore::consume('scan_tick', $rand_nonce, 300)) {
            if (class_exists(ScanExecutionTrace::class)) {
                ScanExecutionTrace::log($scan_id, 'loopback_rejected', 'Replayed or rejected loopback nonce.');
            }
            wp_send_json_error(['message' => 'Replayed or invalid loopback token.'], 403);
        }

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
                'flush_mode' => $flush_mode,
            ]);
        }

        // Detach the HTTP client immediately on LiteSpeed / PHP-FPM so caller returns in <100ms
        // while the scan slice runs reliably in the background with ignore_user_abort(true).
        if (function_exists('ignore_user_abort')) {
            // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged
            @ignore_user_abort(true);
        }
        $can_finish_early = function_exists('litespeed_finish_request') || function_exists('fastcgi_finish_request');
        if ($can_finish_early && !(defined('WEBCAREPROSCAN_TESTING') && WEBCAREPROSCAN_TESTING)) {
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
                header('Connection: close');
                if (is_string($ack_body)) {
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

            self::run_background_step(false, $scan_id);
            exit;
        }

        // Advance scan by running background step synchronously when early finish is unavailable
        $result = self::run_background_step(false, $scan_id);
        wp_send_json_success($result);
    }

    /**
     * Schedule a delayed background continuation tick if one is not already queued.
     *
     * @param int $delay_seconds Delay in seconds before running (default: 5s).
     */
    public static function schedule_continuation(int $delay_seconds = 5): void {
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
    }

    /**
     * Dispatch non-blocking background continuation only after the current request & CronControlCenter lock finish.
     */
    public static function dispatch_deferred_tick(int $scan_id): void {
        if ($scan_id <= 0 || (defined('WEBCAREPROSCAN_TESTING') && WEBCAREPROSCAN_TESTING)) {
            return;
        }
        register_shutdown_function(static function () use ($scan_id): void {
            if (ScanLock::get_locked_scan_id() !== $scan_id) {
                return;
            }
            self::trigger_loopback_tick($scan_id);
            if (function_exists('spawn_cron')) {
                @spawn_cron();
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
        $last_browser = (float) get_transient("webcareproscan_active_scan_last_browser_touch_{$scan_id}");
        if ($last_browser > 0 && ($now - $last_browser) < self::BROWSER_IDLE_THRESHOLD_SECONDS) {
            return false;
        }

        $last_bg_tick = (float) get_transient("webcareproscan_bg_last_tick_{$scan_id}");
        if ($last_bg_tick > 0 && ($now - $last_bg_tick) < 12.0) {
            return false;
        }

        $cooldown_key = "webcareproscan_bg_advance_cooldown_{$scan_id}";
        if (get_transient($cooldown_key)) {
            return false;
        }
        set_transient($cooldown_key, 1, self::SELF_HEAL_COOLDOWN_SECONDS);

        self::schedule_continuation(5);
        self::dispatch_deferred_tick($scan_id);
        return true;
    }

    /**
     * Cancel and remove any scheduled background scan continuation events.
     */
    public static function unschedule_continuation(): void {
        $ts = wp_next_scheduled(self::CRON_HOOK);
        while ($ts) {
            wp_unschedule_event($ts, self::CRON_HOOK);
            $ts = wp_next_scheduled(self::CRON_HOOK);
        }
        if (function_exists('wp_clear_scheduled_hook')) {
            wp_clear_scheduled_hook(self::CRON_HOOK);
        }
    }

    /**
     * WP-Cron Worker: advances an active running scan in the background when no browser is polling.
     *
     * @param bool     $bypass_idle_check If true, ignores browser idle wait and processes a batch immediately.
     * @param int|null $expected_scan_id  Optional expected scan ID for strict loopback token binding.
     * @return array<string, mixed> Execution status report.
     */
    public static function run_background_step(bool $bypass_idle_check = false, ?int $expected_scan_id = null): array {
        global $wpdb;

        $locked_id = ScanLock::get_locked_scan_id();
        if (!$locked_id) {
            self::unschedule_continuation();
            return [
                'status'  => 'skipped',
                'summary' => __('No active scan lock held.', 'webcare-pro-security'),
            ];
        }

        // Strict loopback scan ID binding enforcement:
        // Guarantees token cannot advance a different scan if lock changed
        if ($expected_scan_id !== null && $locked_id !== $expected_scan_id) {
            return [
                'success' => false,
                'status'  => 'scan_id_mismatch',
                'message' => __('Active scan ID no longer matches loopback token.', 'webcare-pro-security'),
            ];
        }

        $lease_token = ScanLock::get_active_lease_token($locked_id);
        if (empty($lease_token)) {
            self::unschedule_continuation();
            return [
                'status'  => 'skipped',
                'summary' => __('No valid lease token found for active scan.', 'webcare-pro-security'),
            ];
        }

        $table_scans = $wpdb->prefix . 'webcareproscan_scans';
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $scan_row = $wpdb->get_row(
            $wpdb->prepare("SELECT * FROM `{$table_scans}` WHERE id = %d", $locked_id),
            ARRAY_A
        );
        // phpcs:enable

        if (!$scan_row || ($scan_row['status'] ?? '') !== 'running') {
            self::unschedule_continuation();
            return [
                'status'  => 'skipped',
                'summary' => __('Scan is not in running status.', 'webcare-pro-security'),
            ];
        }

        // Check if browser actively polled recently
        $last_touch = (float) get_transient("webcareproscan_active_scan_last_browser_touch_{$locked_id}");
        if (!$bypass_idle_check && $last_touch > 0 && (microtime(true) - $last_touch) < self::BROWSER_IDLE_THRESHOLD_SECONDS) {
            if (class_exists(ScanExecutionTrace::class)) {
                ScanExecutionTrace::log($locked_id, 'bg_skipped_browser_active', 'Background tick deferred because browser polled within idle window.', [
                    'touch_age_s' => round(microtime(true) - $last_touch, 2),
                ]);
            }
            // Browser tab is still active and driving batches; back off and check again in 10s
            self::schedule_continuation(10);
            return [
                'status'  => 'skipped',
                'summary' => __('Browser tab is actively driving scan batches.', 'webcare-pro-security'),
            ];
        }

        // Memory, abort & execution safeguards
        if (function_exists('ignore_user_abort')) {
            // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged
            @ignore_user_abort(true);
        }
        if (function_exists('set_time_limit')) {
            // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged
            @set_time_limit(60);
        }

        $start_time = microtime(true);
        $total_processed_in_tick = 0;
        $configured_batch = (int) \WebCareProScanner\System\SettingsManager::get('scan_batch_size', 50);
        $batch_size = max(25, min(100, $configured_batch));

        $slices = 0;
        $max_slices = 25;

        while ($slices < $max_slices && (microtime(true) - $start_time) < self::MAX_CRON_SLICE_SECONDS) {
            $slices++;
            set_transient("webcareproscan_bg_last_tick_{$locked_id}", microtime(true), 600);

            // Create synthetic WP_REST_Request for ScanController::process_batch()
            $request = new \WP_REST_Request('POST', '/webcare-pro-security/v1/scan/batch');
            $request->set_param('scan_id', $locked_id);
            $request->set_param('lease_token', $lease_token);
            $request->set_param('batch_size', $batch_size);

            $batch_res = ScanController::process_batch($request);
            if (is_wp_error($batch_res)) {
                $err_code = $batch_res->get_error_code();
                if (class_exists(ScanExecutionTrace::class)) {
                    ScanExecutionTrace::log($locked_id, 'bg_batch_error', 'Background batch error: ' . $batch_res->get_error_message(), [
                        'error_code' => $err_code,
                    ]);
                }
                if ($err_code === 'scan_lock_conflict') {
                    // Browser or another worker holds batch lock; yield gracefully
                    self::schedule_continuation(5);
                    return [
                        'status'  => 'yielded',
                        'summary' => __('Batch lock currently held by another worker.', 'webcare-pro-security'),
                    ];
                }
                break;
            }

            $data = $batch_res instanceof \WP_REST_Response ? $batch_res->get_data() : (array) $batch_res;
            $processed = (int) ($data['processed'] ?? 0);
            $total_processed_in_tick += $processed;

            if (!empty($data['is_finished'])) {
                // Filesystem queue is complete! Trigger deep audit
                $audit_request = new \WP_REST_Request('POST', '/webcare-pro-security/v1/scan/deep-audit');
                $audit_request->set_param('scan_id', $locked_id);
                $audit_request->set_param('lease_token', $lease_token);
                $audit_request->set_param('target', $scan_row['scan_target'] ?? 'full');

                $audit_res = ScanController::run_deep_audit($audit_request);
                self::unschedule_continuation();

                return [
                    'status'  => 'success',
                    'summary' => sprintf(
                        /* translators: 1: scan ID, 2: files processed in tick */
                        __('Background scan #%1$d finished completely (%2$d files in final tick).', 'webcare-pro-security'),
                        $locked_id,
                        $total_processed_in_tick
                    ),
                    'metrics' => [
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
        if ($is_still_running) {
            set_transient("webcareproscan_bg_last_tick_{$locked_id}", microtime(true), 600);

            // 1. Schedule WP-Cron fallback at 10s in case loopback HTTP is blocked by host/proxy
            self::schedule_continuation(10);

            // 2. Defer non-blocking loopback & spawn_cron until shutdown so CronControlCenter's transient mutex never skips our chained tick
            self::dispatch_deferred_tick($locked_id);
        } else {
            self::unschedule_continuation();
        }

        return [
            'status'  => 'success',
            'summary' => sprintf(
                /* translators: 1: files processed in tick, 2: scan ID */
                __('Background worker advanced scan #%2$d by %1$d files.', 'webcare-pro-security'),
                $total_processed_in_tick,
                $locked_id
            ),
            'metrics' => [
                'scan_id'   => $locked_id,
                'processed' => $total_processed_in_tick,
            ],
        ];
    }
}
