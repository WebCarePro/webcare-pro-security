<?php
declare(strict_types=1);

namespace WebCareProScanner\System;

use WebCareProScanner\Api\Controllers\ScanController;
use WebCareProScanner\Scan\ScanLock;

if (!defined('ABSPATH')) {
    exit;
}

class Scheduler {
    const CRON_HOOK          = 'webcareproscan_scheduled_scan_event';
    const DIGEST_HOOK        = 'webcareproscan_weekly_digest_event';
    const CANARY_HOOK        = 'webcareproscan_redirect_canary_event';
    const CVE_AUDIT_HOOK     = 'webcareproscan_daily_cve_audit';
    public const string CRAWLER_FEEDS_HOOK = 'webcareproscan_sync_crawler_feeds';
    public const string BACKUP_STEP_HOOK = 'webcareproscan_backup_step_worker';
    public const string CLOUDFLARE_SYNC_HOOK = 'webcare_cloudflare_ip_sync_cron';
    public const string BEHAVIOR_STEP_HOOK = 'webcareproscan_custom_rules_ast_step';
    const VAULT_COMPACT_HOOK = 'webcareproscan_vault_compact_rings';

    /**
     * Dispatch through the cron controller without loading an entire worker
     * just to bind its hook. Preserve the normal task and scheduling checks.
     */
    public static function register_managed_task(string $hook, int $delay = 0, string $interval = ''): void {
        add_action($hook, static function () use ($hook): void {
            \WebCareProScanner\System\Cron\CronControlCenter::invoke_task_handler($hook, 'wp_cron');
        });
        if ($interval !== '') {
            add_action('init', static function () use ($hook, $delay, $interval): void {
                \WebCareProScanner\System\Cron\CronControlCenter::ensure_scheduled($hook, $delay, $interval);
            }, 20);
        }
    }

    public static function register() {
        add_filter('cron_schedules', static function (array $schedules): array {
            if (!isset($schedules['webcare_1min'])) {
                $schedules['webcare_1min'] = [
                    'interval' => 60,
                    'display'  => __('Every 1 Minute (WebCare Pro Vault Ring Compactor)', 'webcare-pro-security'),
                ];
            }
            return $schedules;
        });

        add_action(self::VAULT_COMPACT_HOOK, static function (): void {
            \WebCareProScanner\Vault\SqliteVault::maybeCompactRings(false);
        });

        add_action('init', static function (): void {
            if (function_exists('wp_next_scheduled') && function_exists('wp_schedule_event') && !wp_next_scheduled(self::VAULT_COMPACT_HOOK)) {
                wp_schedule_event(time() + 60, 'webcare_1min', self::VAULT_COMPACT_HOOK);
            }
        }, 25);
        if (class_exists('\\WebCareProScanner\\System\\Cron\\CronControlCenter')) {
            \WebCareProScanner\System\Cron\CronControlCenter::register_filters();

            add_action(self::CRON_HOOK, static function () {
                \WebCareProScanner\System\Cron\CronControlCenter::invoke_task_handler(self::CRON_HOOK, 'wp_cron');
            });
            add_action(self::DIGEST_HOOK, static function () {
                \WebCareProScanner\System\Cron\CronControlCenter::invoke_task_handler(self::DIGEST_HOOK, 'wp_cron');
            });
            add_action(self::CANARY_HOOK, static function () {
                \WebCareProScanner\System\Cron\CronControlCenter::invoke_task_handler(self::CANARY_HOOK, 'wp_cron');
            });
            add_action(self::CVE_AUDIT_HOOK, static function () {
                \WebCareProScanner\System\Cron\CronControlCenter::invoke_task_handler(self::CVE_AUDIT_HOOK, 'wp_cron');
            });

            self::register_managed_task(self::BEHAVIOR_STEP_HOOK);

            if (class_exists('\\WebCareProScanner\\Scan\\ScanBackgroundWorker')) {
                \WebCareProScanner\Scan\ScanBackgroundWorker::register();
            }

            add_action('init', static function () {
                \WebCareProScanner\System\Cron\CronControlCenter::ensure_scheduled(self::DIGEST_HOOK, 0, 'weekly');
                \WebCareProScanner\System\Cron\CronControlCenter::ensure_scheduled(self::CANARY_HOOK, 60, 'webcare_15min');
                \WebCareProScanner\System\Cron\CronControlCenter::ensure_scheduled(self::CVE_AUDIT_HOOK, HOUR_IN_SECONDS, 'daily');
            }, 20);
            return;
        }

        add_action(self::CRON_HOOK, [__CLASS__, 'run_scheduled_scan']);
        add_action(self::DIGEST_HOOK, [__CLASS__, 'run_weekly_digest']);
        add_action(self::CANARY_HOOK, ['\\WebCareProScanner\\Firewall\\RedirectCanaryEngine', 'run_scheduled_canary']);
        add_action(self::CVE_AUDIT_HOOK, ['\\WebCareProScanner\\Firewall\\CVEIntelligenceService', 'run_daily_cve_audit']);
        add_action(self::BEHAVIOR_STEP_HOOK, [\WebCareProScanner\Firewall\CustomRules\SiteBehavioralAnalyzer::class, 'run_background_cron_step']);
        if (class_exists('\\WebCareProScanner\\Scan\\ScanBackgroundWorker')) {
            \WebCareProScanner\Scan\ScanBackgroundWorker::register();
        }
    }

    /**
     * Executes the Monday Morning Peace-of-Mind security digest
     */
    public static function run_weekly_digest(bool $force = false): bool {
        if (!class_exists('\\WebCareProScanner\\Notifications\\NotificationDispatcher') || !class_exists('\\WebCareProScanner\\Reports\\WeeklyDigestEngine')) {
            return false;
        }

        // Strict Policy: Only proceed if administrator explicitly enabled the event in Notification Center,
        // or if explicitly forced via manual "Run Now" in Cron Control Center
        $is_email_on = \WebCareProScanner\Notifications\NotificationDispatcher::is_event_enabled('weekly_peace_of_mind_digest', 'email');
        $is_webhook_on = \WebCareProScanner\Notifications\NotificationDispatcher::is_event_enabled('weekly_peace_of_mind_digest', 'webhook');

        if (!$force && !$is_email_on && !$is_webhook_on) {
            // Silently abort if disabled by user (the default state)
            return false;
        }

        $telemetry = \WebCareProScanner\Reports\WeeklyDigestEngine::compile_weekly_telemetry();
        $email_html = \WebCareProScanner\Reports\WeeklyDigestEngine::render_email_html($telemetry);

        $payload = [
            /* translators: %s: site name */
            'title'     => sprintf(__('Your Site Had a Safe Week • %s', 'webcare-pro-security'), $telemetry['site_name']),
            /* translators: 1: total blocked threats, 2: bot logins stopped, 3: verified files count */
            'message'   => sprintf(__('WebCare Pro blocked %1$s automated threats, stopped %2$s bot logins, and verified %3$s files intact this week. No action needed.', 'webcare-pro-security'), number_format($telemetry['total_blocked']), number_format($telemetry['login_blocks']), number_format($telemetry['verified_files'])),
            'severity'  => 'info',
            'html_body' => $email_html,
            'details'   => $telemetry,
        ];

        if ($force && !$is_email_on && !$is_webhook_on) {
            $payload['force_email'] = true;
        }

        \WebCareProScanner\Notifications\NotificationDispatcher::trigger('weekly_peace_of_mind_digest', $payload);

        return true;
    }

    /** Cron and explicitly requested scans use the same on-disk queue and leases as the browser. */
    public static function run_scheduled_scan(bool $bypass_disabled = false, ?string $requested_target = null): int {
        $settings = SettingsManager::get_settings();
        if ((!$bypass_disabled && empty($settings['schedule_enabled'])) || ScanLock::is_locked()) {
            return 0;
        }

        $target = $requested_target ?? (string) ($settings['schedule_scan_type'] ?? 'plugins_themes');
        $result = ScanController::start_scheduled_scan($target);
        if (is_wp_error($result)) {
            return 0;
        }
        $data = $result instanceof \WP_REST_Response ? $result->get_data() : $result;
        if (empty($data['scan_id']) || !empty($data['resumed'])) {
            return 0;
        }
        $scan_id = (int) $data['scan_id'];
        self::log_scheduled_scan('scheduled_scan_started', [
            'description' => sprintf('Scheduled scan #%d started.', $scan_id),
            'scan_id' => $scan_id,
            'target' => $target,
            'total_files' => (int) $data['total_files'],
        ]);
        return $scan_id;
    }

    private static function log_scheduled_scan(string $event, array $details): void {
        WebCareActivityLogger::log($event, 'scan', ActivityLogs\ActivityEventSchema::SEVERITY_INFO, $details, [
            'display_name' => 'System (WP-Cron)',
            'id' => 0,
            'ip' => '127.0.0.1',
            'role' => 'system',
            'type' => 'system',
            'user_agent' => 'WordPress/' . get_bloginfo('version') . '; Cron',
            'user_login' => 'system',
        ]);
    }
    /**
     * Send email notifications based on settings
     */
    public static function send_scan_notification(int $scan_id, int $total_issues, int $risk_score, string $target, array $alerts): void {
        $scan = \WebCareProScanner\Vault\SqliteVault::getScan($scan_id);
        self::log_scheduled_scan('scheduled_scan_completed', [
            'description' => sprintf('Scheduled scan #%d finished with %d finding(s).', $scan_id, $total_issues),
            'scan_id' => $scan_id,
            'target' => $target,
            'duration_ms' => (int) ($scan['duration_ms'] ?? 0),
            'scanned_files' => (int) ($scan['scanned_files'] ?? 0),
            'issues_found' => $total_issues,
            'risk_score' => $risk_score,
        ]);

        // Dispatch granular event notifications via NotificationDispatcher
        if (class_exists('\\WebCareProScanner\\Notifications\\NotificationDispatcher')) {
            // 1. Scheduled scan complete event
            \WebCareProScanner\Notifications\NotificationDispatcher::trigger('scan_scheduled_complete', [
                'severity' => ($total_issues > 0) ? 'high' : 'info',
                'message'  => sprintf(
                    /* translators: 1: scan ID, 2: scan target, 3: count of issues, 4: risk score */
                    __('Scheduled background scan #%1$d finished for target "%2$s". %3$d issue(s) identified (Risk Score: %4$d/100).', 'webcare-pro-security'),
                    $scan_id,
                    $target,
                    $total_issues,
                    $risk_score
                ),
                'details'  => [
                    'scan_id'      => $scan_id,
                    'target'       => $target,
                    'issues_found' => $total_issues,
                    'risk_score'   => $risk_score,
                ],
            ]);

            // 2. Critical / High threats found event
            $critical_count = $alerts['count'];
            if ($critical_count > 0) {
                \WebCareProScanner\Notifications\NotificationDispatcher::trigger('scan_threats_found', [
                    'severity' => 'critical',
                    'message'  => sprintf(
                        /* translators: 1: scan ID, 2: count of threats */
                        __('Critical or high-priority security threats were detected during scan #%1$d (%2$d threats).', 'webcare-pro-security'),
                        $scan_id,
                        $critical_count
                    ),
                    'details'  => [
                        'scan_id'        => $scan_id,
                        'critical_count' => $critical_count,
                        'sample'         => $alerts['sample'],
                    ],
                ]);
            }
        }
    }
}
