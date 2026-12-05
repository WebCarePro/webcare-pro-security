<?php
namespace WebCareProScanner\System;

use WebCareProScanner\Scanner\Engine;
use WebCareProScanner\Findings\CorrelationEngine;
use WebCareProScanner\Findings\RiskScorer;
use WebCareProScanner\Scan\ScanLock;

if (!defined('ABSPATH')) {
    exit;
}

class Scheduler {
    const CRON_HOOK   = 'webcareproscan_scheduled_scan_event';
    const DIGEST_HOOK    = 'webcareproscan_weekly_digest_event';
    const CANARY_HOOK    = 'webcareproscan_redirect_canary_event';
    const CVE_AUDIT_HOOK = 'webcareproscan_daily_cve_audit';

    public static function register() {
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

            if (class_exists('\\WebCareProScanner\\Firewall\\CustomRules\\SiteBehavioralAnalyzer')) {
                \WebCareProScanner\Firewall\CustomRules\SiteBehavioralAnalyzer::register_cron_hook();
            }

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
        if (class_exists('\\WebCareProScanner\\Firewall\\CustomRules\\SiteBehavioralAnalyzer')) {
            \WebCareProScanner\Firewall\CustomRules\SiteBehavioralAnalyzer::register_cron_hook();
        }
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

    /**
     * Executes background scheduled scan
     */
     public static function run_scheduled_scan(bool $bypass_disabled = false) {
         global $wpdb;

         $settings = SettingsManager::get_settings();
         if (!$bypass_disabled && empty($settings['schedule_enabled'])) {
             return;
         }

         // 0. Concurrency Gate: Prevent duplicate cron workers or overlapping scheduled scans
         if (ScanLock::is_locked()) {
             return;
         }

         // Prevent execution timeouts and memory exhaustion during cron execution
         if (function_exists('set_time_limit')) {
             // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged
             @set_time_limit(0);
         }
         $mem_limit = !empty($settings['memory_limit_override']) ? $settings['memory_limit_override'] : '512M';
         // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged
         @ini_set('memory_limit', $mem_limit);

         $target = $settings['schedule_scan_type'] ?? 'plugins_themes';
         $table_scans = $wpdb->prefix . 'webcareproscan_scans';
         $table_issues = $wpdb->prefix . 'webcareproscan_scan_issues';
         $table_files = $wpdb->prefix . 'webcareproscan_scan_files';

         // 1. Discover filesystem files (0 = unlimited)
         $files = [];
         $paths = [];
         $file_limit = (int) apply_filters('webcareproscan_file_limit', 0, $target);

         if (in_array($target, ['unknown_files', 'spam_content', 'user_security', 'outdated_software', 'suspicious_uploads', 'crontab_audit', 'core_integrity', 'rogue_admin', 'hook_sentinel'], true)) {
             $files = [];
         } elseif ($target === 'filesystem_only' || $target === 'full') {
             $paths = [untrailingslashit(ABSPATH)];
             if (defined('WP_CLI') && WP_CLI) {
                 foreach ($paths as $p) {
                     $files = array_merge($files, Engine::get_scannable_files($p, $file_limit));
                 }
             }
         } else {
             // plugins_themes
             $paths = [WP_PLUGIN_DIR, get_theme_root()];
             if (defined('WP_CLI') && WP_CLI) {
                 foreach ($paths as $p) {
                     $files = array_merge($files, Engine::get_scannable_files($p, $file_limit));
                 }
             }
         }

         $now_exact = \WebCareProScanner\Api\Controllers\ScanController::now_fractional_mysql();
         $start_time = microtime(true);
         $generation_token = function_exists('wp_generate_password') ? wp_generate_password(32, false) : bin2hex(random_bytes(16));

         // Insert scan record
         // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
         $wpdb->insert($table_scans, [
             'status'           => 'running',
             'generation_token' => $generation_token,
             'scan_target'      => $target,
             'trigger_type'     => 'scheduled',
             'scanned_files'    => 0,
             'total_files'      => count($files),
             'issues_found'     => 0,
             'risk_score'       => 0,
             'duration'         => 0,
             'duration_ms'      => 0,
             'created_at'       => current_time('mysql'),
             'created_at_gmt'   => gmdate('Y-m-d H:i:s'),
             'started_at'       => $now_exact,
         ]);
         $scan_id = (int) $wpdb->insert_id;

         // Acquire exclusive scan lock with matching generation_token so chunked background continuation works cleanly
         if (!ScanLock::acquire($scan_id, $generation_token)) {
             // Another worker acquired the lock concurrently; cancel this orphaned record gracefully
             // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
             $wpdb->update($table_scans, ['status' => 'cancelled'], ['id' => $scan_id]);
             return;
         }
         $lease_token = ScanLock::get_active_lease_token($scan_id);
         if (empty($lease_token)) {
             ScanLock::force_release($scan_id, $generation_token);
             // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
             $wpdb->update($table_scans, ['status' => 'cancelled'], ['id' => $scan_id]);
             return;
         }
         set_transient("webcareproscan_scan_start_micro_{$scan_id}", $start_time, DAY_IN_SECONDS);
         set_transient("webcareproscan_scan_last_activity_{$scan_id}", time(), 12 * HOUR_IN_SECONDS);

         // For web/FPM cron runs with filesystem targets, stream into the chunked resumable ScanQueueManager + ScanBackgroundWorker
         // pipeline instead of attempting all 40,000+ files + 24 engines in a single blocking PHP request that FastCGI can kill.
         if (!empty($paths) && !(defined('WP_CLI') && WP_CLI)
             && class_exists('\\WebCareProScanner\\Scan\\ScanQueueManager')
             && class_exists('\\WebCareProScanner\\Scan\\ScanBackgroundWorker')
         ) {
             $total_files = \WebCareProScanner\Scan\ScanQueueManager::init_queue($scan_id, $paths, $file_limit);
             // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
             $wpdb->update($table_scans, ['total_files' => $total_files], ['id' => $scan_id]);

             \WebCareProScanner\System\WebCareActivityLogger::log(
                 'scheduled_scan_started',
                 'scan',
                 \WebCareProScanner\System\ActivityLogs\ActivityEventSchema::SEVERITY_INFO,
                 [
                     'description' => sprintf('Automated chunked scheduled scan #%d started.', $scan_id),
                     'scan_id'     => (int) $scan_id,
                     'target'      => (string) $target,
                     'total_files' => $total_files,
                 ],
                 [
                     'display_name' => 'System (WP-Cron)',
                     'id'           => 0,
                     'ip'           => '127.0.0.1',
                     'role'         => 'system',
                     'type'         => 'system',
                     'user_agent'   => 'WordPress/' . get_bloginfo('version') . '; Cron',
                     'user_login'   => 'System',
                 ]
             );

             if ($total_files === 0) {
                 \WebCareProScanner\Scan\ScanQueueManager::cleanup($scan_id);
                 $audit_request = new \WP_REST_Request('POST', '/webcare-pro-security/v1/scan/deep-audit');
                 $audit_request->set_param('scan_id', $scan_id);
                 $audit_request->set_param('lease_token', $lease_token);
                 $audit_request->set_param('target', $target);
                 $audit_request->set_param('background_mode', true);
                 \WebCareProScanner\Api\Controllers\ScanController::run_deep_audit($audit_request);
                 return;
             }

             \WebCareProScanner\Scan\ScanBackgroundWorker::run_background_step(true, $scan_id);
             return;
         }

         if (!empty($paths) && empty($files)) {
             foreach ($paths as $p) {
                 $files = array_merge($files, Engine::get_scannable_files($p, $file_limit));
             }
             // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
             $wpdb->update($table_scans, ['total_files' => count($files)], ['id' => $scan_id]);
         }

         // Audit Trail: Log scheduled scan started (Attributed to System WP-Cron)
         \WebCareProScanner\System\WebCareActivityLogger::log(
             'scheduled_scan_started',
             'scan',
             \WebCareProScanner\System\ActivityLogs\ActivityEventSchema::SEVERITY_INFO,
             [
                 'description' => sprintf('Automated scheduled scan #%d started.', $scan_id),
                 'scan_id'     => (int) $scan_id,
                 'target'      => (string) $target,
                 'total_files' => count($files),
             ],
             [
                 'display_name' => 'System (WP-Cron)',
                 'id'           => 0,
                 'ip'           => '127.0.0.1',
                 'role'         => 'system',
                 'type'         => 'system',
                 'user_agent'   => 'WordPress/' . get_bloginfo('version') . '; Cron',
                 'user_login'   => 'System',
             ]
         );

         try {
             $scanned_count = 0;
             $file_scanner = new \WebCareProScanner\Filesystem\FileScanner();
             $cron_batch_records = [];

             // 2. Scan discovered filesystem files
             foreach ($files as $idx => $filepath) {
                 // Refresh lock heartbeat and persist progress count every 15 files
                 if ($idx > 0 && $idx % 15 === 0) {
                     if (!\WebCareProScanner\Scan\ScanLock::heartbeat($scan_id, $lease_token)) {
                         // Active scan lease lost, superseded, or cancelled: stop processing immediately
                         // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
                         $wpdb->update($table_scans, ['status' => 'cancelled'], ['id' => $scan_id]);
                         return;
                     }
                     // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
                     $wpdb->update($table_scans, [
                         'scanned_files' => $scanned_count,
                     ], ['id' => $scan_id]);
                     set_transient("webcareproscan_active_scan_file_{$scan_id}", $filepath, 120);
                 }

                 $findings = $file_scanner->scan_file($filepath, (string) $scan_id);
                 $rel_path = ltrim(str_replace(wp_normalize_path(ABSPATH), '', wp_normalize_path($filepath)), '/');
                 $file_size = @filesize($filepath) ?: 0;
                 $file_status = !empty($findings) ? 'threat' : 'clean';

                 $cron_batch_records[] = [
                     'file_path'    => $rel_path,
                     'full_path'    => $filepath,
                     'file_size'    => $file_size,
                     'status'       => $file_status,
                     'threat_count' => count($findings),
                 ];

                 if (count($cron_batch_records) >= 50 && class_exists('\\WebCareProScanner\\Scan\\ScanVaultManager')) {
                     \WebCareProScanner\Scan\ScanVaultManager::append_batch($scan_id, $cron_batch_records);
                     $cron_batch_records = [];
                 }

                 foreach ($findings as $f) {
                     $item = is_array($f) ? $f : (method_exists($f, 'to_array') ? $f->to_array() : (array) $f);
                     // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
                     $wpdb->insert($table_issues, [
                         'scan_id'      => $scan_id,
                         'engine'       => $item['engine'] ?? 'filesystem',
                         'type'         => $item['type'] ?? 'malware_heuristic',
                         'severity'     => $item['severity'] ?? 'medium',
                         'confidence'   => $item['confidence'] ?? 100,
                         'file_path'    => $item['file_path'] ?? $rel_path,
                         'line_number'  => $item['line_number'] ?? null,
                         'code_snippet' => \WebCareProScanner\Filesystem\UploadsScanner::sanitize_utf8($item['code_snippet'] ?? null),
                         'evidence'     => \WebCareProScanner\Filesystem\UploadsScanner::sanitize_utf8($item['evidence'] ?? null),
                         'description'  => $item['description'] ?? '',
                         'status'         => 'open',
                         'created_at'     => current_time('mysql'),
                         'created_at_gmt' => gmdate('Y-m-d H:i:s'),
                     ]);
                 }

                 $scanned_count++;
             }

             // Flush any remaining buffered files to WebCare Scan Vault JSON manifest
             if (!empty($cron_batch_records) && class_exists('\\WebCareProScanner\\Scan\\ScanVaultManager')) {
                 \WebCareProScanner\Scan\ScanVaultManager::append_batch($scan_id, $cron_batch_records);
                 $cron_batch_records = [];
             }

             // 3. Run target-specific deep audit engines
             if (!\WebCareProScanner\Scan\ScanLock::heartbeat($scan_id, $lease_token)) {
                 // Active scan lease lost, superseded, or cancelled: stop processing immediately
                 // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
                 $wpdb->update($table_scans, ['status' => 'cancelled'], ['id' => $scan_id]);
                 return;
             }
             $all_deep_findings = [];

             if ($target === 'unknown_files') {
                 $core_integrity = new \WebCareProScanner\Integrity\CoreIntegrity();
                 $plugin_integrity = new \WebCareProScanner\Integrity\PluginIntegrity();
                 $all_deep_findings = array_merge($all_deep_findings, $core_integrity->verify((string) $scan_id));
                 $all_deep_findings = array_merge($all_deep_findings, $plugin_integrity->verify((string) $scan_id));
                 $all_deep_findings = array_filter($all_deep_findings, function ($f) {
                     $arr = is_array($f) ? $f : (method_exists($f, 'to_array') ? $f->to_array() : (array) $f);
                     return in_array($arr['type'] ?? '', ['unknown_core_file', 'unknown_plugin_file'], true);
                 });
             } elseif ($target === 'spam_content') {
                 $content = new \WebCareProScanner\Content\ContentScanner();
                 $all_deep_findings = array_merge($all_deep_findings, $content->scan((string) $scan_id, 300));
             } elseif ($target === 'user_security') {
                 $user_scanner = new \WebCareProScanner\WordPress\UserScanner();
                 $all_deep_findings = array_merge($all_deep_findings, $user_scanner->scan((string) $scan_id, false, $lease_token));
             } elseif ($target === 'outdated_software') {
                 $update_scanner = new \WebCareProScanner\WordPress\UpdateScanner();
                 $all_deep_findings = array_merge($all_deep_findings, $update_scanner->scan((string) $scan_id));
             } elseif ($target === 'suspicious_uploads') {
                 $uploads = new \WebCareProScanner\Filesystem\UploadsScanner();
                 $all_deep_findings = array_merge($all_deep_findings, $uploads->scan((string) $scan_id));
             } elseif ($target === 'crontab_audit') {
                 $cron_scanner = new \WebCareProScanner\WordPress\CronScanner();
                 $all_deep_findings = array_merge($all_deep_findings, $cron_scanner->scan((string) $scan_id));
             } elseif ($target === 'core_integrity') {
                 $core = new \WebCareProScanner\Integrity\CoreIntegrity();
                 $all_deep_findings = array_merge($all_deep_findings, $core->verify((string) $scan_id));
             } elseif ($target === 'rogue_admin') {
                 $rogue = new \WebCareProScanner\Database\RogueAdminAnomalyDetector();
                 $all_deep_findings = array_merge($all_deep_findings, $rogue->scan((string) $scan_id));
                 $user_scanner = new \WebCareProScanner\WordPress\UserScanner();
                 $all_deep_findings = array_merge($all_deep_findings, $user_scanner->scan((string) $scan_id, true, $lease_token));
             } elseif ($target === 'hook_sentinel') {
                 $hook_sentinel = new \WebCareProScanner\WordPress\HookInfiltrationSentinel();
                 $all_deep_findings = array_merge($all_deep_findings, $hook_sentinel->scan((string) $scan_id));
                 $persistence_scanner = new \WebCareProScanner\WordPress\PersistenceScanner();
                 $all_deep_findings = array_merge($all_deep_findings, $persistence_scanner->scan((string) $scan_id));
             } elseif ($target === 'filesystem_only') {
                 // Filesystem-only scan: no additional deep audit engines needed
             } else {
                 // Full or plugins_themes: execute all comprehensive engines
                 $core = new \WebCareProScanner\Integrity\CoreIntegrity();
                 $all_deep_findings = array_merge($all_deep_findings, $core->verify((string) $scan_id));

                 $fim = new \WebCareProScanner\Integrity\ImportantFileFIM();
                 $all_deep_findings = array_merge($all_deep_findings, $fim->verify((string) $scan_id));

                 $plugin_integrity = new \WebCareProScanner\Integrity\PluginIntegrity();
                 $all_deep_findings = array_merge($all_deep_findings, $plugin_integrity->verify((string) $scan_id));

                 $theme_integrity = new \WebCareProScanner\Integrity\ThemeIntegrity();
                 $all_deep_findings = array_merge($all_deep_findings, $theme_integrity->verify((string) $scan_id));

                 $db_scanner = new \WebCareProScanner\Database\DatabaseScanner();
                 $all_deep_findings = array_merge($all_deep_findings, $db_scanner->scan((string) $scan_id, 100));

                 $content_scanner = new \WebCareProScanner\Content\ContentScanner();
                 $all_deep_findings = array_merge($all_deep_findings, $content_scanner->scan((string) $scan_id, 100));

                 $wp_security = new \WebCareProScanner\WordPress\WordPressSecurityScanner();
                 $all_deep_findings = array_merge($all_deep_findings, $wp_security->scan((string) $scan_id, $lease_token));

                 $update_scanner = new \WebCareProScanner\WordPress\UpdateScanner();
                 $all_deep_findings = array_merge($all_deep_findings, $update_scanner->scan((string) $scan_id));

                 $uploads = new \WebCareProScanner\Filesystem\UploadsScanner();
                 $all_deep_findings = array_merge($all_deep_findings, $uploads->scan((string) $scan_id));
             }

             // Cross-engine Correlation
             $correlation = new \WebCareProScanner\Findings\CorrelationEngine();
             $correlated = $correlation->correlate($all_deep_findings);

             // Pre-load all existing findings already saved for this scan to prevent any duplicate insertions
             $issues_query = "SELECT engine, type, file_path, line_number, description FROM `{$table_issues}` WHERE scan_id = %d";
              // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
              $existing_issues = $wpdb->get_results(
                  // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
                  $wpdb->prepare($issues_query, $scan_id),
                  ARRAY_A
              ) ?: [];

             $inserted_signatures = [];
             foreach ($existing_issues as $ex) {
                 $sig = md5(($ex['engine'] ?? '') . '|' . ($ex['type'] ?? '') . '|' . ($ex['file_path'] ?? '') . '|' . ($ex['line_number'] ?? '') . '|' . ($ex['description'] ?? ''));
                 $inserted_signatures[$sig] = true;
             }

             foreach ($correlated as $finding) {
                 $f = is_array($finding) ? $finding : (method_exists($finding, 'to_array') ? $finding->to_array() : (array) $finding);
                 $sig = md5(($f['engine'] ?? '') . '|' . ($f['type'] ?? '') . '|' . ($f['file_path'] ?? ($f['target'] ?? '')) . '|' . ($f['line_number'] ?? '') . '|' . ($f['description'] ?? ''));
                 if (isset($inserted_signatures[$sig])) {
                     continue; // Skip exact duplicate finding for this scan
                 }
                 $inserted_signatures[$sig] = true;

                 // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
                 $wpdb->insert($table_issues, [
                     'scan_id'      => $scan_id,
                     'engine'       => $f['engine'] ?? 'system',
                     'type'         => $f['type'] ?? 'anomaly',
                     'severity'     => $f['severity'] ?? 'medium',
                     'confidence'   => $f['confidence'] ?? 100,
                     'file_path'    => $f['file_path'] ?? ($f['target'] ?? 'N/A'),
                     'line_number'  => $f['line_number'] ?? null,
                     'code_snippet' => \WebCareProScanner\Filesystem\UploadsScanner::sanitize_utf8($f['code_snippet'] ?? null),
                     'evidence'     => \WebCareProScanner\Filesystem\UploadsScanner::sanitize_utf8($f['evidence'] ?? null),
                     'description'  => $f['description'] ?? '',
                     'status'       => (class_exists('\\WebCareProScanner\\Findings\\WhitelistManager') && \WebCareProScanner\Findings\WhitelistManager::match_finding($f) !== null) ? 'ignored' : 'open',
                     'created_at'   => current_time('mysql'),
                     'created_at_gmt' => gmdate('Y-m-d H:i:s'),
                 ]);
             }

             // 4. Calculate final risk score across all findings
             $calc_sec = microtime(true) - $start_time;
             $duration_ms = (int) round($calc_sec * 1000);
             $duration = max(1, (int) round($calc_sec));
             $completed_at_exact = \WebCareProScanner\Api\Controllers\ScanController::now_fractional_mysql();
             $all_query = "SELECT * FROM `{$table_issues}` WHERE scan_id = %d";
              // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
              $all_scan_issues = $wpdb->get_results(
                  // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
                  $wpdb->prepare($all_query, $scan_id),
                  ARRAY_A
              ) ?: [];

             $open_issues = array_filter($all_scan_issues, function($issue) {
                 return ($issue['status'] ?? 'open') === 'open';
             });

             $scorer = new \WebCareProScanner\Findings\RiskScorer();
             $risk_summary = $scorer->calculate($open_issues);
             $risk_score = (int) ($risk_summary['score'] ?? 0);
             $open_issues_count = count($open_issues);

             // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
             $wpdb->update($table_scans, [
                 'status'        => 'completed',
                 'scanned_files' => $scanned_count,
                 'issues_found'  => $open_issues_count,
                 'risk_score'    => $risk_score,
                 'duration'      => $duration,
                 'duration_ms'   => $duration_ms,
                 'completed_at'  => $completed_at_exact,
             ], ['id' => $scan_id]);

             // Assemble and seal immutable Scan Vault JSON manifest
             if (class_exists('\\WebCareProScanner\\Scan\\ScanVaultManager')) {
                 \WebCareProScanner\Scan\ScanVaultManager::finalize_manifest($scan_id, [
                     'id'            => $scan_id,
                     'status'        => 'completed',
                     'issues_found'  => $open_issues_count,
                     'risk_score'    => $risk_score,
                     'duration'      => $duration,
                     'duration_ms'   => $duration_ms,
                     'scanned_files' => $scanned_count,
                     'completed_at'  => $completed_at_exact,
                 ]);
             }

             // Release exclusive lock
             \WebCareProScanner\Scan\ScanLock::release($scan_id, $lease_token);
             delete_transient("webcareproscan_active_scan_file_{$scan_id}");
             delete_transient("webcareproscan_scan_start_micro_{$scan_id}");

             // 5. Send Alerts & Notifications
             self::send_scan_notification($scan_id, $open_issues_count, $risk_score, $target);

             // Audit Trail: Log scheduled scan completed
             \WebCareProScanner\System\WebCareActivityLogger::log(
                 'scheduled_scan_completed',
                 'scan',
                 \WebCareProScanner\System\ActivityLogs\ActivityEventSchema::SEVERITY_INFO,
                 [
                     'description'   => sprintf('Scheduled scan #%d completed in %d ms with %d finding(s).', $scan_id, $duration_ms, $open_issues_count),
                     'duration_ms'   => (int) $duration_ms,
                     'issues_found'  => (int) $open_issues_count,
                     'risk_score'    => (int) $risk_score,
                     'scan_id'       => (int) $scan_id,
                     'scanned_files' => (int) $scanned_count,
                     'target'        => (string) $target,
                 ],
                 [
                     'display_name' => 'System (WP-Cron)',
                     'id'           => 0,
                     'ip'           => '127.0.0.1',
                     'role'         => 'system',
                     'type'         => 'system',
                     'user_agent'   => 'WordPress/' . get_bloginfo('version') . '; Cron',
                     'user_login'   => 'System',
                 ]
             );

         } catch (\Throwable $e) {
             if (!empty($lease_token)) {
                 \WebCareProScanner\Scan\ScanLock::release($scan_id, $lease_token);
             } else {
                 \WebCareProScanner\Scan\ScanLock::force_release($scan_id);
             }
             $last_file = get_transient("webcareproscan_active_scan_file_{$scan_id}") ?: '';
             delete_transient("webcareproscan_active_scan_file_{$scan_id}");
             delete_transient("webcareproscan_scan_start_micro_{$scan_id}");
             $calc_sec = microtime(true) - $start_time;
             $duration_ms = (int) round($calc_sec * 1000);
             $duration = max(1, (int) round($calc_sec));

             // Record deep forensic interruption dossier
             \WebCareProScanner\Scan\ScanInterruptionForensics::record($scan_id, \WebCareProScanner\Scan\ScanInterruptionForensics::REASON_EXCEPTION_CAUGHT, [
                 'exception' => $e,
                 'last_file' => $last_file,
             ]);

             // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
             $wpdb->update($table_scans, [
                 'status'       => 'interrupted',
                 'duration'     => $duration,
                 'duration_ms'  => $duration_ms,
                 'completed_at' => \WebCareProScanner\Api\Controllers\ScanController::now_fractional_mysql(),
             ], ['id' => $scan_id]);
             // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
             error_log('[WebCare Pro] Scheduled scan failed: ' . $e->getMessage() . ' in ' . $e->getFile() . ':' . $e->getLine());
         }
    }

    /**
     * Send email notifications based on settings
     */
    public static function send_scan_notification(int $scan_id, int $total_issues, int $risk_score, string $target) {
        $settings = SettingsManager::get_settings();

        global $wpdb;
        $table_issues = $wpdb->prefix . 'webcareproscan_scan_issues';
        $notif_query = "SELECT severity, type, file_path, description FROM `{$table_issues}` WHERE scan_id = %d ORDER BY FIELD(severity, 'critical', 'high', 'medium', 'low', 'info')";
        // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $issues = $wpdb->get_results(
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
            $wpdb->prepare($notif_query, $scan_id),
            ARRAY_A
        ) ?: [];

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
            $critical_or_high = array_filter($issues, function($i) {
                return in_array($i['severity'] ?? '', ['critical', 'high'], true);
            });
            if (!empty($critical_or_high)) {
                \WebCareProScanner\Notifications\NotificationDispatcher::trigger('scan_threats_found', [
                    'severity' => 'critical',
                    'message'  => sprintf(
                        /* translators: 1: scan ID, 2: count of threats */
                        __('Critical or high-priority security threats were detected during scan #%1$d (%2$d threats).', 'webcare-pro-security'),
                        $scan_id,
                        count($critical_or_high)
                    ),
                    'details'  => [
                        'scan_id'        => $scan_id,
                        'critical_count' => count($critical_or_high),
                        'sample'         => array_column(array_slice($critical_or_high, 0, 3), 'description'),
                    ],
                ]);
            }
        }
    }
}
