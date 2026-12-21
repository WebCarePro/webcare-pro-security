<?php
declare(strict_types=1);

namespace WebCareProScanner\Api\Controllers;

use WebCareProScanner\Reports\IncidentReportEngine;
use WebCareProScanner\Scan\ScanLock;
use WebCareProScanner\System\ServerInfo;
use WebCareProScanner\System\WizardProgress;
use WebCareProScanner\Backup\DatabaseBackup;
use WebCareProScanner\Api\ScannerRoutes;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * SystemController
 *
 * System, Settings, Backup & Telemetry REST Controller.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
require_once __DIR__ . '/AbstractApiController.php';

final class SystemController extends AbstractApiController {

    /**
     * Register endpoints for this domain.
     *
     * @param string   $namespace REST API route namespace.
     * @param callable $permission Permission callback.
     */
    public static function register(string $namespace, callable $permission): void {
        register_rest_route($namespace, '/server-info', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_server_info'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/system/conflict-check', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'run_conflict_check'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/telemetry/snapshot', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_telemetry_snapshot'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/system/telemetry-snapshot', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_telemetry_snapshot'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/readiness', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_system_readiness'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/status/summary', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_status_summary'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/privacy/audit', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_privacy_audit'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/advisor/surface-graph', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_advisor_surface_graph'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/site-advisor/surface-graph', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_advisor_surface_graph'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/welcome/dismiss', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'dismiss_welcome_modal'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/backup/preflight', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_backup_preflight'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/backup/session/start', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'start_backup_session'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/backup/session/step', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'step_backup_session'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/backup/session/status', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_backup_session_status'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/backup/active', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_active_backup'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/backup/session/cancel', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'cancel_backup_session'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/backup/create', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'create_backup'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/backup/list', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'list_backups'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/backup/delete', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'delete_backup'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/backup/download', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'download_backup'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/settings', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_settings'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/settings', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'save_settings'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/settings/export', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'export_settings'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/settings/import', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'import_settings'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/settings/reset', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'reset_settings'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/settings/undo', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'undo_settings'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/settings/trigger-cron', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'trigger_cron_now'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/hardening/audit', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_hardening_audit'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/site-advisor', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_site_advisor_evaluation'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/site-advisor/apply', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'apply_site_advisor_recommendations'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/site-advisor/rollback', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'rollback_site_advisor_snapshot'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/reports/incident-response', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'get_incident_report'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/comment/moderate', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'moderate_comment'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/notifications/test-webhook', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'test_chat_webhook'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/notifications/settings', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_notification_settings'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/notifications/settings', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'save_notification_settings'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/notifications/test-event', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'test_notification_event'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/security/run-drill', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'run_security_drill'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/security/drill-results', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_security_drill_results'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/containment/status', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_containment_status'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/containment/toggle', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'toggle_containment'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/correlation/hierarchy', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_correlation_hierarchy'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/activity-logs', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_activity_logs'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/activity-logs/verify', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'verify_activity_logs_integrity'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/activity-logs/export', [
            'methods'             => ['GET', 'POST'],
            'callback'            => [self::class, 'export_activity_logs'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/activity-logs/prune', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'prune_activity_logs'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/activity-logs/acknowledge-tamper', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'acknowledge_activity_tamper_alert'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/wizard/status', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_wizard_status'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/wizard/save', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'save_wizard_settings'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/modules/ecosystem', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_modules_ecosystem'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/modules/toggle', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'toggle_ecosystem_module'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/system/doctor', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_system_doctor'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/system/doctor/check', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'run_single_doctor_check'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/system/doctor/fix', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'fix_doctor_check'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/system/doctor/convert-options-innodb', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'convert_options_table_to_innodb'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/system/conflict-check/fix', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'fix_conflict_check'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/system/diagnostic-export', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'export_diagnostic_bundle'],
            'permission_callback' => $permission,
        ]);
    }

    /**
     * Run doctor diagnostics and return health report.
     */
    public static function get_system_doctor(): \WP_REST_Response {
        $report = \WebCareProScanner\System\SystemDoctor::run_diagnostics();
        return new \WP_REST_Response(['success' => true, 'report' => $report], 200);
    }

    /**
     * Re-run a single Core Infrastructure Health Check alongside the refreshed Doctor report.
     */
    public static function run_single_doctor_check(\WP_REST_Request $request): \WP_REST_Response {
        $params = $request->get_json_params();
        if (!is_array($params) || empty($params)) {
            $params = $request->get_params();
        }
        $check_id = sanitize_key((string) ($params['check_id'] ?? ''));
        if ($check_id === '') {
            return new \WP_REST_Response([
                'success' => false,
                'code'    => 'missing_check_id',
                'message' => __('Diagnostic check ID is required.', 'webcare-pro-security'),
            ], 400);
        }

        $res = \WebCareProScanner\System\SystemDoctor::run_single_check($check_id);
        return new \WP_REST_Response($res, 200);
    }

    /**
     * Apply an individual 1-click Doctor remediation action.
     */
    public static function fix_doctor_check(\WP_REST_Request $request): \WP_REST_Response {
        if (!current_user_can('manage_options')) {
            return new \WP_REST_Response([
                'success' => false,
                'code'    => 'rest_forbidden',
                'message' => __('Administrator privileges are required to apply infrastructure fixes.', 'webcare-pro-security'),
            ], 403);
        }

        $params = $request->get_json_params();
        if (!is_array($params) || empty($params)) {
            $params = $request->get_params();
        }
        $fix_action = sanitize_key((string) ($params['fix_action'] ?? ($params['action'] ?? '')));
        if ($fix_action === '') {
            return new \WP_REST_Response([
                'success' => false,
                'code'    => 'missing_fix_action',
                'message' => __('Fix action identifier is required.', 'webcare-pro-security'),
            ], 400);
        }

        if ($fix_action === 'convert_options_innodb') {
            return self::convert_options_table_to_innodb();
        }

        $filesystem_or_cron_actions = ['fix_vault_permissions', 'fix_log_guards', 'trigger_cron_recovery'];
        if (is_multisite() && in_array($fix_action, $filesystem_or_cron_actions, true) && !current_user_can('manage_network')) {
            return new \WP_REST_Response([
                'success' => false,
                'code'    => 'rest_forbidden',
                'message' => __('Network Administrator privileges are required to modify server-wide vault or cron state.', 'webcare-pro-security'),
            ], 403);
        }

        $res    = \WebCareProScanner\System\SystemDoctor::apply_fix($fix_action);
        $status = !empty($res['success']) ? 200 : ((int) ($res['status'] ?? 500));
        unset($res['status']);
        return new \WP_REST_Response($res, $status);
    }

    /**
     * Explicitly convert the WordPress options table to InnoDB storage engine after admin confirmation.
     */
    public static function convert_options_table_to_innodb(): \WP_REST_Response {
        if (!current_user_can('manage_options') || (is_multisite() && !current_user_can('manage_network'))) {
            return new \WP_REST_Response([
                'success' => false,
                'code'    => 'rest_forbidden',
                'message' => __('Administrator or Network Administrator privileges are required to alter database table storage engines.', 'webcare-pro-security'),
            ], 403);
        }

        $wpdb = $GLOBALS['wpdb'] ?? null;
        if (!is_object($wpdb) || empty($wpdb->options) || !is_string($wpdb->options) || !$wpdb instanceof \wpdb) {
            return new \WP_REST_Response([
                'success' => false,
                'code'    => 'invalid_options_table',
                'message' => __('WordPress options table identifier could not be resolved safely.', 'webcare-pro-security'),
            ], 500);
        }

        // Strict identifier validation before ALTER TABLE (strips backticks only when syntactically valid)
        $raw_table = trim((string) $wpdb->options, "` \t\r\n\0");
        if ($raw_table === '' || preg_match('/^(?:[A-Za-z0-9_$-]+\.)?[A-Za-z0-9_$-]+$/', $raw_table) !== 1) {
            return new \WP_REST_Response([
                'success' => false,
                'code'    => 'invalid_options_table',
                'message' => __('WordPress options table identifier contains unexpected characters.', 'webcare-pro-security'),
            ], 400);
        }

        $before_engine = \WebCareProScanner\System\SettingsManager::detect_options_table_engine();
        if (is_string($before_engine) && strcasecmp($before_engine, 'InnoDB') === 0) {
            return new \WP_REST_Response([
                'success' => true,
                'message' => __('WordPress options table is already running InnoDB.', 'webcare-pro-security'),
                'report'  => \WebCareProScanner\System\SystemDoctor::run_diagnostics(),
            ], 200);
        }

        $safe_ident = str_contains($raw_table, '.')
            ? implode('.', array_map(static fn(string $p): string => "`{$p}`", explode('.', $raw_table, 2)))
            : "`{$raw_table}`";

        $wpdb->last_error = '';
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $altered = $wpdb->query("ALTER TABLE {$safe_ident} ENGINE=InnoDB");
        \WebCareProScanner\System\SettingsManager::reset_storage_engine_cache();

        if ($altered === false || !\WebCareProScanner\System\SettingsManager::is_options_table_innodb()) {
            $err_detail = !empty($wpdb->last_error) ? ' (' . sanitize_text_field((string) $wpdb->last_error) . ')' : '';
            return new \WP_REST_Response([
                'success' => false,
                'code'    => 'engine_conversion_failed',
                'message' => sprintf(
                    /* translators: 1: Options table name, 2: Optional database error detail */
                    __('Could not convert %1$s to InnoDB automatically%2$s. Please run ALTER TABLE %1$s ENGINE=InnoDB; from your hosting database panel.', 'webcare-pro-security'),
                    $raw_table,
                    $err_detail
                ),
            ], 500);
        }

        return new \WP_REST_Response([
            'success' => true,
            'message' => sprintf(
                /* translators: %s: Options table name */
                __('Converted %s to InnoDB successfully. Atomic security settings writes are now enabled.', 'webcare-pro-security'),
                $raw_table
            ),
            'report'  => \WebCareProScanner\System\SystemDoctor::run_diagnostics(),
        ], 200);
    }

    /**
     * Export DLP-redacted diagnostic bundle JSON.
     */
    public static function export_diagnostic_bundle(): \WP_REST_Response {
        $bundle = \WebCareProScanner\System\SystemDoctor::build_redacted_diagnostic_bundle();
        if (is_wp_error($bundle)) {
            return new \WP_REST_Response([
                'success' => false,
                'message' => $bundle->get_error_message(),
                'code'    => $bundle->get_error_code(),
            ], 500);
        }
        return new \WP_REST_Response(['success' => true, 'bundle' => $bundle], 200);
    }

    /**
     * Run read-only Plugin Compatibility & Conflict Check.
     */
    public static function run_conflict_check(\WP_REST_Request $request): \WP_REST_Response {
        if (!class_exists(\WebCareProScanner\System\PluginConflictChecker::class)) {
            return new \WP_REST_Response([
                'success' => false,
                'message' => __('Plugin conflict checker is unavailable.', 'webcare-pro-security'),
            ], 500);
        }

        return new \WP_REST_Response(\WebCareProScanner\System\PluginConflictChecker::run_check(), 200);
    }

    /**
     * Apply a reviewed WebCare Pro change to the settings version shown to the owner.
     */
    public static function fix_conflict_check(\WP_REST_Request $request): \WP_REST_Response {
        if (!current_user_can('manage_options')) {
            return new \WP_REST_Response([
                'success' => false,
                'code'    => 'rest_forbidden',
                'message' => __('Administrator privileges are required to apply compatibility fixes.', 'webcare-pro-security'),
            ], 403);
        }

        if (!class_exists(\WebCareProScanner\System\PluginConflictChecker::class)) {
            return new \WP_REST_Response([
                'success' => false,
                'message' => __('Plugin conflict checker is unavailable.', 'webcare-pro-security'),
            ], 500);
        }

        $params = $request->get_json_params();
        $fix_action = is_array($params) && is_string($params['fix_action'] ?? null) ? sanitize_key($params['fix_action']) : '';
        $expected = self::expected_settings_revision($request);
        if ($fix_action === '' || $expected === null || $expected < 0) {
            return new \WP_REST_Response([
                'success' => false,
                'code'    => 'missing_compatibility_review',
                'message' => __('Choose a suggested change and review the saved settings first.', 'webcare-pro-security'),
            ], 400);
        }

        $res    = \WebCareProScanner\System\PluginConflictChecker::apply_fix($fix_action, $expected);
        $status = !empty($res['success']) ? 200 : ((int) ($res['status'] ?? 500));
        unset($res['status']);
        return new \WP_REST_Response($res, $status);
    }

    /**
     * Retrieve status and environmental signals for the Onboarding Protection Wizard.
     *
     * @param \WP_REST_Request $request
     * @return \WP_REST_Response
     */
    public static function get_wizard_status(\WP_REST_Request $request) {
        $client_ip = \WebCareProScanner\Firewall\FirewallEngine::get_client_ip();
        
        // Detect live Cloudflare edge proxy
        $is_cloudflare = !empty($_SERVER['HTTP_CF_RAY']) || !empty($_SERVER['HTTP_CF_CONNECTING_IP']);
        $cf_ray = !empty($_SERVER['HTTP_CF_RAY']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_CF_RAY'])) : '';

        // Detect archetype
        $archetype = 'business';
        $saved_archetype = get_option('webcareproscan_site_archetype');
        if (!empty($saved_archetype) && in_array($saved_archetype, ['ecommerce', 'membership', 'business', 'blog'], true)) {
            $archetype = $saved_archetype;
        } elseif (class_exists('WooCommerce')) {
            $archetype = 'ecommerce';
        } elseif (class_exists('MemberPress') || class_exists('LearnDash_Settings_Section') || class_exists('LifterLMS')) {
            $archetype = 'membership';
        }

        $global_settings = class_exists('\WebCareProScanner\System\SettingsManager')
            ? \WebCareProScanner\System\SettingsManager::get_settings()
            : [];

        $site_host = wp_parse_url(home_url(), PHP_URL_HOST) ?: '';
        $root_domain = class_exists('\WebCareProScanner\Cloudflare\CloudflareService')
            ? \WebCareProScanner\Cloudflare\CloudflareService::extract_root_domain($site_host)
            : $site_host;

        $server_info = class_exists('\WebCareProScanner\System\ServerInfo')
            ? \WebCareProScanner\System\ServerInfo::get_info(false)
            : null;

        $active_plugin_slugs = class_exists('\WebCareProScanner\Firewall\FirewallEngine')
            ? \WebCareProScanner\Firewall\FirewallEngine::get_active_plugin_slugs()
            : [];

        // Check if Cloudflare token is stored
        $cf_token_saved = !empty($global_settings['has_cloudflare_key']) || !empty($global_settings['cloudflare_api_token']);
        $cf_zone_id     = (string) ($global_settings['cloudflare_zone_id'] ?? get_option('webcareproscan_cf_zone_id', ''));
        $cloudflare_status = [
            'has_saved_token' => $cf_token_saved,
            'zone_id'         => $cf_zone_id,
            'is_active'       => $is_cloudflare,
        ];

        // Check Preload Micro-WAF status
        $preload_waf_status = [
            'is_active'        => false,
            'is_installed'     => false,
            'is_compiled'      => false,
            'auto_prepend_ini' => (string) ini_get('auto_prepend_file'),
            'compiled_file'    => '',
            'target_info'      => null,
        ];
        if (class_exists('\\WebCareProScanner\\Firewall\\MicroWafCompiler')) {
            $mw_stat = \WebCareProScanner\Firewall\MicroWafCompiler::get_status();
            $preload_waf_status['is_compiled']      = !empty($mw_stat['is_compiled']);
            $preload_waf_status['is_installed']     = !empty($mw_stat['installed']);
            $preload_waf_status['is_active']        = !empty($mw_stat['is_active']);
            $preload_waf_status['compiled_file']    = (string) ($mw_stat['compiled_file'] ?? '');
            $preload_waf_status['target_info']      = $mw_stat['target_info'] ?? null;
            $preload_waf_status['auto_prepend_ini'] = $mw_stat['auto_prepend_ini'] ?? $preload_waf_status['auto_prepend_ini'];
        }

        // Outbound Egress status
        $egress_status = [];
        if (class_exists('\\WebCareProScanner\\Firewall\\OutboundEgressFirewall')) {
            $egress_status = \WebCareProScanner\Firewall\OutboundEgressFirewall::get_status();
        }

        // Live Affiliate Ecosystem Detection & Zero-Waste Auto-Sync BEFORE reading saved WAF state
        $affiliate_telemetry = ['is_active' => false, 'plugins' => [], 'themes' => [], 'summary' => 'No affiliate ecosystem detected'];
        if (class_exists('\\WebCareProScanner\\Firewall\\Core\\AffiliateSecurityEngine')) {
            \WebCareProScanner\Firewall\Core\AffiliateSecurityEngine::invalidate_detection_cache();
            $affiliate_telemetry = \WebCareProScanner\Firewall\Core\AffiliateSecurityEngine::get_detected_ecosystem();
        }

        // Stack Profile & Capabilities (Capture fresh live stack snapshot so newly activated plugins appear immediately)
        $stack_snapshot = [];
        $caf_status = [
            'active_profile'      => 'balanced',
            'recommended_profile' => 'balanced',
        ];
        if (class_exists('\\WebCareProScanner\\Firewall\\CAF\\AdaptiveFirewallAdvisor')) {
            $advisor = new \WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor();
            $snapshot_obj = $advisor->capture_stack_snapshot();
            $stack_snapshot = $snapshot_obj->to_array();
            $rec_matrix = $advisor->get_recommendations_matrix($snapshot_obj);
            $caf_status['active_profile']      = $rec_matrix['current_profile'] ?? 'balanced';
            $caf_status['recommended_profile'] = $rec_matrix['recommended_profile'] ?? 'balanced';
        }
        $capability_profile = [];
        if (class_exists('\\WebCareProScanner\\Advisor\\SiteCapabilityProfiler')) {
            $capability_profile = \WebCareProScanner\Advisor\SiteCapabilityProfiler::profile();
        }

        // Synchronize Smart Rules defaults with active plugins/themes & compute UI payload BEFORE building final response
        $smart_rules_payload = class_exists('\\WebCareProScanner\\Advisor\\SmartRuleCatalog')
            ? \WebCareProScanner\Advisor\SmartRuleCatalog::get_ui_payload($global_settings)
            : null;

        // Refresh global/WAF settings after auto-sync so Wizard UI receives synced Smart Rules & waf_affiliate_* state
        $waf_settings = get_option('webcareproscan_waf_settings', []);
        if (!is_array($waf_settings)) {
            $waf_settings = [];
        }
        if (class_exists('\WebCareProScanner\System\SettingsManager')) {
            \WebCareProScanner\System\SettingsManager::reset_settings_cache();
            $global_settings = \WebCareProScanner\System\SettingsManager::get_settings();
        }
        foreach ([
            'waf_ecommerce_safe_mode',
            'waf_forms_safe_mode',
            'form_spam_protection_enabled',
            'waf_allow_page_builders',
            'waf_allow_jetpack_xmlrpc',
            'waf_allow_central_management',
            'waf_nextgen_checkout_skimmer_enabled',
            'waf_nextgen_modern_api_enabled',
            'waf_nextgen_graphql_block_introspection',
            'waf_nextgen_graphql_max_depth',
            'waf_nextgen_graphql_max_batch',
            'waf_woo_carding_protection',
            'waf_woo_checkout_max_attempts',
            'waf_woo_carding_lockout_duration',
            'waf_woo_coupon_protection',
            'waf_woo_coupon_max_failures',
            'waf_woo_coupon_lockout_duration',
            'waf_woo_registration_protection',
            'waf_woo_reg_max_per_ip',
            'waf_woo_reg_window_hours',
            'waf_woo_reg_block_disposable_emails',
            'waf_woo_cart_flood_protection',
            'waf_woo_max_cart_items',
            'waf_woo_add_to_cart_rate_limit',
            'waf_woo_scraping_protection',
            'waf_woo_scraping_max_requests',
            'waf_woo_scraping_lockout_duration',
            'waf_affiliate_shield_enabled',
            'waf_affiliate_max_clicks_min',
            'waf_affiliate_anti_injection',
            'waf_affiliate_reg_spam_protection',
            'waf_affiliate_direct_link_armor',
            'waf_affiliate_cookie_stuffing_armor',
            'waf_affiliate_enum_protection',
            'waf_affiliate_enum_max_ids_min',
            'waf_affiliate_self_referral_guard',
            'waf_affiliate_payout_abuse_guard',
        ] as $smart_sync_key) {
            if (isset($global_settings[$smart_sync_key])) {
                $waf_settings[$smart_sync_key] = $global_settings[$smart_sync_key];
            }
        }

        $waf_settings['waf_enabled'] = !empty($global_settings['waf_enabled']);
        $waf_settings['waf_mode'] = $global_settings['waf_mode'] ?? 'disabled';
        // Strip all Vaulted credentials & secret tokens via centralized UI masker
        $safe_settings = \WebCareProScanner\System\SettingsManager::get_settings_for_ui($global_settings);

        // PHP Extension & Server Requirement Gate
        $php_ver = PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION;
        $extensions_checklist = [
            [
                'id'       => 'json',
                'name'     => 'JSON Serialization',
                'tier'     => 'critical',
                'loaded'   => extension_loaded('json'),
                'purpose'  => __('REST API & Vault manifest serialization', 'webcare-pro-security'),
                'pkg_deb'  => "php{$php_ver}-json",
                'pkg_rpm'  => 'php-json',
            ],
            [
                'id'       => 'mbstring',
                'name'     => 'Multibyte String (mbstring)',
                'tier'     => 'critical',
                'loaded'   => extension_loaded('mbstring'),
                'purpose'  => __('Multi-byte UTF-8 evasion normalization in WAF', 'webcare-pro-security'),
                'pkg_deb'  => "php{$php_ver}-mbstring",
                'pkg_rpm'  => 'php-mbstring',
            ],
            [
                'id'       => 'openssl',
                'name'     => 'OpenSSL Cryptography',
                'tier'     => 'critical',
                'loaded'   => extension_loaded('openssl'),
                'purpose'  => __('Cryptographic HMAC ledger signatures & TLS inspection', 'webcare-pro-security'),
                'pkg_deb'  => "php{$php_ver}-openssl",
                'pkg_rpm'  => 'php-openssl',
            ],
            [
                'id'       => 'curl',
                'name'     => 'Client URL Library (cURL)',
                'tier'     => 'critical',
                'loaded'   => extension_loaded('curl'),
                'purpose'  => __('Cloudflare API sync, webhook dispatch & CVE signature updates', 'webcare-pro-security'),
                'pkg_deb'  => "php{$php_ver}-curl",
                'pkg_rpm'  => 'php-curl',
            ],
            [
                'id'       => 'tokenizer',
                'name'     => 'PHP Tokenizer & AST',
                'tier'     => 'critical',
                'loaded'   => extension_loaded('tokenizer') || function_exists('token_get_all'),
                'purpose'  => __('Required for PHP AST behavioral code analysis', 'webcare-pro-security'),
                'pkg_deb'  => "php{$php_ver}-tokenizer",
                'pkg_rpm'  => 'php-tokenizer',
            ],
            [
                'id'       => 'sodium',
                'name'     => 'Libsodium (AEAD)',
                'tier'     => 'recommended',
                'loaded'   => extension_loaded('sodium'),
                'purpose'  => __('Hardware-accelerated AEAD encryption for Secret Vault', 'webcare-pro-security'),
                'pkg_deb'  => "php{$php_ver}-sodium",
                'pkg_rpm'  => 'php-sodium',
            ],
            [
                'id'       => 'zip',
                'name'     => 'ZipArchive Engine',
                'tier'     => 'recommended',
                'loaded'   => extension_loaded('zip'),
                'purpose'  => __('Safe quarantine packaging & core repair backups', 'webcare-pro-security'),
                'pkg_deb'  => "php{$php_ver}-zip",
                'pkg_rpm'  => 'php-zip',
            ],
            [
                'id'       => 'zlib',
                'name'     => 'Zlib Compression',
                'tier'     => 'recommended',
                'loaded'   => extension_loaded('zlib'),
                'purpose'  => __('Compressed .intel.gz and .manifest.gz vault shards', 'webcare-pro-security'),
                'pkg_deb'  => "php{$php_ver}-zlib",
                'pkg_rpm'  => 'php-zlib',
            ],
            [
                'id'       => 'intl',
                'name'     => 'Internationalization (intl)',
                'tier'     => 'recommended',
                'loaded'   => extension_loaded('intl'),
                'purpose'  => __('IDN Punycode homograph phishing detection', 'webcare-pro-security'),
                'pkg_deb'  => "php{$php_ver}-intl",
                'pkg_rpm'  => 'php-intl',
            ],
            [
                'id'       => 'image',
                'name'     => 'Image Processing (GD / Imagick)',
                'tier'     => 'recommended',
                'loaded'   => extension_loaded('gd') || extension_loaded('imagick'),
                'purpose'  => __('Polyglot image upload payload inspection', 'webcare-pro-security'),
                'pkg_deb'  => "php{$php_ver}-gd",
                'pkg_rpm'  => 'php-gd',
            ],
            [
                'id'       => 'opcache',
                'name'     => 'Zend OPcache',
                'tier'     => 'runtime',
                'loaded'   => extension_loaded('Zend OPcache'),
                'purpose'  => __('Bytecode caching for the early firewall', 'webcare-pro-security'),
                'pkg_deb'  => "php{$php_ver}-opcache",
                'pkg_rpm'  => 'php-opcache',
            ],
        ];

        $missing_deb = [];
        $missing_rpm = [];
        $missing_critical = [];
        $missing_recommended = [];

        foreach ($extensions_checklist as $ext) {
            if (!$ext['loaded']) {
                if ($ext['tier'] === 'critical') {
                    $missing_critical[] = $ext['name'];
                } elseif ($ext['tier'] === 'recommended') {
                    $missing_recommended[] = $ext['name'];
                }
                $missing_deb[] = $ext['pkg_deb'];
                $missing_rpm[] = $ext['pkg_rpm'];
            }
        }

        $apt_cmd = !empty($missing_deb)
            ? "sudo apt update && sudo apt install -y " . implode(' ', array_unique($missing_deb)) . " && sudo systemctl restart php{$php_ver}-fpm"
            : "sudo apt update && sudo apt install -y php{$php_ver}-mbstring php{$php_ver}-curl php{$php_ver}-zip && sudo systemctl restart php{$php_ver}-fpm";

        $dnf_cmd = !empty($missing_rpm)
            ? "sudo dnf install -y " . implode(' ', array_unique($missing_rpm)) . " && sudo systemctl restart php-fpm"
            : "sudo dnf install -y php-mbstring php-curl php-zip && sudo systemctl restart php-fpm";

        $memory_limit_str = (string) ini_get('memory_limit');
        $memory_limit_bytes = wp_convert_hr_to_bytes($memory_limit_str);
        $is_memory_sufficient = ($memory_limit_str === '-1' || $memory_limit_bytes === -1 || $memory_limit_bytes >= 134217728); // >= 128MB or unlimited

        $upload_dir_info = wp_upload_dir();
        $upload_dir_writable = !empty($upload_dir_info['basedir']) && wp_is_writable($upload_dir_info['basedir']);

        $php_extension_gate = [
            'php_version'          => PHP_VERSION,
            'extensions'           => $extensions_checklist,
            'all_critical_met'     => empty($missing_critical),
            'missing_critical'     => $missing_critical,
            'missing_recommended'  => $missing_recommended,
            'memory_limit'         => $memory_limit_str,
            'is_memory_sufficient' => $is_memory_sufficient,
            'max_execution_time'   => (int) ini_get('max_execution_time'),
            'upload_dir_writable'  => $upload_dir_writable,
            'commands'             => [
                'apt'    => $apt_cmd,
                'dnf'    => $dnf_cmd,
                'cpanel' => __('cPanel → Software → Select PHP Version → Extensions', 'webcare-pro-security'),
                'plesk'  => __('Plesk → Tools & Settings → PHP Settings → Select Version → Extensions', 'webcare-pro-security'),
            ],
        ];

        // Server Security Config & Nginx/Apache Armor Status
        $server_security_data = null;
        if (!class_exists('\\WebCareProScanner\\Firewall\\ServerSecurityEngine')) {
            $sse_file = WEBCAREPROSCAN_PATH . 'includes/Firewall/ServerSecurityEngine.php';
            if (file_exists($sse_file)) {
                require_once $sse_file;
            }
        }
        if (class_exists('\\WebCareProScanner\\Firewall\\ServerSecurityEngine')) {
            $sse_opts = \WebCareProScanner\Firewall\ServerSecurityEngine::get_options();
            $server_security_data = [
                'options'            => $sse_opts,
                'file_info'          => \WebCareProScanner\Firewall\ServerSecurityEngine::get_file_info(),
                'nginx_content'      => \WebCareProScanner\Firewall\ServerSecurityEngine::generate_nginx_config($sse_opts),
                'nginx_http_content' => \WebCareProScanner\Firewall\ServerSecurityEngine::generate_nginx_http_config($sse_opts),
            ];
        }

        // Behavioral Vault & Modular Rules Summary
        $modular_vault_summary = class_exists('\\WebCareProScanner\\Firewall\\CustomRules\\BehavioralVaultManager')
            ? \WebCareProScanner\Firewall\CustomRules\BehavioralVaultManager::get_vault_summary()
            : null;

        $modular_rules = class_exists('\\WebCareProScanner\\Firewall\\CustomRules\\ModularFirewallSynthesizer')
            ? \WebCareProScanner\Firewall\CustomRules\ModularFirewallSynthesizer::get_active_rules()
            : [];

        $modular_rules_summary = [
            'total'    => count($modular_rules),
            'enforced' => count(array_filter($modular_rules, fn($r) => ($r['current_mode'] ?? '') === 'enforce')),
            'monitor'  => count(array_filter($modular_rules, fn($r) => ($r['current_mode'] ?? '') === 'monitor')),
            'off'      => count(array_filter($modular_rules, fn($r) => ($r['current_mode'] ?? '') === 'off')),
        ];

        $allowlist = self::get_canonical_wizard_whitelist_payload($client_ip);
        $progress = WizardProgress::read();
        return new \WP_REST_Response([
            'success'               => true,
            'client_ip'             => $client_ip,
            'is_whitelisted'        => $allowlist['is_whitelisted'],
            'ip_whitelist'          => $allowlist['ip_whitelist'],
            'whitelist_snapshot'    => $allowlist['whitelist_snapshot'],
            'is_cloudflare_active'  => $is_cloudflare,
            'cf_ray'                => $cf_ray,
            'site_name'             => get_bloginfo('name'),
            'site_domain'           => $site_host,
            'root_domain'           => $root_domain,
            'detected_archetype'    => $archetype,
            'wizard_completed'      => (bool) get_option('webcareproscan_wizard_completed', false),
            'wizard_current_step'   => $progress['next'],
            'wizard_mode'           => $progress['mode'],
            'wizard_revision'       => $progress['revision'],
            'privacy_strict_local_mode' => \WebCareProScanner\Core\PrivacyGate::is_strict_local_mode($global_settings),
            'wizard_saved_steps'    => $progress['saved'],
            'waf_settings'          => $waf_settings,
            'server_info'           => $server_info,
            'active_plugin_slugs'   => $active_plugin_slugs,
            'scan_schedule'         => !empty($global_settings['schedule_enabled'])
                ? ($global_settings['schedule_frequency'] ?? 'daily')
                : 'manual',
            'cloudflare_status'     => $cloudflare_status,
            'preload_waf'           => $preload_waf_status,
            'server_security'       => $server_security_data,
            'egress_status'         => $egress_status,
            'stack_snapshot'        => $stack_snapshot,
            'affiliate_telemetry'   => $affiliate_telemetry,
            'caf_status'            => $caf_status,
            'capability_profile'    => $capability_profile,
            'php_extension_gate'    => $php_extension_gate,
            'modular_vault_summary' => $modular_vault_summary,
            'modular_rules_summary' => $modular_rules_summary,
            'smart_rules'           => $smart_rules_payload,
            'settings'              => $safe_settings,
        ], 200);
    }

    private static function is_valid_ip_or_cidr(string $candidate): bool {
        $candidate = trim($candidate);
        if ($candidate === '') {
            return false;
        }
        if (filter_var($candidate, FILTER_VALIDATE_IP)) {
            return true;
        }
        if (!str_contains($candidate, '/')) {
            return false;
        }
        [$subnet, $mask] = array_pad(explode('/', $candidate, 2), 2, '');
        if ($subnet === '' || $mask === '' || !ctype_digit($mask)) {
            return false;
        }
        $mask_int = (int) $mask;
        if (filter_var($subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return $mask_int >= 0 && $mask_int <= 32;
        }
        if (filter_var($subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            return $mask_int >= 0 && $mask_int <= 128;
        }
        return false;
    }

    /**
     * Build Step 4 whitelist response arrays directly from canonical firewall storage.
     *
     * @return array{is_whitelisted: bool, ip_whitelist: array<int, array<string, string>>, waf_whitelisted_ips: string, whitelist_snapshot: string}
     */
    private static function get_canonical_wizard_whitelist_payload(string $client_ip): array {
        $settings    = class_exists('\WebCareProScanner\System\SettingsManager') ? \WebCareProScanner\System\SettingsManager::get_settings() : [];
        $raw_text    = trim((string) ($settings['waf_whitelisted_ips'] ?? ''));
        $lines       = array_values(array_filter(array_map('trim', explode("\n", str_replace("\r", '', $raw_text)))));
        $is_owner_in = in_array($client_ip, $lines, true);
        $all         = class_exists('\WebCareProScanner\Firewall\FirewallEngine') ? \WebCareProScanner\Firewall\FirewallEngine::get_all_whitelisted_ips() : [];
        $entries     = [];

        foreach ($all as $item) {
            if (!is_array($item) || empty($item['ip'])) {
                continue;
            }
            $ip = trim((string) $item['ip']);
            if ($ip === '' || $ip === $client_ip) {
                continue;
            }
            $entries[] = [
                'ip'         => $ip,
                'label'      => (string) ($item['reason'] ?? __('Allowlisted Address', 'webcare-pro-security')),
                'created_at' => (string) ($item['added_at'] ?? ''),
            ];
        }

        return [
            'is_whitelisted'      => $is_owner_in,
            'ip_whitelist'        => $entries,
            'waf_whitelisted_ips' => $raw_text,
            'whitelist_snapshot' => hash('sha256', (string) wp_json_encode([$client_ip, $raw_text, $entries])),
        ];
    }

    /**
     * Validate setup choices and acknowledge progress only after persistence succeeds.
     *
     * @param \WP_REST_Request $request
     * @return \WP_REST_Response|\WP_Error
     */
    public static function save_wizard_settings(\WP_REST_Request $request): \WP_REST_Response|\WP_Error {
        $params = $request->get_json_params() ?: [];
        $is_whitelist_only = ($params['whitelist_only'] ?? false) === true;
        if (!$is_whitelist_only && (array_key_exists('whitelist_ip', $params) || array_key_exists('ip_whitelist_entries', $params))) {
            return new \WP_Error('wizard_allowlist_separate', __('Save address exceptions separately from setup.', 'webcare-pro-security'), ['status' => 400]);
        }
        if ((array_key_exists('scan_schedule', $params) && !in_array($params['scan_schedule'], ['hourly', 'twicedaily', 'daily', 'weekly', 'manual'], true))
            || (isset($params['archetype']) && !in_array($params['archetype'], ['ecommerce', 'membership', 'business', 'blog'], true))
            || (isset($params['firewall_settings']['waf_mode']) && !in_array($params['firewall_settings']['waf_mode'], ['enabled', 'learning'], true))) {
            return new \WP_Error('wizard_choice', __('Choose a valid profile, firewall mode and scan schedule.', 'webcare-pro-security'), ['status' => 400]);
        }
        $progress = null;
        $final = false;
        if (!$is_whitelist_only && (isset($params['wizard_mode']) || isset($params['current_step']))) {
            $progress = WizardProgress::prepare($params);
            if ($progress instanceof \WP_Error) {
                return $progress;
            }
            $final = $params['is_intermediate_step'] === false;
        }
        $save_error = static fn(): \WP_Error => new \WP_Error(
            'wizard_save_incomplete',
            __('Setup could not confirm all changes. Your draft is still here. Check the saved settings before retrying.', 'webcare-pro-security'),
            ['status' => 503]
        );

        // Suppress fragmented option watcher entries so wizard produces 1 clean consolidated event
        if (class_exists('\\WebCareProScanner\\System\\WebCareActivityLogger')) {
            \WebCareProScanner\System\WebCareActivityLogger::$suppress_option_watcher = true;
        }

        try {
            // 1. Whitelist Owner IP & Multi-IP/CIDR Entries (canonical SettingsManager + FirewallEngine storage)
            $client_ip = \WebCareProScanner\Firewall\FirewallEngine::get_client_ip();
            if ($is_whitelist_only) {
                $invalid = new \WP_Error('invalid_allowlist', __('Review the address list. Check for duplicates, invalid addresses or overly broad ranges.', 'webcare-pro-security'), ['status' => 400]);
                if (!is_bool($params['whitelist_ip'] ?? null) || !is_array($params['ip_whitelist_entries'] ?? null)
                    || !array_is_list($params['ip_whitelist_entries']) || count($params['ip_whitelist_entries']) > 256
                    || ($params['whitelist_ip'] && !filter_var($client_ip, FILTER_VALIDATE_IP))) {
                    return $invalid;
                }
                $revision = \WebCareProScanner\System\SettingsManager::get_settings_revision();
                $snapshot = self::get_canonical_wizard_whitelist_payload($client_ip);
                if (!is_string($params['whitelist_snapshot'] ?? null)
                    || !hash_equals($snapshot['whitelist_snapshot'], $params['whitelist_snapshot'])) {
                    return new \WP_Error('allowlist_changed', __('Your address or the saved list changed. Reload before making another change.', 'webcare-pro-security'), ['status' => 409]);
                }
                $global_settings = class_exists('\WebCareProScanner\System\SettingsManager')
                    ? \WebCareProScanner\System\SettingsManager::get_settings()
                    : [];
                $existing_raw = trim((string) ($global_settings['waf_whitelisted_ips'] ?? ''));
                $existing_ips = array_values(array_filter(array_map('trim', explode("\n", str_replace("\r", '', $existing_raw)))));
                $existing_meta = \WebCareProScanner\Firewall\FirewallEngine::get_all_whitelist_meta();

                $desired_map = [];
                foreach ($params['ip_whitelist_entries'] as $entry) {
                    if (!is_array($entry) || !is_string($entry['ip'] ?? null) || !is_string($entry['label'] ?? '')) {
                        return $invalid;
                    }
                    $cand = trim($entry['ip']);
                    if ($cand === $client_ip || isset($desired_map[$cand]) || !self::is_valid_ip_or_cidr($cand)
                        || (str_contains($cand, '/') && (int) explode('/', $cand, 2)[1] === 0)
                        || strlen($entry['label'] ?? '') > 250) {
                        return $invalid;
                    }
                    $label = trim(sanitize_text_field($entry['label'] ?? ''));
                    $desired_map[$cand] = $label !== '' ? $label : __('Setup address exception', 'webcare-pro-security');
                }
                if ($params['whitelist_ip']) {
                    $desired_map[$client_ip] = (string) ($existing_meta[$client_ip]['reason'] ?? __('Administrator IP exception (Setup Studio)', 'webcare-pro-security'));
                }

                $new_ip_lines = array_keys($desired_map);
                $current_user = wp_get_current_user();
                $admin_user   = $current_user->exists() ? (string) $current_user->user_login : 'admin';
                $now          = time();

                if (\WebCareProScanner\System\SettingsManager::save_settings_at_revision([
                    'waf_whitelisted_ips' => implode("\n", $new_ip_lines),
                ], $revision) === false) {
                    return $save_error();
                }

                foreach ($existing_ips as $prev_ip) {
                    if (!array_key_exists($prev_ip, $desired_map)) {
                        \WebCareProScanner\Firewall\FirewallEngine::delete_ip_whitelist_meta($prev_ip);
                    }
                }

                foreach ($desired_map as $wl_ip => $wl_reason) {
                    $prev_meta = $existing_meta[$wl_ip] ?? null;
                    if (!is_array($prev_meta) || ($prev_meta['reason'] ?? '') !== $wl_reason) {
                        \WebCareProScanner\Firewall\FirewallEngine::set_ip_whitelist_meta($wl_ip, [
                            'ip'            => $wl_ip,
                            'reason'        => $wl_reason,
                            'added_at'      => is_array($prev_meta) && !empty($prev_meta['added_at']) ? (int) $prev_meta['added_at'] : $now,
                            'added_by'      => is_array($prev_meta) && !empty($prev_meta['added_by']) ? (string) $prev_meta['added_by'] : $admin_user,
                            'type'          => is_array($prev_meta) && !empty($prev_meta['type']) ? (string) $prev_meta['type'] : 'manual_admin',
                            'scope'         => is_array($prev_meta) && !empty($prev_meta['scope']) ? (string) $prev_meta['scope'] : 'global',
                            'allowed_rules' => is_array($prev_meta) && !empty($prev_meta['allowed_rules']) ? (array) $prev_meta['allowed_rules'] : [],
                            'allowed_cats'  => is_array($prev_meta) && !empty($prev_meta['allowed_cats']) ? (array) $prev_meta['allowed_cats'] : [],
                            'endpoint'      => is_array($prev_meta) && !empty($prev_meta['endpoint']) ? (string) $prev_meta['endpoint'] : '',
                            'expires_at'    => is_array($prev_meta) && isset($prev_meta['expires_at']) ? (int) $prev_meta['expires_at'] : 0,
                        ]);
                    }
                }

                $wl_payload = self::get_canonical_wizard_whitelist_payload($client_ip);
                if ($wl_payload['waf_whitelisted_ips'] !== implode("\n", $new_ip_lines)
                    || $wl_payload['is_whitelisted'] !== $params['whitelist_ip']) {
                    return $save_error();
                }
                return new \WP_REST_Response(array_merge([
                    'success' => true,
                    'message' => __('IP whitelist synchronized with Firewall Rules.', 'webcare-pro-security'),
                ], $wl_payload), 200);
            }

            // 2. Archetype & Profile
            $archetype = sanitize_key($params['archetype'] ?? 'business');
            update_option('webcareproscan_site_archetype', $archetype, false);
            if (get_option('webcareproscan_site_archetype') !== $archetype) {
                return $save_error();
            }

            // 3. Firewall Toggles & Archetype Smart Rules
            $waf_settings = get_option('webcareproscan_waf_settings', []);
            if (!is_array($waf_settings)) {
                $waf_settings = [];
            }
            $firewall_payload = [];

            if (isset($params['firewall_settings']) && is_array($params['firewall_settings'])) {
                $fs = $params['firewall_settings'];

                $bool_waf_keys = [
                    'waf_block_uploads_exec',
                    'waf_enable_brute_force_shield', 'waf_enable_virtual_patching',
                    'waf_block_bad_bots', 'waf_rasp_enabled', 'waf_allow_seo_bots',
                    'waf_caf_block_inactive_plugins', 'waf_caf_lock_dormant_rest',
                    'waf_caf_strict_guest_admin_ajax', 'waf_ecommerce_safe_mode',
                    'waf_forms_safe_mode', 'form_spam_protection_enabled',
                    'waf_allow_page_builders', 'waf_allow_jetpack_xmlrpc', 'waf_allow_central_management',
                    'waf_nextgen_checkout_skimmer_enabled', 'waf_nextgen_modern_api_enabled', 'waf_nextgen_graphql_block_introspection',
                    'waf_woo_carding_protection', 'waf_woo_coupon_protection',
                    'waf_woo_registration_protection', 'waf_woo_reg_block_disposable_emails',
                    'waf_woo_cart_flood_protection', 'waf_woo_scraping_protection',
                    'waf_affiliate_shield_enabled', 'waf_affiliate_anti_injection',
                    'waf_affiliate_reg_spam_protection', 'waf_affiliate_direct_link_armor',
                    'waf_affiliate_cookie_stuffing_armor', 'waf_affiliate_enum_protection',
                    'waf_affiliate_self_referral_guard', 'waf_affiliate_payout_abuse_guard',
                    'waf_affiliate_allow_dynamic_conversion_amount',
                ];
                foreach ($bool_waf_keys as $k) {
                    if (isset($fs[$k])) {
                        $waf_settings[$k] = (bool) $fs[$k];
                    }
                }

                $int_waf_keys = [
                    'waf_max_404_per_minute'             => [5, 200],
                    'waf_lockout_duration_mins'          => [1, 10080],
                    'waf_woo_checkout_max_attempts'      => [2, 20],
                    'waf_woo_carding_lockout_duration'   => [5, 1440],
                    'waf_woo_coupon_max_failures'        => [2, 30],
                    'waf_woo_coupon_lockout_duration'    => [5, 1440],
                    'waf_woo_reg_max_per_ip'             => [1, 20],
                    'waf_woo_reg_window_hours'           => [1, 24],
                    'waf_woo_max_cart_items'             => [5, 500],
                    'waf_woo_add_to_cart_rate_limit'     => [3, 60],
                    'waf_woo_scraping_max_requests'      => [10, 300],
                    'waf_woo_scraping_lockout_duration'  => [5, 1440],
                    'waf_nextgen_graphql_max_depth'      => [2, 20],
                    'waf_nextgen_graphql_max_batch'      => [1, 50],
                    'waf_affiliate_max_clicks_min'       => [3, 300],
                    'waf_affiliate_enum_max_ids_min'     => [3, 50],
                ];
                foreach ($int_waf_keys as $k => $bounds) {
                    if (isset($fs[$k])) {
                        $waf_settings[$k] = max($bounds[0], min($bounds[1], (int) $fs[$k]));
                    }
                }

                // Sync Affiliate Ecosystem opt-out / zero-waste guarantee
                $smart_stack = class_exists('\\WebCareProScanner\\Advisor\\SmartRuleCatalog')
                    ? \WebCareProScanner\Advisor\SmartRuleCatalog::detect_stack()
                    : ['ecosystems' => []];
                $smart_ecosystems = is_array($smart_stack['ecosystems'] ?? null) ? $smart_stack['ecosystems'] : [];

                if (class_exists('\\WebCareProScanner\\Firewall\\Core\\AffiliateSecurityEngine')) {
                    $aff_eco = \WebCareProScanner\Firewall\Core\AffiliateSecurityEngine::get_detected_ecosystem();
                    $aff_active = !empty($aff_eco['is_active']) || !empty($smart_ecosystems['affiliate']['detected']);
                    if ($aff_active) {
                        if (isset($fs['waf_affiliate_shield_enabled'])) {
                            if (empty($fs['waf_affiliate_shield_enabled'])) {
                                update_option(\WebCareProScanner\Firewall\Core\AffiliateSecurityEngine::OPTION_USER_DISABLED, true, false);
                                $waf_settings['waf_affiliate_shield_enabled'] = false;
                            } else {
                                delete_option(\WebCareProScanner\Firewall\Core\AffiliateSecurityEngine::OPTION_USER_DISABLED);
                                $waf_settings['waf_affiliate_shield_enabled'] = true;
                            }
                        } else {
                            $waf_settings['waf_affiliate_shield_enabled'] = !get_option(\WebCareProScanner\Firewall\Core\AffiliateSecurityEngine::OPTION_USER_DISABLED, false);
                            $firewall_payload['waf_affiliate_shield_enabled'] = $waf_settings['waf_affiliate_shield_enabled'];
                        }
                    } else {
                        $waf_settings['waf_affiliate_shield_enabled'] = false;
                        $firewall_payload['waf_affiliate_shield_enabled'] = false;
                    }
                }
                // Disable Form Spam Protection during wizard save only when no form ecosystem is detected unless explicitly enabled
                if (!isset($fs['form_spam_protection_enabled'])) {
                    $cap_profile = class_exists('\\WebCareProScanner\\Advisor\\SiteCapabilityProfiler')
                        ? \WebCareProScanner\Advisor\SiteCapabilityProfiler::profile()
                        : [];
                    $forms_detected = !empty($cap_profile['capabilities']['forms']['detected'])
                        || !empty($smart_ecosystems['forms']['detected']);
                    if (!$forms_detected) {
                        $firewall_payload['form_spam_protection_enabled'] = false;
                    }
                }
                update_option('webcareproscan_waf_settings', $waf_settings, false);
                if (get_option('webcareproscan_waf_settings') !== $waf_settings) {
                    return $save_error();
                }

                // Map high-level wizard switches to exact SettingsManager keys
                if (isset($fs['waf_block_uploads_exec'])) {
                    $firewall_payload['waf_block_malicious_uploads'] = (bool) $fs['waf_block_uploads_exec'];
                    $firewall_payload['waf_block_uploads_php_exec']  = (bool) $fs['waf_block_uploads_exec'];
                }
                if (isset($fs['waf_enable_brute_force_shield'])) {
                    $firewall_payload['login_hardening_enabled'] = (bool) $fs['waf_enable_brute_force_shield'];
                    $firewall_payload['waf_login_rate_limit']    = (bool) $fs['waf_enable_brute_force_shield'];
                    $firewall_payload['waf_disable_xmlrpc']      = (bool) $fs['waf_enable_brute_force_shield'];
                }
                if (isset($fs['waf_enable_virtual_patching'])) {
                    $firewall_payload['waf_block_sqli']          = (bool) $fs['waf_enable_virtual_patching'];
                    $firewall_payload['waf_block_xss']           = (bool) $fs['waf_enable_virtual_patching'];
                    $firewall_payload['waf_block_traversal']     = (bool) $fs['waf_enable_virtual_patching'];
                    $firewall_payload['waf_block_php_injection'] = (bool) $fs['waf_enable_virtual_patching'];
                }
                if (isset($fs['waf_block_bad_bots'])) {
                    $firewall_payload['waf_block_fake_bots']    = (bool) $fs['waf_block_bad_bots'];
                    $firewall_payload['waf_block_404_scanners'] = (bool) $fs['waf_block_bad_bots'];
                }

                // Keep wizard changes within the controls presented on screen.
                foreach (array_merge($bool_waf_keys, array_keys($int_waf_keys)) as $key) {
                    if (isset($fs[$key])) {
                        $firewall_payload[$key] = $waf_settings[$key];
                    }
                }
                if (isset($fs['waf_mode'])) {
                    $current = \WebCareProScanner\System\SettingsManager::get_settings();
                    if (empty($current['waf_enabled']) || $current['waf_mode'] === 'disabled') {
                        return new \WP_Error('wizard_firewall_off', __('Enable the firewall before changing its learning mode.', 'webcare-pro-security'), ['status' => 409]);
                    }
                    $firewall_payload['waf_mode'] = $fs['waf_mode'];
                }
            }

            // Apply Archetype & Hosting-specific Smart Rules & CAF Protection Profile
            $explicit_caf_profile = !empty($params['caf_profile']) ? sanitize_key($params['caf_profile']) : '';
            if (empty($explicit_caf_profile) && !empty($params['scan_memory_safety_envelope']) && $params['scan_memory_safety_envelope'] === 'strict') {
                $explicit_caf_profile = \WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor::PROFILE_CPANEL_SHARED;
            }

            if (!empty($explicit_caf_profile) && class_exists('\\WebCareProScanner\\Firewall\\CAF\\AdaptiveFirewallAdvisor')) {
                $advisor = new \WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor();
                $advisor->apply_profile($explicit_caf_profile);

                if (in_array($explicit_caf_profile, [\WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor::PROFILE_ECOMMERCE_HARDENED, \WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor::PROFILE_HYBRID_PORTAL], true)) {
                    $firewall_payload['waf_ecommerce_safe_mode']         = true;
                    $firewall_payload['waf_woo_carding_protection']      = true;
                    $firewall_payload['waf_woo_coupon_protection']       = true;
                    $firewall_payload['waf_woo_registration_protection'] = true;
                    $firewall_payload['waf_woo_cart_flood_protection']   = true;
                    $firewall_payload['waf_woo_scraping_protection']     = true;
                }
            } elseif ($archetype === 'ecommerce') {
                $firewall_payload['waf_ecommerce_safe_mode']         = true;
                $firewall_payload['waf_woo_carding_protection']      = true;
                $firewall_payload['waf_woo_coupon_protection']       = true;
                $firewall_payload['waf_woo_registration_protection'] = true;
                $firewall_payload['waf_woo_cart_flood_protection']   = true;
                $firewall_payload['waf_woo_scraping_protection']     = true;

                if (class_exists('\\WebCareProScanner\\Firewall\\CAF\\AdaptiveFirewallAdvisor')) {
                    $advisor = new \WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor();
                    $advisor->apply_profile(\WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor::PROFILE_ECOMMERCE_HARDENED);
                }
            } elseif ($archetype === 'membership') {
                $firewall_payload['waf_ecommerce_safe_mode'] = true;

                if (class_exists('\\WebCareProScanner\\Firewall\\CAF\\AdaptiveFirewallAdvisor')) {
                    $advisor = new \WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor();
                    $advisor->apply_profile(\WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor::PROFILE_MEMBERSHIP_LMS);
                }
            } elseif ($archetype === 'community' || $archetype === 'forum') {
                $firewall_payload['waf_ecommerce_safe_mode'] = true;

                if (class_exists('\\WebCareProScanner\\Firewall\\CAF\\AdaptiveFirewallAdvisor')) {
                    $advisor = new \WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor();
                    $advisor->apply_profile(\WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor::PROFILE_COMMUNITY_FORUM);
                }
            } elseif ($archetype === 'hybrid' || $archetype === 'portal') {
                $firewall_payload['waf_ecommerce_safe_mode']         = true;
                $firewall_payload['waf_woo_carding_protection']      = true;
                $firewall_payload['waf_woo_cart_flood_protection']   = true;

                if (class_exists('\\WebCareProScanner\\Firewall\\CAF\\AdaptiveFirewallAdvisor')) {
                    $advisor = new \WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor();
                    $advisor->apply_profile(\WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor::PROFILE_HYBRID_PORTAL);
                }
            } elseif ($archetype === 'business' || $archetype === 'blog') {
                if (class_exists('\\WebCareProScanner\\Firewall\\CAF\\AdaptiveFirewallAdvisor')) {
                    $advisor = new \WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor();
                    $advisor->apply_profile(\WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor::PROFILE_BALANCED);
                }
            }

            // 4. Outbound Egress Settings
            if (isset($params['egress_settings']) && is_array($params['egress_settings'])) {
                $es = $params['egress_settings'];
                if (class_exists('\\WebCareProScanner\\Firewall\\OutboundEgressFirewall')) {
                    $mode = sanitize_key($es['mode'] ?? 'monitor');
                    if (!in_array($mode, ['disabled', 'monitor', 'enforce'], true)) {
                        $mode = 'monitor';
                    }
                    $allowed_hosts = [];
                    if (!empty($es['allowed_hosts'])) {
                        $raw_hosts = is_array($es['allowed_hosts']) ? $es['allowed_hosts'] : explode("\n", (string) $es['allowed_hosts']);
                        foreach ($raw_hosts as $h) {
                            $cleaned = strtolower(trim(sanitize_text_field($h)));
                            if (!empty($cleaned)) {
                                $allowed_hosts[] = $cleaned;
                            }
                        }
                    }
                    $policy = [
                        'mode'                 => $mode,
                        'block_ssrf_metadata'  => !empty($es['block_ssrf_metadata']),
                        'block_exfil_webhooks' => !empty($es['block_exfil_webhooks']),
                        'block_suspicious_tld' => !empty($es['block_suspicious_tld']),
                        'allowed_hosts'        => array_values(array_unique($allowed_hosts)),
                    ];
                    $existing = \WebCareProScanner\Firewall\OutboundEgressFirewall::get_settings();
                    \WebCareProScanner\Firewall\OutboundEgressFirewall::update_settings($policy + $existing);
                    $persisted = \WebCareProScanner\Firewall\OutboundEgressFirewall::get_settings();
                    foreach ($policy as $name => $expected) {
                        if (($persisted[$name] ?? null) !== $expected) {
                            return $save_error();
                        }
                    }
                }
            }

            // Optional provider credentials are handled only by the explicit connection controls.
            // 6. Scheduled Scan Frequency & Advanced Engine Settings
            $advanced_payload = $firewall_payload;

            if (!empty($params['scan_schedule'])) {
                $freq = sanitize_key($params['scan_schedule']);
                if (in_array($freq, ['hourly', 'twicedaily', 'daily', 'weekly', 'manual'], true)) {
                    $is_enabled = ($freq !== 'manual');
                    $actual_freq = $is_enabled ? $freq : 'daily';
                    $advanced_payload['schedule_enabled']   = $is_enabled;
                    $advanced_payload['schedule_frequency'] = $actual_freq;
                }
            }

            if (isset($params['custom_scan_options']) && is_array($params['custom_scan_options'])) {
                $clean_scan_opts = [];
                foreach ($params['custom_scan_options'] as $opt_key => $opt_val) {
                    $safe_key = sanitize_key((string) $opt_key);
                    if ($safe_key === '') {
                        continue;
                    }
                    if (is_bool($opt_val) || is_int($opt_val) || is_float($opt_val)) {
                        $clean_scan_opts[$safe_key] = $opt_val;
                    } elseif (is_string($opt_val)) {
                        $clean_scan_opts[$safe_key] = sanitize_text_field($opt_val);
                    }
                }
                $advanced_payload['custom_scan_options'] = $clean_scan_opts;
            }

            if (isset($params['scan_batch_size'])) {
                $advanced_payload['scan_batch_size'] = max(10, min(500, intval($params['scan_batch_size'])));
            }

            if (isset($params['scan_memory_safety_envelope'])) {
                $advanced_payload['scan_memory_safety_envelope'] = sanitize_key($params['scan_memory_safety_envelope']);
            }

            if (isset($params['scan_adaptive_throttling'])) {
                $advanced_payload['scan_adaptive_throttling'] = (bool) $params['scan_adaptive_throttling'];
            }

            if (isset($params['scan_batch_delay_ms'])) {
                $advanced_payload['scan_batch_delay_ms'] = max(0, min(2000, intval($params['scan_batch_delay_ms'])));
            }

            if (isset($params['delete_data_on_uninstall'])) {
                $advanced_payload['delete_data_on_uninstall'] = (bool) $params['delete_data_on_uninstall'];
            }

            if (isset($params['uninstall_drop_tables'])) {
                $advanced_payload['uninstall_drop_tables'] = (bool) $params['uninstall_drop_tables'];
            }

            if (isset($params['uninstall_delete_options'])) {
                $advanced_payload['uninstall_delete_options'] = (bool) $params['uninstall_delete_options'];
            }

            if (isset($params['activity_log_settings']) && is_array($params['activity_log_settings'])) {
                $advanced_payload['activity_log_settings'] = [
                    'retention_days'     => max(7, min(365, intval($params['activity_log_settings']['retention_days'] ?? 30))),
                    'tamper_webhook_url' => esc_url_raw($params['activity_log_settings']['tamper_webhook_url'] ?? ''),
                ];
            }

            if (isset($params['waf_targeted_allowlist_rules'])) {
                $advanced_payload['waf_targeted_allowlist_rules'] = is_string($params['waf_targeted_allowlist_rules'])
                    ? $params['waf_targeted_allowlist_rules']
                    : wp_json_encode($params['waf_targeted_allowlist_rules']);
            }

            // Advanced controls from Step 9, 10, 11, 13
            if (isset($params['advanced_settings']) && is_array($params['advanced_settings'])) {
                $adv = $params['advanced_settings'];
                
                // Login Hardening & 2FA
                if (isset($adv['login_max_retries'])) {
                    $advanced_payload['login_max_retries'] = max(2, min(50, intval($adv['login_max_retries'])));
                }
                if (isset($adv['login_lockout_duration'])) {
                    $advanced_payload['login_lockout_duration'] = max(1, min(10080, intval($adv['login_lockout_duration'])));
                }
                if (isset($adv['auth_2fa_enabled'])) {
                    $advanced_payload['auth_2fa_enabled'] = (bool) $adv['auth_2fa_enabled'];
                }
                if (isset($adv['auth_2fa_enforce_admins'])) {
                    $advanced_payload['auth_2fa_enforce_admins'] = (bool) $adv['auth_2fa_enforce_admins'];
                }
                if (isset($adv['auth_2fa_policy_mode']) && in_array($adv['auth_2fa_policy_mode'], ['immediate', 'grace_period', 'remind_login'], true)) {
                    $advanced_payload['auth_2fa_policy_mode'] = $adv['auth_2fa_policy_mode'];
                }
                if (isset($adv['auth_2fa_grace_days'])) {
                    $advanced_payload['auth_2fa_grace_days'] = max(1, min(90, intval($adv['auth_2fa_grace_days'])));
                }

                // Password security & hardening
                $direct_bools = [
                    'waf_enforce_strong_passwords', 'waf_check_pwned_passwords',
                    'disable_file_editing', 'hide_wp_version', 'block_user_enumeration',
                    'header_hsts', 'header_nosniff', 'header_x_frame_options',
                    'header_referrer_policy', 'header_permissions_policy',
                    'auto_quarantine_critical', 'self_defense_watchdog_enabled'
                ];
                foreach ($direct_bools as $db_key) {
                    if (isset($adv[$db_key])) {
                        $advanced_payload[$db_key] = (bool) $adv[$db_key];
                    }
                }

                // Trusted proxy IPs
                if (isset($adv['trusted_proxy_ips'])) {
                    $advanced_payload['trusted_proxy_ips'] = sanitize_textarea_field((string) $adv['trusted_proxy_ips']);
                }
                // Excluded paths & extensions
                if (isset($adv['excluded_paths'])) {
                    $advanced_payload['excluded_paths'] = sanitize_textarea_field((string) $adv['excluded_paths']);
                }
                if (isset($adv['excluded_extensions'])) {
                    $advanced_payload['scan_excluded_extensions'] = sanitize_text_field((string) $adv['excluded_extensions']);
                }
                if (isset($adv['custom_extensions'])) {
                    $advanced_payload['custom_extensions'] = sanitize_text_field((string) $adv['custom_extensions']);
                }
            }

            // Save via SettingsManager
            if (!empty($advanced_payload) && class_exists('\\WebCareProScanner\\System\\SettingsManager')) {
                if (\WebCareProScanner\System\SettingsManager::save_settings($advanced_payload) === false) {
                    return $save_error();
                }
            }

            // Sync ServerSecurityEngine matrix options & regenerate Nginx .conf when running Nginx
            if (!class_exists('\\WebCareProScanner\\Firewall\\ServerSecurityEngine')) {
                $sse_file = WEBCAREPROSCAN_PATH . 'includes/Firewall/ServerSecurityEngine.php';
                if (file_exists($sse_file)) {
                    require_once $sse_file;
                }
            }
            if (class_exists('\\WebCareProScanner\\Firewall\\ServerSecurityEngine') && isset($params['advanced_settings']) && is_array($params['advanced_settings'])) {
                $adv_sse = $params['advanced_settings'];
                $sse_sync = [];
                if (isset($adv_sse['header_nosniff'])) {
                    $sse_sync['header_x_content_type'] = !empty($adv_sse['header_nosniff']);
                }
                if (isset($adv_sse['header_x_frame_options'])) {
                    $sse_sync['header_x_frame_options'] = !empty($adv_sse['header_x_frame_options']);
                }
                if (isset($adv_sse['header_referrer_policy'])) {
                    $sse_sync['header_referrer_policy'] = !empty($adv_sse['header_referrer_policy']);
                }
                if (isset($adv_sse['header_permissions_policy'])) {
                    $sse_sync['header_permissions'] = !empty($adv_sse['header_permissions_policy']);
                }
                if (isset($adv_sse['header_hsts'])) {
                    $sse_sync['header_hsts'] = !empty($adv_sse['header_hsts']);
                }
                if (!empty($sse_sync)) {
                    if (\WebCareProScanner\Firewall\ServerSecurityEngine::is_nginx_server()) {
                        $generated = \WebCareProScanner\Firewall\ServerSecurityEngine::save_config_file('nginx', $sse_sync);
                        if (empty($generated['success'])) {
                            return $save_error();
                        }
                    } else {
                        $saved = \WebCareProScanner\Firewall\ServerSecurityEngine::save_options($sse_sync);
                        if (\WebCareProScanner\Firewall\ServerSecurityEngine::get_options() !== $saved) {
                            return $save_error();
                        }
                    }
                }
            }

            if (class_exists('\\WebCareProScanner\\Core\\CompiledStackManifest')) {
                \WebCareProScanner\Core\CompiledStackManifest::compile();
            }
            if (class_exists('\\WebCareProScanner\\Firewall\\MicroWafCompiler')) {
                \WebCareProScanner\Firewall\MicroWafCompiler::refresh_if_installed();
            }

            if ($progress !== null && !WizardProgress::commit($progress, $final)) {
                return $save_error();
            }
        } finally {
            if (class_exists('\\WebCareProScanner\\System\\WebCareActivityLogger')) {
                \WebCareProScanner\System\WebCareActivityLogger::$suppress_option_watcher = false;
            }
        }

        // Consolidated single master activity event for initial security onboarding (only upon full completion)
        if ($final && class_exists('\WebCareProScanner\System\WebCareActivityLogger')) {
            $event_desc = sprintf(
                /* translators: %s: Site profile selected during setup. */
                __('Completed initial security setup with the %s profile.', 'webcare-pro-security'),
                ucfirst($archetype)
            );
            \WebCareProScanner\System\WebCareActivityLogger::notice(
                'onboarding_wizard_completed',
                'settings',
                [
                    'archetype'   => $archetype,
                    'description' => $event_desc,
                ]
            );
        }

        $wl_payload = self::get_canonical_wizard_whitelist_payload(\WebCareProScanner\Firewall\FirewallEngine::get_client_ip());

        return new \WP_REST_Response(array_merge([
            'success' => true,
            'message' => __('Setup choices saved.', 'webcare-pro-security'),
            'wizard_mode' => $progress['mode'] ?? null,
            'current_step' => $progress['next'] ?? null,
            'saved_step' => $params['saved_step'] ?? null,
            'wizard_saved_steps' => $progress['saved'] ?? [],
            'wizard_revision' => $progress['revision'] ?? null,
            'wizard_completed' => $final,
            'waf_mode' => \WebCareProScanner\System\SettingsManager::get_settings()['waf_mode'],
        ], $wl_payload), 200);
    }

    /**
     * Retrieve registered Module Ecosystem & Next-Gen Engines status.
     */
    public static function get_modules_ecosystem(\WP_REST_Request $request) {
        $modules = class_exists('\\WebCareProScanner\\Core\\ModuleRegistry')
            ? \WebCareProScanner\Core\ModuleRegistry::get_ecosystem_status()
            : [];
        return new \WP_REST_Response([
            'success' => true,
            'modules' => $modules,
        ], 200);
    }

    /**
     * Toggle a pluggable module on/off via its declared SettingsManager enable_key.
     */
    public static function toggle_ecosystem_module(\WP_REST_Request $request) {
        $params  = $request->get_json_params() ?: [];
        $mod_id  = sanitize_key((string) ($params['module_id'] ?? ''));
        $enabled = !empty($params['enabled']);
        if ($mod_id === '' || !class_exists('\\WebCareProScanner\\Core\\ModuleRegistry')) {
            return new \WP_REST_Response(['success' => false, 'message' => __('Module ID is required.', 'webcare-pro-security')], 400);
        }
        $mod = \WebCareProScanner\Core\ModuleRegistry::get_module($mod_id);
        if (!$mod) {
            return new \WP_REST_Response(['success' => false, 'message' => __('Module not found.', 'webcare-pro-security')], 404);
        }
        $manifest   = $mod->get_manifest();
        $enable_key = (string) ($manifest['enable_key'] ?? '');
        if ($enable_key === '') {
            return new \WP_REST_Response(['success' => false, 'message' => __('Core module is permanently active.', 'webcare-pro-security')], 400);
        }
        \WebCareProScanner\System\SettingsManager::save_settings([$enable_key => $enabled]);
        return new \WP_REST_Response([
            'success' => true,
            'modules' => \WebCareProScanner\Core\ModuleRegistry::get_ecosystem_status(),
        ], 200);
    }

    public static function get_server_info(\WP_REST_Request $request) {
        $refresh = (bool) $request->get_param('refresh');
        if ($refresh && function_exists('delete_transient')) {
            delete_transient('webcareproscan_server_filesystem_metrics');
        }
        return rest_ensure_response([
            'success' => true,
            'info'    => ServerInfo::get_info(true),
        ]);
    }

    /**
     * Get diagnostic telemetry snapshot for log export & incident triage.
     */
    public static function get_telemetry_snapshot(\WP_REST_Request $request): \WP_REST_Response {
        $snapshot = class_exists('\\WebCareProScanner\\System\\TelemetrySnapshot')
            ? \WebCareProScanner\System\TelemetrySnapshot::get_snapshot()
            : [];

        return rest_ensure_response([
            'success'  => true,
            'snapshot' => $snapshot,
        ]);
    }

    /**
     * Get comprehensive system readiness & compatibility audit report.
     */
    public static function get_system_readiness(\WP_REST_Request $request): \WP_REST_Response {
        $report = \WebCareProScanner\System\SystemReadinessChecker::check_all();
        return rest_ensure_response([
            'success' => true,
            'report'  => $report,
        ]);
    }

    /**
     * Dismiss first-time welcome modal.
     */
    public static function dismiss_welcome_modal(\WP_REST_Request $request): \WP_REST_Response {
        \WebCareProScanner\System\SystemReadinessChecker::dismiss_welcome();
        return rest_ensure_response([
            'success' => true,
            'message' => __('Welcome dialog dismissed successfully.', 'webcare-pro-security'),
        ]);
    }

    public static function get_backup_preflight(\WP_REST_Request $request) {
        $db_backup = new DatabaseBackup();
        $info = $db_backup->get_preflight_info();
        return rest_ensure_response([
            'success' => true,
            'info'    => $info,
        ]);
    }

    /** Exclude working paths, table queries and server internals from browser progress receipts. */
    private static function backup_view(array $result): array {
        if (is_array($result['state'] ?? null)) {
            $result['state'] = array_intersect_key($result['state'], array_flip([
                'session_id', 'filename', 'status', 'throttle_ms', 'current_table_name', 'tables_completed',
                'total_tables', 'total_rows_processed', 'total_estimated_rows', 'start_time', 'stop_time',
                'total_time_seconds', 'final_size_mb', 'table_logs', 'committed_bytes', 'validation_status',
            ]));
            if ($result['state']['status'] === 'failed') {
                $result['state']['error_details'] = [
                    'title' => __('Backup interrupted', 'webcare-pro-security'),
                    'technical_message' => __('The archive could not be completed. Check available space and storage permissions before trying again.', 'webcare-pro-security'),
                ];
                unset($result['error']);
            }
        }
        return $result;
    }

    public static function start_backup_session(\WP_REST_Request $request) {
        $throttle_ms = $request->get_param('throttle_ms');
        $batch_size = $request->get_param('batch_size');
        $db_backup = new DatabaseBackup();
        $options = [];
        if ($throttle_ms !== null) {
            $options['throttle_ms'] = (int) $throttle_ms;
        }
        if ($batch_size !== null) {
            $options['batch_size'] = (int) $batch_size;
        }
        $res = $db_backup->start_session($options);
        return rest_ensure_response(self::backup_view($res));
    }

    public static function step_backup_session(\WP_REST_Request $request) {
        $session_id = sanitize_text_field($request->get_param('session_id'));
        $throttle_ms = $request->get_param('throttle_ms');
        $db_backup = new DatabaseBackup();
        $res = $db_backup->step_session($session_id, $throttle_ms !== null ? (int) $throttle_ms : null);
        return rest_ensure_response(self::backup_view($res));
    }

    public static function get_backup_session_status(\WP_REST_Request $request) {
        $session_id = sanitize_text_field($request->get_param('session_id'));
        $db_backup = new DatabaseBackup();
        $state = $db_backup->get_session_state($session_id);
        if (!$state) {
            return new \WP_Error('session_not_found', 'Backup session not found.', ['status' => 404]);
        }
        return rest_ensure_response(self::backup_view([
            'success' => true,
            'status'  => $state['status'],
            'state'   => $state,
        ]));
    }

    public static function get_active_backup(\WP_REST_Request $request) {
        $db_backup = new DatabaseBackup();
        $active = $db_backup->get_active_session(true);
        if (($active['status'] ?? '') === 'unavailable') {
            return new \WP_Error('backup_checkpoint_unavailable', __('Backup progress unavailable. Check storage access and try again.', 'webcare-pro-security'), ['status' => 503]);
        }
        return rest_ensure_response([
            'success'   => true,
            'is_running'=> !empty($active) && ($active['status'] ?? '') === 'running',
            'session'   => $active ? self::backup_view($active) : null,
        ]);
    }

    public static function cancel_backup_session(\WP_REST_Request $request) {
        $session_id = sanitize_text_field($request->get_param('session_id'));
        $db_backup = new DatabaseBackup();
        $res = $db_backup->cancel_session($session_id);
        return rest_ensure_response($res);
    }

    public static function create_backup(\WP_REST_Request $request) {
        $db_backup = new DatabaseBackup();
        $res = $db_backup->create_backup();
        return rest_ensure_response($res);
    }

    public static function list_backups(\WP_REST_Request $request) {
        $db_backup = new DatabaseBackup();
        try {
            return rest_ensure_response(['success' => true, 'backups' => $db_backup->list_backups(true)]);
        } catch (\RuntimeException $error) {
            return new \WP_Error('backup_list_unavailable', __('Could not read the backup list. Check storage access and try again.', 'webcare-pro-security'), ['status' => 503]);
        }
    }

    public static function delete_backup(\WP_REST_Request $request) {
        $filename = sanitize_text_field($request->get_param('filename'));
        $db_backup = new DatabaseBackup();
        $deleted = $db_backup->delete_backup($filename);
        return rest_ensure_response([
            'success' => $deleted,
            'message' => $deleted ? 'Backup deleted successfully.' : 'Could not delete backup.',
        ]);
    }

    public static function download_backup(\WP_REST_Request $request) {
        $filename = sanitize_text_field($request->get_param('filename'));
        $db_backup = new DatabaseBackup();
        $path = $db_backup->get_backup_path($filename);

        if (!$path || !file_exists($path)) {
            return new \WP_Error('not_found', 'Backup file not found.', ['status' => 404]);
        }

        header('Content-Description: File Transfer');
        header('Content-Type: application/octet-stream');
        header('Content-Disposition: attachment; filename="' . basename($path) . '"');
        header('Expires: 0');
        header('Cache-Control: must-revalidate');
        header('Pragma: public');
        header('Content-Length: ' . filesize($path));
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_readfile -- Streaming raw binary backup file to HTTP client
        readfile($path);
        exit;
    }

    /**
     * Get plugin settings
     */
    private static function expected_settings_revision(\WP_REST_Request $request): ?int {
        $value = $request->get_param('expected_revision');
        return $value === null ? null : (is_int($value) && $value >= 0 ? $value : -1);
    }

    private static function revision_conflict(): \WP_Error {
        return new \WP_Error('revision_conflict', __('Settings changed elsewhere. Review your edits before saving.', 'webcare-pro-security'), ['status' => 409]);
    }

    public static function get_settings(\WP_REST_Request $request) {
        $revision = \WebCareProScanner\System\SettingsManager::get_settings_revision();
        wp_cache_delete(\WebCareProScanner\System\SettingsManager::OPTION_KEY, 'options');
        wp_cache_delete('webcareproscan_activity_log_settings', 'options');
        $settings = \WebCareProScanner\System\SettingsManager::get_settings();
        if ($revision !== \WebCareProScanner\System\SettingsManager::get_settings_revision()) {
            return self::revision_conflict();
        }
        $time_info = self::build_schedule_time_info();

        $uid = get_current_user_id();
        $is_support = false;
        $restrictions = [];

        return rest_ensure_response([
            'success'                        => true,
            'revision'                       => $revision,
            'settings'                       => \WebCareProScanner\System\SettingsManager::get_settings_for_ui($settings),
            'ai_connect_status'              => \WebCareProScanner\System\AIService::get_ai_connect_status(),
            'next_scheduled'                 => $time_info['next_scheduled_wp'],
            'schedule_time'                  => $time_info,
            'current_time'                   => $time_info['current_wp_time'],
            'is_temporary_support'           => false,
            'temporary_support_restrictions' => [],
        ]);
    }

    /**
     * Save plugin settings
     */
    public static function save_settings(\WP_REST_Request $request) {
        $params = $request->get_json_params();
        if (!is_array($params)) {
            $params = $request->get_body_params();
        }

        $old_settings = \WebCareProScanner\System\SettingsManager::get_settings();
        $expected = self::expected_settings_revision($request);
        $params = (array) $params;
        unset($params['expected_revision']);
        $saved = \WebCareProScanner\System\SettingsManager::save_settings_at_revision($params, $expected);
        if ($saved === false) {
            $save_err = \WebCareProScanner\System\SettingsManager::get_last_save_error();
            $err_code = !empty($save_err['code']) ? (string) $save_err['code'] : 'settings_save_failed';
            $err_msg  = !empty($save_err['message'])
                ? (string) $save_err['message']
                : __('Failed to persist settings or encrypt webhook secret in SecretVault.', 'webcare-pro-security');
            $status = match ($err_code) {
                'revision_conflict', 'mutation_lock_timeout' => 409,
                'invalid_privacy_choice' => 400,
                default => 500,
            };
            $err_data = ['status' => $status];
            if (!empty($save_err['context'])) {
                $err_data['details'] = $save_err['context'];
            }
            return new \WP_Error($err_code, $err_msg, $err_data);
        }
        $time_info = self::build_schedule_time_info();

        // Check toggles for Webhooks, AI Forensics, and MCP Service
        if (class_exists('\\WebCareProScanner\\Notifications\\NotificationDispatcher')) {
            $old_webhook = !empty($old_settings['generic_webhook_enabled']) || !empty($old_settings['slack_enabled']) || !empty($old_settings['discord_enabled']);
            $new_webhook = !empty($saved['generic_webhook_enabled']) || !empty($saved['slack_enabled']) || !empty($saved['discord_enabled']);
            if ($old_webhook !== $new_webhook) {
                \WebCareProScanner\Notifications\NotificationDispatcher::trigger('webhook_status_toggled', [
                    'severity' => 'info',
                    /* translators: %s: status string */
                    'message'  => sprintf(__('DevSecOps Webhook channels were %s.', 'webcare-pro-security'), $new_webhook ? __('enabled', 'webcare-pro-security') : __('disabled', 'webcare-pro-security')),
                    'details'  => [
                        'State' => $new_webhook ? 'Enabled' : 'Disabled',
                    ],
                ]);
            }

            if (!empty($old_settings['ai_enabled']) !== !empty($saved['ai_enabled'])) {
                $ai_on = !empty($saved['ai_enabled']);
                \WebCareProScanner\Notifications\NotificationDispatcher::trigger('ai_forensics_toggled', [
                    'severity' => 'info',
                    /* translators: %s: status string */
                    'message'  => sprintf(__('AI Code Forensics engine was %s.', 'webcare-pro-security'), $ai_on ? __('enabled', 'webcare-pro-security') : __('disabled', 'webcare-pro-security')),
                    'details'  => [
                        'State'    => $ai_on ? 'Enabled' : 'Disabled',
                        'Provider' => $saved['ai_provider'] ?? 'gemini',
                    ],
                ]);
            }

            if (!empty($old_settings['mcp_enabled']) !== !empty($saved['mcp_enabled'])) {
                $mcp_on = !empty($saved['mcp_enabled']);
                \WebCareProScanner\Notifications\NotificationDispatcher::trigger('mcp_service_toggled', [
                    'severity' => 'info',
                    /* translators: %s: status string */
                    'message'  => sprintf(__('Model Context Protocol (MCP) Agent Service was %s.', 'webcare-pro-security'), $mcp_on ? __('enabled', 'webcare-pro-security') : __('disabled', 'webcare-pro-security')),
                    'details'  => [
                        'State' => $mcp_on ? 'Enabled' : 'Disabled',
                    ],
                ]);
            }
        }

        return rest_ensure_response([
            'success'           => true,
            'revision'          => $expected === null ? \WebCareProScanner\System\SettingsManager::get_settings_revision() : $expected + 1,
            'message'           => __('Settings successfully saved.', 'webcare-pro-security'),
            'settings'          => \WebCareProScanner\System\SettingsManager::get_settings_for_ui($saved),
            'ai_connect_status' => \WebCareProScanner\System\AIService::get_ai_connect_status(),
            'next_scheduled'    => $time_info['next_scheduled_wp'],
            'schedule_time'     => $time_info,
        ]);
    }

    /**
     * Export settings as downloadable JSON payload
     */
    public static function export_settings(\WP_REST_Request $request) {
        $data = \WebCareProScanner\System\SettingsManager::export_settings();
        return rest_ensure_response([
            'success' => true,
            'export'  => $data,
        ]);
    }

    /**
     * Import settings from uploaded JSON payload
     */
    public static function import_settings(\WP_REST_Request $request) {
        $payload = $request->get_json_params();
        if (empty($payload)) {
            $raw = $request->get_body();
            if (!empty($raw)) {
                $payload = json_decode($raw, true);
            }
            if (empty($payload)) {
                $payload = $request->get_body_params();
            }
        }
        if (empty($payload) || !is_array($payload)) {
            return new \WP_Error('invalid_import', __('Invalid JSON data.', 'webcare-pro-security'), ['status' => 400]);
        }

        try {
            $expected = self::expected_settings_revision($request);
            $imported = \WebCareProScanner\System\SettingsManager::import_settings($payload, $expected);
            return rest_ensure_response([
                'success'  => true,
                'revision' => $expected === null ? \WebCareProScanner\System\SettingsManager::get_settings_revision() : $expected + 1,
                'message'  => __('Settings successfully imported and applied.', 'webcare-pro-security'),
                'settings' => \WebCareProScanner\System\SettingsManager::get_settings_for_ui($imported),
            ]);
        } catch (\Exception $e) {
            if ((\WebCareProScanner\System\SettingsManager::get_last_save_error()['code'] ?? '') === 'revision_conflict') {
                return self::revision_conflict();
            }
            return new \WP_Error('import_failed', $e->getMessage(), ['status' => 400]);
        }
    }

    /**
     * Reset settings to factory defaults
     */
    public static function reset_settings(\WP_REST_Request $request) {
        $expected = self::expected_settings_revision($request);
        $defaults = \WebCareProScanner\System\SettingsManager::reset_defaults($expected);
        if ($defaults === false) {
            if ((\WebCareProScanner\System\SettingsManager::get_last_save_error()['code'] ?? '') === 'revision_conflict') {
                return self::revision_conflict();
            }
            return new \WP_Error(
                'settings_reset_failed',
                __('Unable to reset settings because another administrative settings update is in progress.', 'webcare-pro-security'),
                ['status' => 409]
            );
        }
        return rest_ensure_response([
            'success'  => true,
            'revision' => $expected === null ? \WebCareProScanner\System\SettingsManager::get_settings_revision() : $expected + 1,
            'message'  => __('Settings have been reset to factory defaults.', 'webcare-pro-security'),
            'settings' => \WebCareProScanner\System\SettingsManager::get_settings_for_ui($defaults),
        ]);
    }

    /**
     * Revert settings to the previous snapshot (Undo)
     */
    public static function undo_settings(\WP_REST_Request $request) {
        $result = \WebCareProScanner\System\SettingsManager::undo_last_settings();
        if (isset($result['settings']) && is_array($result['settings'])) {
            $result['settings'] = \WebCareProScanner\System\SettingsManager::get_settings_for_ui($result['settings']);
        }
        if (!$result['success']) {
            return new \WP_Error('undo_failed', $result['message'], ['status' => 400]);
        }
        return rest_ensure_response($result);
    }

    /**
     * Manually trigger the scheduled cron scan immediately (for test / on-demand cron execution)
     */
    public static function trigger_cron_now(\WP_REST_Request $request) {
        $locked_id = ScanLock::get_locked_scan_id();
        if ($locked_id) {
            return new \WP_Error(
                'scan_locked',
                sprintf(
                    /* translators: %d: active scan ID */
                    __('A scan is already actively running (ID: %d).', 'webcare-pro-security'),
                    $locked_id
                ),
                ['status' => 409]
            );
        }

        try {
            $scan_id = \WebCareProScanner\System\Scheduler::run_scheduled_scan(true);
            if (!$scan_id) {
                return new \WP_Error('cron_trigger_failed', __('The scan could not be queued. Check private storage and scheduled tasks.', 'webcare-pro-security'), ['status' => 503]);
            }
            return rest_ensure_response([
                'success' => true,
                'scan_id' => $scan_id,
                'message' => __('The scan is queued. Check the scanner for progress.', 'webcare-pro-security'),
            ]);
        } catch (\Throwable $e) {
            return new \WP_Error('cron_trigger_failed', __('The scheduled scan could not start.', 'webcare-pro-security'), ['status' => 500]);
        }
    }

    /**
     * Audit HTTP security headers & site hardening status
     */
    public static function get_hardening_audit(\WP_REST_Request $request) {
        $audit = \WebCareProScanner\Hardening\SecurityHeadersEngine::audit_hardening_status();
        return rest_ensure_response([
            'success' => true,
            'audit'   => $audit,
        ]);
    }

    public static function get_incident_report(\WP_REST_Request $request) {
        $input = $request->get_json_params();
        if (!is_array($input) || array_diff_key($input, array_flip(['scan_id', 'snapshot', 'format']))
            || !is_int($input['scan_id'] ?? null) || $input['scan_id'] < 1
            || !is_string($input['snapshot'] ?? null) || !preg_match('/^[a-f0-9]{64}$/D', $input['snapshot'])
            || !in_array($input['format'] ?? null, ['json', 'html'], true)) {
            return new \WP_Error('invalid_report', __('Select a saved scan and export format.', 'webcare-pro-security'), ['status' => 400]);
        }
        $report = IncidentReportEngine::generate_report($input['scan_id'], $input['snapshot']);
        if (is_wp_error($report)) {
            return $report;
        }
        if ($input['format'] === 'html') {
            $report = [
                'success' => true, 'scan_id' => $report['scan_id'], 'total' => $report['total'],
                'html' => IncidentReportEngine::render_html($report),
            ];
        }
        return rest_ensure_response($report);
    }

    /**
     * Moderate or delete a spam/malicious WordPress comment.
     */
    public static function moderate_comment(\WP_REST_Request $request) {
        $params = $request->get_json_params() ?: [];
        $comment_id = !empty($params['comment_id']) ? (int) $params['comment_id'] : 0;
        $action = !empty($params['action']) ? sanitize_key($params['action']) : '';
        $issue_id = !empty($params['issue_id']) ? (int) $params['issue_id'] : null;

        if (!$comment_id) {
            return new \WP_Error('missing_comment_id', __('Valid comment ID is required.', 'webcare-pro-security'), ['status' => 400]);
        }

        $comment = get_comment($comment_id);
        if (!$comment && $action !== 'delete') {
            return new \WP_Error('comment_not_found', __('Comment not found or already deleted.', 'webcare-pro-security'), ['status' => 404]);
        }

        $success = false;
        $message = '';

        switch ($action) {
            case 'trash':
                $success = (bool) wp_trash_comment($comment_id);
                /* translators: %d: comment ID */
                $message = sprintf(__('Comment #%d has been moved to Trash (quarantined from public view).', 'webcare-pro-security'), $comment_id);
                break;

            case 'spam':
                $success = (bool) wp_spam_comment($comment_id);
                /* translators: %d: comment ID */
                $message = sprintf(__('Comment #%d has been marked as Spam and delisted.', 'webcare-pro-security'), $comment_id);
                break;

            case 'delete':
                $success = (bool) wp_delete_comment($comment_id, true);
                /* translators: %d: comment ID */
                $message = sprintf(__('Comment #%d has been permanently deleted from the database.', 'webcare-pro-security'), $comment_id);
                break;

            case 'approve':
                $success = (bool) wp_set_comment_status($comment_id, 'approve');
                /* translators: %d: comment ID */
                $message = sprintf(__('Comment #%d status updated to approved.', 'webcare-pro-security'), $comment_id);
                break;

            default:
                return new \WP_Error('invalid_action', __('Invalid moderation action. Supported: trash, spam, delete.', 'webcare-pro-security'), ['status' => 400]);
        }

        if ($success) {
            if ($issue_id) {
                \WebCareProScanner\Vault\SqliteVault::updateFinding((int) $issue_id, ['status' => 'repaired']);
            }
            // Mark all open findings associated with this comment as solved/repaired
            \WebCareProScanner\Vault\SqliteVault::updateFindingsWhere([
                'status'     => 'open',
                'path_likes' => ["comment:{$comment_id}%", "comment:{$comment_id}"],
            ], ['status' => 'repaired']);
        }

        return rest_ensure_response([
            'success'    => $success,
            'message'    => $message,
            'action'     => $action,
            'comment_id' => $comment_id,
        ]);
    }

    /**
     * Webhook Testing Endpoint
     */
    public static function test_chat_webhook(\WP_REST_Request $request) {
        $params   = $request->get_json_params() ?: [];
        $platform = sanitize_text_field($params['platform'] ?? 'slack');
        $raw_url  = isset($params['webhook_url']) ? trim((string) $params['webhook_url']) : '';
        $url      = ($raw_url !== '' && !str_contains($raw_url, '••')) ? esc_url_raw($raw_url) : null;

        $result = \WebCareProScanner\Notifications\WebhookService::send_test($platform, $url);
        return rest_ensure_response($result);
    }

    /**
     * Get granular notification settings & catalog
     */
    public static function get_notification_settings(\WP_REST_Request $request) {
        $settings = \WebCareProScanner\System\SettingsManager::get_settings();
        $catalog  = \WebCareProScanner\Notifications\NotificationDispatcher::get_event_catalog();

        return rest_ensure_response([
            'success'                     => true,
            'notification_master_enabled' => !empty($settings['notification_master_enabled']),
            'notification_events'         => $settings['notification_events'] ?? \WebCareProScanner\System\SettingsManager::get_default_notification_events(),
            'catalog'                     => $catalog,
            'alert_emails'                => $settings['alert_emails'] ?? get_option('admin_email'),
            'webhook_queue'               => \WebCareProScanner\Notifications\WebhookOutbox::status(),
            'webhooks_configured'         => [
                'slack'   => !empty($settings['slack_enabled']) && !empty($settings['slack_webhook_url']),
                'discord' => !empty($settings['discord_enabled']) && !empty($settings['discord_webhook_url']),
                'clickup' => !empty($settings['clickup_enabled']) && !empty($settings['clickup_webhook_url']),
                'asana'   => !empty($settings['asana_enabled']) && !empty($settings['asana_webhook_url']),
                'generic' => !empty($settings['generic_webhook_enabled']) && !empty($settings['generic_webhook_url']),
            ],
        ]);
    }

    /**
     * Save granular notification settings
     */
    public static function save_notification_settings(\WP_REST_Request $request) {
        $params = $request->get_json_params() ?: [];
        $current = \WebCareProScanner\System\SettingsManager::get_settings();

        if (isset($params['notification_master_enabled'])) {
            $current['notification_master_enabled'] = !empty($params['notification_master_enabled']);
        }
        if (isset($params['notification_events']) && is_array($params['notification_events'])) {
            $current['notification_events'] = \WebCareProScanner\System\SettingsManager::sanitize_notification_events($params['notification_events']);
        }
        if (isset($params['alert_emails'])) {
            $current['alert_emails'] = sanitize_text_field($params['alert_emails']);
        }

        $saved = \WebCareProScanner\System\SettingsManager::save_settings($current);

        return rest_ensure_response([
            'success'                     => true,
            'message'                     => __('Notification settings saved successfully.', 'webcare-pro-security'),
            'notification_master_enabled' => !empty($saved['notification_master_enabled']),
            'notification_events'         => $saved['notification_events'],
        ]);
    }

    /**
     * Test a specific notification event or dispatch a general test alert across channels
     */
    public static function test_notification_event(\WP_REST_Request $request) {
        $params = $request->get_json_params() ?: [];
        $event_key = sanitize_text_field($params['event_key'] ?? '');

        // Default to 'scan_threats_found' if no specific event key was supplied (e.g. from the Setup Studio verifier)
        if (empty($event_key)) {
            $event_key = 'scan_threats_found';
        }

        $catalog = \WebCareProScanner\Notifications\NotificationDispatcher::get_event_catalog();
        if (!isset($catalog[$event_key])) {
            return new \WP_Error('invalid_event', __('Unknown security event identifier.', 'webcare-pro-security'), ['status' => 404]);
        }

        // Support channel overrides from the setup studio/caller
        $payload = [
            /* translators: %s: event title */
            'title'   => sprintf(__('[TEST] %s', 'webcare-pro-security'), $catalog[$event_key]['title']),
            /* translators: %s: event title */
            'message' => sprintf(__('This is an instant verification alert triggered from WebCare Pro Security for "%s".', 'webcare-pro-security'), $catalog[$event_key]['title']),
            'details' => [
                'triggered_by' => wp_get_current_user()->user_login ?: 'admin',
                'event_code'   => $event_key,
                'test_mode'    => 'manual_verification',
            ],
        ];

        // Test overrides stay request-local. Concurrent workers must never see test URLs.
        $destinations = ['hooks' => [], 'email' => is_string($params['email'] ?? null) ? sanitize_text_field($params['email']) : ''];
        foreach (['slack_webhook' => 'slack', 'discord_webhook' => 'discord', 'custom_webhook' => 'generic'] as $field => $platform) {
            if (is_string($params[$field] ?? null) && trim($params[$field]) !== '') {
                $destinations['hooks'][$platform] = esc_url_raw($params[$field]);
            }
        }
        $result = \WebCareProScanner\Notifications\NotificationDispatcher::test_event($event_key, $payload, $destinations);
        $ok = !empty($result['email']) || !empty($result['webhook']);
        return rest_ensure_response([
            'success' => $ok,
            'message' => $ok
                ? __('Test sent. Check the result for each channel.', 'webcare-pro-security')
                : __('No notification was sent. Check destinations and outbound permissions.', 'webcare-pro-security'),
            'result'  => $result,
        ]);
    }

    public static function run_security_drill(\WP_REST_Request $request) {
        $params = $request->get_json_params() ?: [];
        $vectors = is_array($params['vectors'] ?? null) ? $params['vectors'] : [];
        $report = \WebCareProScanner\Security\AttackSimulationEngine::run_simulation($vectors);

        return rest_ensure_response([
            'success' => true,
            'report'  => $report,
        ]);
    }

    public static function get_security_drill_results(\WP_REST_Request $request) {
        $report = \WebCareProScanner\Security\AttackSimulationEngine::get_latest_results();
        return rest_ensure_response([
            'success' => true,
            'report'  => $report,
        ]);
    }

    public static function get_containment_status(\WP_REST_Request $request) {
        return rest_ensure_response([
            'success' => true,
            'status'  => \WebCareProScanner\Security\EmergencyContainmentManager::get_status(),
        ]);
    }

    public static function toggle_containment(\WP_REST_Request $request) {
        $params = $request->get_json_params() ?: [];
        $action = sanitize_text_field($params['action'] ?? '');
        $reason = sanitize_text_field($params['reason'] ?? 'Administrator Security Incident Action');
        $maintenance = !empty($params['maintenance_enabled']);

        if ($action === 'activate') {
            $res = \WebCareProScanner\Security\EmergencyContainmentManager::activate([
                'reason'              => $reason,
                'maintenance_enabled' => $maintenance,
            ]);
        } elseif ($action === 'deactivate') {
            $res = \WebCareProScanner\Security\EmergencyContainmentManager::deactivate(get_current_user_id());
        } else {
            return new \WP_Error('invalid_action', __('Invalid containment action. Must be "activate" or "deactivate".', 'webcare-pro-security'), ['status' => 400]);
        }

        return rest_ensure_response($res);
    }

    public static function get_correlation_hierarchy() {
        if (is_multisite() || !current_user_can('manage_options')) {
            return new \WP_Error('rest_forbidden', __('Administrator permission is required.', 'webcare-pro-security'), ['status' => 403]);
        }
        return rest_ensure_response(\WebCareProScanner\Findings\CorrelationEngine::generate_telemetry_hierarchy());
    }

    public static function get_activity_logs(\WP_REST_Request $request) {
        $limit      = max(1, min(100, intval($request->get_param('limit') ?: 50)));
        $page       = max(1, intval($request->get_param('page') ?: 1));
        $category   = sanitize_key($request->get_param('category') ?: '');
        $actor_type = sanitize_key($request->get_param('actor_type') ?: '');
        $severity   = sanitize_key($request->get_param('severity') ?: '');
        $search     = sanitize_text_field($request->get_param('search') ?: '');

        $result = \WebCareProScanner\System\WebCareActivityLogger::query_records([
            'actor_type' => $actor_type,
            'category'   => $category,
            'limit'      => $limit,
            'page'       => $page,
            'search'     => $search,
            'severity'   => $severity,
        ]);

        $settings = get_option('webcareproscan_activity_log_settings', []);
        $tamper_alert = get_option('webcareproscan_activity_tamper_active', null);

        return rest_ensure_response([
            'current_page'   => $result['current_page'] ?? $page,
            'has_next'       => $result['has_next'] ?? false,
            'has_prev'       => $result['has_prev'] ?? false,
            'per_page'       => $result['per_page'] ?? $limit,
            'records'        => $result['records'],
            'settings'       => [
                'retention_days'     => isset($settings['retention_days']) ? (int) $settings['retention_days'] : 30,
                'tamper_webhook_url' => $settings['tamper_webhook_url'] ?? '',
            ],
            'success'        => true,
            'tamper_alert'   => $tamper_alert,
            'total'          => $result['total'] ?? count($result['records']),
            'total_pages'    => $result['total_pages'] ?? 1,
            'total_read'     => $result['total_read'],
        ]);
    }

    public static function verify_activity_logs_integrity(\WP_REST_Request $request) {
        $report = \WebCareProScanner\System\WebCareActivityLogger::verify_integrity();
        return rest_ensure_response([
            'report'  => $report,
            'success' => true,
        ]);
    }

    public static function export_activity_logs(\WP_REST_Request $request) {
        $format              = sanitize_key($request->get_param('format') ?: 'csv');
        $category            = sanitize_key($request->get_param('category') ?: '');
        $actor_type          = sanitize_key($request->get_param('actor_type') ?: '');
        $severity            = sanitize_key($request->get_param('severity') ?: '');
        $search              = sanitize_text_field($request->get_param('search') ?: '');
        $date                = sanitize_text_field($request->get_param('date') ?: '');
        $include_system_info = !empty($request->get_param('include_system_info'));

        $result = \WebCareProScanner\System\WebCareActivityLogger::query_records([
            'actor_type' => $actor_type,
            'category'   => $category,
            'is_export'  => true,
            'limit'      => 10000,
            'search'     => $search,
            'severity'   => $severity,
            'date'       => $date,
        ]);

        $host_raw   = wp_parse_url(get_site_url(), PHP_URL_HOST) ?: 'site';
        $domain     = strtolower(preg_replace('/[^a-z0-9]/i', '-', preg_replace('/^www\./i', '', $host_raw)));
        $date_token = $date && preg_match('/^\d{4}-\d{2}-\d{2}$/', $date) ? $date : gmdate('Y-m-d');
        $time_token = gmdate('His');
        $rand_token = substr(wp_generate_password(8, false), 0, 5);
        $filename   = "activity-logs-{$date_token}-{$time_token}-{$domain}-{$rand_token}.{$format}";

        if ($format === 'json') {
            \WebCareProScanner\System\ActivityLogs\ActivityExporter::stream_json($result['records'], $filename, $include_system_info);
        } else {
            \WebCareProScanner\System\ActivityLogs\ActivityExporter::stream_csv($result['records'], $filename, $include_system_info);
        }
        exit;
    }

    public static function prune_activity_logs(\WP_REST_Request $request) {
        $results = \WebCareProScanner\System\ActivityLogs\ActivityRetention::prune_expired_partitions();

        // Audit Trail: Log manual partition prune execution
        \WebCareProScanner\System\WebCareActivityLogger::notice(
            'logs_pruned',
            'retention',
            [
                'description'  => sprintf('Pruned %d expired partition file(s) beyond 7-day minimum immutability.', $results['pruned_count']),
                'pruned_count' => (int) $results['pruned_count'],
                'pruned_files' => $results['files'],
            ]
        );

        /* translators: %d: Number of pruned partitions */
        $message = sprintf(__('Pruned %d expired partition(s).', 'webcare-pro-security'), $results['pruned_count']);

        return rest_ensure_response([
            'message'      => $message,
            'pruned_count' => $results['pruned_count'],
            'pruned_files' => $results['files'],
            'success'      => true,
        ]);
    }

    public static function acknowledge_activity_tamper_alert(\WP_REST_Request $request) {
        $params = $request->get_json_params() ?: [];
        $incident_id = sanitize_key($params['incident_id'] ?? '');

        \WebCareProScanner\System\ActivityLogs\ActivityTamperNotifier::acknowledge_alert($incident_id);

        return rest_ensure_response([
            'message' => __('Tamper security incident acknowledged and dismissed.', 'webcare-pro-security'),
            'success' => true,
        ]);
    }

    /**
     * Get Site Archetype Intelligence evaluation & recommendation matrix.
     *
     * @param \WP_REST_Request $request
     * @return \WP_REST_Response
     */
    public static function get_site_advisor_evaluation(\WP_REST_Request $request) {
        $evaluation = \WebCareProScanner\Advisor\SiteAdvisorEngine::evaluate();
        return rest_ensure_response($evaluation);
    }

    /**
     * Atomically apply approved recommendations with a versioned snapshot.
     *
     * @param \WP_REST_Request $request
     * @return \WP_REST_Response
     */
    public static function apply_site_advisor_recommendations(\WP_REST_Request $request) {
        $params   = $request->get_json_params() ?: [];
        $approved = $params['approved'] ?? [];

        if (!is_array($approved)) {
            return new \WP_REST_Response([
                'success' => false,
                'message' => __('Invalid approved recommendations payload.', 'webcare-pro-security'),
            ], 400);
        }

        $result = \WebCareProScanner\Advisor\SiteAdvisorEngine::apply_recommendations($approved);
        return rest_ensure_response($result);
    }

    /**
     * Rollback the last Site Advisor snapshot with conflict awareness.
     *
     * @param \WP_REST_Request $request
     * @return \WP_REST_Response
     */
    public static function rollback_site_advisor_snapshot(\WP_REST_Request $request) {
        $result = \WebCareProScanner\Advisor\SiteAdvisorEngine::rollback();
        return rest_ensure_response($result);
    }

    /**
     * GET /privacy/audit
     * Returns the complete PrivacyGate audit report (Strict Local Mode state, channel catalog, and vault ledger).
     */
    public static function get_privacy_audit(\WP_REST_Request $request): \WP_REST_Response|\WP_Error {
        $revision = \WebCareProScanner\System\SettingsManager::get_settings_revision();
        $report = \WebCareProScanner\Core\PrivacyGate::get_privacy_audit_report();
        if ($revision !== \WebCareProScanner\System\SettingsManager::get_settings_revision()) {
            return self::revision_conflict();
        }
        return rest_ensure_response(['revision' => $revision] + $report);
    }

    /**
     * GET /advisor/surface-graph
     * Returns the compiled Site Function & Attack-Surface Graph (rebuilds on demand if ?refresh=1).
     */
    public static function get_advisor_surface_graph(\WP_REST_Request $request): \WP_REST_Response {
        $refresh = !empty($request->get_param('refresh'));
        $graph   = $refresh
            ? \WebCareProScanner\Advisor\SiteSurfaceGraphBuilder::build(true)
            : (\WebCareProScanner\Advisor\SiteSurfaceGraphBuilder::load_cached() ?? \WebCareProScanner\Advisor\SiteSurfaceGraphBuilder::build(true));

        return rest_ensure_response($graph);
    }

    /**
     * Unified lightweight status summary endpoint for WebCareShell and DashboardOverview (U1 / Section 6).
     * Combines active scan, active backup, Safe Mode pause, protection status, last scan coverage,
     * local storage health, advisory freshness, and Cloudflare 4-state edge status into one small response.
     */
    public static function get_status_summary(\WP_REST_Request $request) {
        $settings = \WebCareProScanner\System\SettingsManager::get_settings();
        $now = time();

        // 1. Active Scan (only invokes full ScanController lookup when lock is held or running row exists)
        $scan_payload = [
            'is_running' => false,
        ];
        if (ScanLock::get_locked_scan_id() > 0) {
            $active_scan_resp = ScanController::get_active_scan($request);
            $active_scan_data = ($active_scan_resp instanceof \WP_REST_Response) ? $active_scan_resp->get_data() : $active_scan_resp;
            if (is_array($active_scan_data)) {
                // Background observers need progress, never a worker lease, execution trace or file path.
                $scan_payload = array_intersect_key($active_scan_data, array_flip([
                    'is_running', 'scan_id', 'scan_target', 'trigger_type', 'status',
                    'total_files', 'scanned_files', 'remaining', 'elapsed', 'phase', 'background', 'continuation',
                ]));
            }
        }

        // 2. Active Backup (lightweight option/session check)
        $backup_payload = null;
        if ($request->get_param('omit_backup') !== '1') {
            $db_backup = new DatabaseBackup();
            $active_backup = $db_backup->get_active_session(true);
            $backup_status = $active_backup['status'] ?? 'none';
            $backup_payload = [
                'is_running' => $backup_status === 'running',
                'status'     => $backup_status,
                'session'    => isset($active_backup['state']) ? [
                    'state' => array_intersect_key($active_backup['state'], array_flip([
                        'status', 'tables_completed', 'total_tables', 'start_time', 'stop_time', 'validation_status',
                    ])),
                    'telemetry' => ['overall_percent' => $active_backup['telemetry']['overall_percent'] ?? null],
                ] : null,
            ];
        }

        // Safe Mode is read separately from the log of firewall events.
        $pause_status = class_exists('\\WebCareProScanner\\Firewall\\RescueAssistantManager')
            ? \WebCareProScanner\Firewall\RescueAssistantManager::get_pause_status()
            : ['paused' => false, 'seconds_remaining' => 0];

        // 4. Protection & Privacy state
        $waf_enabled  = !empty($settings['waf_enabled']);
        $waf_mode     = (string) ($settings['waf_mode'] ?? 'protect');
        $strict_local = \WebCareProScanner\Core\PrivacyGate::is_strict_local_mode($settings);
        $preload_active = defined('WEBCARE_MICRO_WAF_PRELOAD_LOADED') && WEBCARE_MICRO_WAF_PRELOAD_LOADED;
        $user_id = get_current_user_id();
        $two_factor = $user_id > 0 ? \WebCareProScanner\Auth\TwoFactorAuth::is_user_enabled($user_id) : null;

        // 5. Last completed scan coverage summary (verified / partial / skipped / error)
        $last_scan_summary = self::get_last_scan_coverage_summary();

        // 6. Local storage health
        $storage_tier = 'file';
        if (function_exists('wp_using_ext_object_cache') && wp_using_ext_object_cache()) {
            $storage_tier = 'object_cache';
        } elseif (function_exists('apcu_enabled') && apcu_enabled()) {
            $storage_tier = 'apcu';
        }
        $vault_writable = false;
        if (class_exists('\\WebCareProScanner\\Firewall\\Core\\FastLocalStore')) {
            $state_dir = \WebCareProScanner\Firewall\Core\FastLocalStore::get_state_directory();
            $vault_writable = $state_dir !== '' && is_dir($state_dir) && wp_is_writable($state_dir);
        }

        $snapshot_status = \WebCareProScanner\Scanner\AdvisoryMatcher::health();
        // 8. Cloudflare 4-state edge status (connected | pending | applied | disconnected)
        $cloudflare_state = CloudflareController::build_edge_connection_state();

        return rest_ensure_response([
            'success'        => true,
            'timestamp'      => $now,
            'scan'           => $scan_payload,
            'backup'         => $backup_payload,
            'safe_mode'      => $pause_status,
            'containment'    => \WebCareProScanner\Security\EmergencyContainmentManager::is_active(),
            'account'        => [
                'two_factor' => $two_factor,
                'recovery_codes_remaining' => $two_factor
                    ? \WebCareProScanner\Auth\TwoFactorAuth::get_remaining_backup_codes_count($user_id) : null,
            ],
            'schedule'       => [
                'enabled' => !empty($settings['schedule_enabled']),
                'next_run' => wp_next_scheduled(\WebCareProScanner\System\SettingsManager::CRON_HOOK) ?: null,
            ],
            'protection'     => [
                'active'            => $waf_enabled && empty($pause_status['paused']),
                'waf_enabled'       => $waf_enabled,
                'waf_mode'          => $waf_mode,
                'paused'            => !empty($pause_status['paused']),
                'preload_active'    => $preload_active,
                'strict_local_mode' => $strict_local,
            ],
            'last_scan'      => $last_scan_summary,
            'storage_health' => [
                'tier'           => $storage_tier,
                'vault_writable' => $vault_writable,
                'degraded'       => !$vault_writable,
            ],
            'advisory'       => $snapshot_status,
            'cloudflare'     => $cloudflare_state,
        ]);
    }

    /**
     * Read the latest completed or partial scan row to report honest coverage counts.
     *
     * @return array<string, mixed>
     */
    private static function get_last_scan_coverage_summary(): array {
        $empty = [
            'available'         => true,
            'has_scan'          => false,
            'scan_id'           => 0,
            'status'            => 'none',
            'completed_at'      => '',
            'total_files'       => 0,
            'scanned_files'     => 0,
            'issues_found'      => 0,
            'coverage_complete' => false,
            'partial_files'     => 0,
            'skipped_files'     => 0,
            'error_files'       => 0,
        ];

        try {
            $row = \WebCareProScanner\Vault\SqliteVault::getLatestScan(null, null, 'running', requireReadable: true);
        } catch (\Throwable $error) {
            return ['available' => false, 'status' => 'unavailable', 'coverage_complete' => false];
        }

        if (!is_array($row) || empty($row['id'])) {
            return $empty;
        }

        $summary = \WebCareProScanner\Scan\ScanVaultManager::get_manifest_summary((int) $row['id'], false);
        $display = \WebCareProScanner\Scan\ScanOutcome::forDisplay($row);
        $coverage = $summary['coverage'] ?? [];
        $status = (string) ($row['status'] ?? 'unknown');
        $total = (int) ($row['total_files'] ?? 0);
        $processed = (int) ($row['scanned_files'] ?? 0);

        return [
            'has_scan'          => true,
            'scan_id'           => (int) $row['id'],
            'id'                => (int) $row['id'],
            'scan_target'       => (string) ($row['scan_target'] ?? ''),
            'created_at'        => (string) ($row['created_at'] ?? ''),
            'coverage'          => $coverage ?: null,
            'diagnostics'       => $display['diagnostics'],
            'total_issues'      => $display['total_issues'],
            'status'            => $status,
            'completed_at'      => (string) ($row['completed_at'] ?? ''),
            'total_files'       => $total,
            'scanned_files'     => $processed,
            'issues_found'      => (int) ($row['issues_found'] ?? 0),
            'coverage_available' => !empty($coverage),
            'coverage_complete' => \WebCareProScanner\Scan\ScanOutcome::complete($row, $summary),
        ] + $coverage + $empty;
    }

    /**
     * Helper to build schedule time info payload
     */
    public static function build_schedule_time_info() {
        $next_run_timestamp = wp_next_scheduled(\WebCareProScanner\System\SettingsManager::CRON_HOOK);
        $now_utc = time();
        $diff_seconds = $next_run_timestamp ? max(0, $next_run_timestamp - $now_utc) : 0;

        $tz_string = get_option('timezone_string');
        $gmt_offset = get_option('gmt_offset');
        if (empty($tz_string)) {
            $offset_sign = $gmt_offset >= 0 ? '+' : '-';
            $offset_hours = abs((int) $gmt_offset);
            $offset_mins = abs((int) (($gmt_offset - (int) $gmt_offset) * 60));
            $tz_string = sprintf('UTC%s%02d:%02d', $offset_sign, $offset_hours, $offset_mins);
        }

        $is_cron_disabled = defined('DISABLE_WP_CRON') && DISABLE_WP_CRON;

        return [
            'next_run_timestamp' => $next_run_timestamp ?: null,
            'next_scheduled_wp'  => $next_run_timestamp ? (function_exists('wp_date') ? wp_date('Y-m-d H:i:s', $next_run_timestamp) : date_i18n('Y-m-d H:i:s', $next_run_timestamp + (int) ($gmt_offset * 3600))) : null,
            'next_scheduled_gmt' => $next_run_timestamp ? gmdate('Y-m-d H:i:s', $next_run_timestamp) . ' GMT' : null,
            'diff_seconds'       => $diff_seconds,
            'current_wp_time'    => current_time('Y-m-d H:i:s'),
            'current_gmt_time'   => gmdate('Y-m-d H:i:s') . ' GMT',
            'timezone'           => $tz_string,
            'gmt_offset'         => (float) $gmt_offset,
            'cron_disabled'      => $is_cron_disabled,
        ];
    }
}
