<?php
declare(strict_types=1);

namespace WebCareProScanner\Api\Controllers;

use WebCareProScanner\Quarantine\CoreRepairManager;
use WebCareProScanner\Quarantine\QuarantineManager;
use WebCareProScanner\Quarantine\RestoreReview;
use WebCareProScanner\Vault\SqliteVault;
use WebCareProScanner\Api\ScannerRoutes;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * RemediationController
 *
 * Remediation, Quarantine & Forensics REST Controller.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
require_once __DIR__ . '/AbstractApiController.php';

final class RemediationController extends AbstractApiController {

    /**
     * Register endpoints for this domain.
     *
     * @param string   $namespace REST API route namespace.
     * @param callable $permission Permission callback.
     */
    public static function register(string $namespace, callable $permission): void {
        register_rest_route($namespace, '/quarantine', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'quarantine_file'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/quarantine/preview', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'preview_isolation'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/quarantine/(?P<id>\d+)/preview', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'preview_quarantine'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/quarantine/search', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'list_quarantine'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/quarantine/(?P<id>\d+)/restore', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'restore_quarantine'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/quarantine/restored', [
            'methods'             => 'DELETE',
            'callback'            => [self::class, 'clear_restored_quarantine'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/quarantine/(?P<id>\d+)', [
            'methods'             => 'DELETE',
            'callback'            => [self::class, 'delete_quarantine'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/quarantine/repair', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'repair_core_file'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/quarantine', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'list_quarantine'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/remediation/strip', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'remediate_strip_webshell'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/remediation/surgical-preview', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'remediate_surgical_preview'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/remediation/surgical-apply', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'remediate_surgical_apply'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/remediation/restore-plugin', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'remediate_restore_plugin'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/remediation/restore-theme', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'remediate_restore_theme'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/remediation/restore-core', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'remediate_restore_core'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/remediation/fix-permissions', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'remediate_fix_permissions'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/remediation/delete-file', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'remediate_delete_file'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/remediation/disable-wp-debug', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'remediate_disable_wp_debug'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/permissions/audit', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'permissions_audit'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/permissions/fix-all', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'permissions_fix_all'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/persistence/audit', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'persistence_audit'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/persistence/neutralize', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'persistence_neutralize'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/attack-chain/audit', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'attack_chain_audit'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/remediation/backups', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_remediation_backups'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/remediation/rollback', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'rollback_remediation'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/remediation/delete-cron-hook', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'remediate_delete_cron_hook'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/database/remediate', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'remediate_database_row'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/database/row', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'get_database_row'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/user/review', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'review_user'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/user/remediate', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'remediate_user'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/users/backups', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_user_backups'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/users/restore', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'restore_user_account'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/users/backups/delete', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'delete_user_backup'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/database/rogue-admin-audit', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_rogue_admin_audit'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/transactions/list', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_remediation_transactions'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/transactions/rollback', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'rollback_remediation_transaction'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/reinfection-watchdog/status', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_reinfection_watchdog_status'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/reinfection-watchdog/register', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'register_reinfection_watch'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/reinfection-watchdog/dismiss', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'dismiss_reinfection_watch'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/reinfection-watchdog/check-now', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'check_reinfection_watchdog_now'],
            'permission_callback' => $permission,
        ]);

    }

    public static function preview_isolation(\WP_REST_Request $request) {
        return self::isolate_finding($request, true);
    }

    public static function quarantine_file(\WP_REST_Request $request) {
        return self::isolate_finding($request, false);
    }

    private static function isolate_finding(\WP_REST_Request $request, bool $preview) {
        if (is_multisite() || !current_user_can('manage_options') || !current_user_can('upload_files')) {
            return new \WP_Error('rest_forbidden', __('Managing quarantined files requires administrator and media permissions.', 'webcare-pro-security'), ['status' => 403]);
        }
        $issue_id = $request->get_param('issue_id');
        $scan_id = $request->get_param('scan_id');
        if (!is_int($issue_id) || $issue_id < 1 || !is_int($scan_id) || $scan_id < 1) {
            return new \WP_Error('invalid_finding', __('Choose a saved scan finding.', 'webcare-pro-security'), ['status' => 400]);
        }
        $finding = SqliteVault::getFinding($issue_id);
        $scan = SqliteVault::getScan($scan_id);
        if (!$finding || !$scan || $finding['scan_id'] !== $scan_id || $finding['status'] !== 'open'
            || in_array($scan['status'], ['running', 'aborted', 'failed'], true)) {
            return new \WP_Error('stale_finding', __('Review an open finding from a finished scan before isolating a file.', 'webcare-pro-security'), ['status' => 409]);
        }
        $path = (string) ($finding['file_path'] ?? '');
        if (!\WebCareProScanner\Filesystem\PathValidator::is_absolute_path($path)) {
            $path = ABSPATH . ltrim($path, '/');
        }
        $real = self::resolve_contained_abspath_file($path);
        if (!$real || !\WebCareProScanner\Filesystem\PathValidator::allows_direct_remediation($real)
            || !\WebCareProScanner\Filesystem\PathValidator::is_inside_root($real, ABSPATH, true)) {
            return new \WP_Error('unavailable_file', __('This file cannot be moved and restored here. Review managed or executable files with WordPress or your host.', 'webcare-pro-security'), ['status' => 409]);
        }
        if ($preview) {
            $digest = @hash_file('sha256', $real);
            $size = @filesize($real);
            if (!$digest || $size === false) {
                return new \WP_Error('file_unreadable', __('The original file could not be verified.', 'webcare-pro-security'), ['status' => 409]);
            }
            return rest_ensure_response([
                'success' => true, 'file' => RestoreReview::display_path($real), 'file_size' => $size,
                'sha256' => $digest, 'issue_id' => $issue_id, 'scan_id' => $scan_id,
            ]);
        }
        $expected = $request->get_param('sha256');
        if (!is_string($expected) || !preg_match('/^[a-f0-9]{64}$/D', $expected)) {
            return new \WP_Error('preview_required', __('Preview the current file before moving it.', 'webcare-pro-security'), ['status' => 400]);
        }
        return rest_ensure_response((new QuarantineManager())->quarantine_file($real, $scan_id, $issue_id, $expected));
    }

    private static function quarantine_target(\WP_REST_Request $request): int|\WP_Error {
        if (is_multisite() || !current_user_can('manage_options') || !current_user_can('upload_files')) {
            return new \WP_Error('rest_forbidden', __('Managing quarantined files requires administrator and media permissions.', 'webcare-pro-security'), ['status' => 403]);
        }
        $raw = $request->get_url_params()['id'] ?? '';
        $id = (int) $raw;
        $supplied = $request->get_param('id');
        if ($id < 1 || (!is_string($supplied) && !is_int($supplied)) || (string) $id !== (string) $raw || (string) $supplied !== (string) $raw) {
            return new \WP_Error('invalid_record', __('Select a single file in the current vault list.', 'webcare-pro-security'), ['status' => 400]);
        }
        return $id;
    }

    public static function preview_quarantine(\WP_REST_Request $request) {
        $id = self::quarantine_target($request);
        if ($id instanceof \WP_Error) {
            return $id;
        }
        return rest_ensure_response((new QuarantineManager())->preview_restore($id));
    }

    public static function restore_quarantine(\WP_REST_Request $request) {
        $id = self::quarantine_target($request);
        if ($id instanceof \WP_Error) {
            return $id;
        }
        $revision = $request->get_param('revision');
        if (!is_string($revision) || !preg_match('/^[a-f0-9]{64}$/D', $revision)
            || $request->get_param('overwrite') !== null || $request->get_param('allow_legacy') !== null) {
            return new \WP_Error('preview_required', __('Preview the current file before restoring it to a vacant location.', 'webcare-pro-security'), ['status' => 400]);
        }
        $result = (new QuarantineManager())->restore_file($id, false, $revision);
        if (empty($result['success'])) {
            $result['verification'] = !empty($result['rollback_ok']) ? 'rolled_back' : 'incomplete';
            $result['checked_at'] = gmdate('c');
        }
        return rest_ensure_response($result);
    }

    public static function delete_quarantine(\WP_REST_Request $request) {
        $id = self::quarantine_target($request);
        if ($id instanceof \WP_Error) {
            return $id;
        }
        $status = $request->get_param('status');
        $digest = $request->get_param('sha256');
        if (!in_array($status, ['quarantined', 'restored'], true) || !is_string($digest) || !preg_match('/^[a-f0-9]{64}$/D', $digest)) {
            return new \WP_Error('invalid_record', __('Refresh the file details before removing this record.', 'webcare-pro-security'), ['status' => 400]);
        }
        return rest_ensure_response((new QuarantineManager())->delete_record($id, $status, $digest));
    }

    public static function clear_restored_quarantine(\WP_REST_Request $request) {
        if (is_multisite() || !current_user_can('manage_options') || !current_user_can('upload_files')) {
            return new \WP_Error('rest_forbidden', __('Managing quarantined files requires administrator and media permissions.', 'webcare-pro-security'), ['status' => 403]);
        }
        $ids = $request->get_param('ids');
        if (!is_array($ids) || !array_is_list($ids) || !$ids || count($ids) > 25
            || array_filter($ids, static fn($id): bool => !is_int($id) || $id < 1)
            || count(array_unique($ids)) !== count($ids)) {
            return new \WP_Error('invalid_records', __('Review the restored entries on this page before removing them.', 'webcare-pro-security'), ['status' => 400]);
        }
        return rest_ensure_response((new QuarantineManager())->clear_restored_records($ids));
    }

    public static function list_quarantine(\WP_REST_Request $request) {
        $page = $request->get_param('page') ?? 1;
        $status = $request->get_param('status') ?? 'all';
        $search = $request->get_method() === 'POST' ? ($request->get_param('search') ?? '') : '';
        if ((!is_int($page) && !is_string($page)) || !preg_match('/^[1-9][0-9]{0,8}$/D', (string) $page)
            || !in_array($status, ['all', 'restored', 'quarantined'], true) || !is_string($search) || strlen($search) > 512) {
            return new \WP_Error('invalid_filters', __('Check the file search, status and page number.', 'webcare-pro-security'), ['status' => 400]);
        }
        try {
            $result = SqliteVault::quarantinePage($status, sanitize_text_field($search), (int) $page);
            $result['records'] = array_map(static function (array $row): array {
                $row['original_path'] = RestoreReview::display_path((string) $row['original_path']);
                return array_intersect_key($row, array_flip([
                    'id', 'original_path', 'sha256', 'status', 'file_size', 'quarantined_at', 'restored_at',
                ]));
            }, $result['records']);
            return rest_ensure_response(['success' => true, 'checked_at' => gmdate('c')] + $result);
        } catch (\Throwable $error) {
            return new \WP_Error('vault_unavailable', __('Quarantine records unavailable. Retry when private storage is ready.', 'webcare-pro-security'), ['status' => 503]);
        }
    }

    /**
     * Safely repair an infected core file by pulling the pristine version from WP.org.
     */
    public static function repair_core_file(\WP_REST_Request $request) {
        if (is_multisite() && !current_user_can('manage_network')) {
            return new \WP_Error('rest_forbidden', __('Multisite network administrator privileges required.', 'webcare-pro-security'), ['status' => 403]);
        }
        $file_path = sanitize_text_field($request->get_param('file_path'));
        $issue_id = (int) $request->get_param('issue_id');

        if (empty($file_path)) {
            return new \WP_Error('missing_params', __('File path is required.', 'webcare-pro-security'), ['status' => 400]);
        }

        $repair_manager = new CoreRepairManager();
        $result = $repair_manager->repair_core_file($file_path);

        if ($result['success'] && $issue_id) {
            \WebCareProScanner\Vault\SqliteVault::updateFinding((int) $issue_id, ['status' => 'repaired']);
        }

        return rest_ensure_response($result);
    }

    public static function remediate_strip_webshell(\WP_REST_Request $request) {
        if (is_multisite() && !current_user_can('manage_network')) {
            return new \WP_Error('rest_forbidden', __('Multisite network administrator privileges required to modify system files.', 'webcare-pro-security'), ['status' => 403]);
        }

        $params = $request->get_json_params() ?: [];
        $file_path = !empty($params['file_path']) ? sanitize_text_field(wp_unslash($params['file_path'])) : '';
        $issue_id = !empty($params['issue_id']) ? (int) $params['issue_id'] : null;

        if (empty($file_path)) {
            return new \WP_Error('missing_param', __('Missing file_path parameter.', 'webcare-pro-security'), ['status' => 400]);
        }

        $manager = new \WebCareProScanner\Remediation\RemediationManager();
        $result = $manager->strip_malware_injection($file_path, $issue_id);

        return rest_ensure_response($result);
    }

    public static function remediate_restore_plugin(\WP_REST_Request $request) {
        if (is_multisite() && !current_user_can('manage_network')) {
            return new \WP_Error('rest_forbidden', __('Multisite network administrator privileges required to restore plugin files.', 'webcare-pro-security'), ['status' => 403]);
        }

        $params = $request->get_json_params() ?: [];
        $file_path = !empty($params['file_path']) ? sanitize_text_field(wp_unslash($params['file_path'])) : '';
        $issue_id = !empty($params['issue_id']) ? (int) $params['issue_id'] : null;

        if (empty($file_path)) {
            return new \WP_Error('missing_param', __('Missing file_path parameter.', 'webcare-pro-security'), ['status' => 400]);
        }

        $manager = new \WebCareProScanner\Remediation\RemediationManager();
        $result = $manager->restore_official_plugin_file($file_path, $issue_id);

        return rest_ensure_response($result);
    }

    public static function remediate_restore_theme(\WP_REST_Request $request) {
        if (is_multisite() && !current_user_can('manage_network')) {
            return new \WP_Error('rest_forbidden', __('Multisite network administrator privileges required to restore theme files.', 'webcare-pro-security'), ['status' => 403]);
        }

        $params = $request->get_json_params() ?: [];
        $file_path = !empty($params['file_path']) ? sanitize_text_field(wp_unslash($params['file_path'])) : '';
        $issue_id = !empty($params['issue_id']) ? (int) $params['issue_id'] : null;

        if (empty($file_path)) {
            return new \WP_Error('missing_param', __('Missing file_path parameter.', 'webcare-pro-security'), ['status' => 400]);
        }

        $manager = new \WebCareProScanner\Remediation\RemediationManager();
        $result = $manager->restore_official_theme_file($file_path, $issue_id);

        return rest_ensure_response($result);
    }

    public static function remediate_restore_core(\WP_REST_Request $request) {
        if (is_multisite() && !current_user_can('manage_network')) {
            return new \WP_Error('rest_forbidden', __('Multisite network administrator privileges required to restore core files.', 'webcare-pro-security'), ['status' => 403]);
        }

        $params = $request->get_json_params() ?: [];
        $file_path = !empty($params['file_path']) ? sanitize_text_field(wp_unslash($params['file_path'])) : '';
        $issue_id = !empty($params['issue_id']) ? (int) $params['issue_id'] : null;

        if (empty($file_path)) {
            return new \WP_Error('missing_param', __('Missing file_path parameter.', 'webcare-pro-security'), ['status' => 400]);
        }

        $manager = new \WebCareProScanner\Remediation\RemediationManager();
        $result = $manager->restore_official_core_file($file_path, $issue_id);

        return rest_ensure_response($result);
    }

    public static function remediate_fix_permissions(\WP_REST_Request $request) {
        if (is_multisite() && !current_user_can('manage_network')) {
            return new \WP_Error('rest_forbidden', __('Multisite network administrator privileges required to modify filesystem permissions.', 'webcare-pro-security'), ['status' => 403]);
        }

        $params = $request->get_json_params() ?: [];
        $file_path = !empty($params['file_path']) ? sanitize_text_field(wp_unslash($params['file_path'])) : '';
        $issue_id = !empty($params['issue_id']) ? (int) $params['issue_id'] : null;
        $target_perm = !empty($params['target_perm']) ? sanitize_text_field(wp_unslash($params['target_perm'])) : null;

        if (empty($file_path)) {
            return new \WP_Error('missing_param', __('Missing file_path parameter.', 'webcare-pro-security'), ['status' => 400]);
        }

        $manager = new \WebCareProScanner\Remediation\RemediationManager();
        $result = $manager->fix_permissions($file_path, $target_perm, $issue_id);

        return rest_ensure_response($result);
    }

    public static function remediate_delete_file(\WP_REST_Request $request) {
        if (is_multisite() && !current_user_can('manage_network')) {
            return new \WP_Error('rest_forbidden', __('Multisite network administrator privileges required to delete system files.', 'webcare-pro-security'), ['status' => 403]);
        }

        $params = $request->get_json_params() ?: [];
        $file_path = !empty($params['file_path']) ? sanitize_text_field(wp_unslash($params['file_path'])) : '';
        $issue_id = !empty($params['issue_id']) ? (int) $params['issue_id'] : null;

        if (empty($file_path)) {
            return new \WP_Error('missing_param', __('Missing file_path parameter.', 'webcare-pro-security'), ['status' => 400]);
        }

        $manager = new \WebCareProScanner\Remediation\RemediationManager();
        $result = $manager->delete_file($file_path, $issue_id);

        return rest_ensure_response($result);
    }

    public static function remediate_disable_wp_debug(\WP_REST_Request $request) {
        if (is_multisite() && !current_user_can('manage_network')) {
            return new \WP_Error('rest_forbidden', __('Multisite network administrator privileges required to modify wp-config.php.', 'webcare-pro-security'), ['status' => 403]);
        }

        $params = $request->get_json_params() ?: [];
        $file_path = !empty($params['file_path']) ? sanitize_text_field(wp_unslash($params['file_path'])) : '';
        $issue_id = !empty($params['issue_id']) ? (int) $params['issue_id'] : null;

        $manager = new \WebCareProScanner\Remediation\RemediationManager();
        $result = $manager->disable_wp_debug($file_path, $issue_id);

        return rest_ensure_response($result);
    }

    public static function permissions_audit(\WP_REST_Request $request) {
        $manager = new \WebCareProScanner\Hardening\PermissionHardeningManager();
        $result = $manager->audit();
        return rest_ensure_response($result);
    }

    public static function permissions_fix_all(\WP_REST_Request $request) {
        if (is_multisite() && !current_user_can('manage_network')) {
            return new \WP_Error('rest_forbidden', __('Multisite network administrator privileges required to modify filesystem permissions.', 'webcare-pro-security'), ['status' => 403]);
        }

        $manager = new \WebCareProScanner\Hardening\PermissionHardeningManager();
        $result = $manager->fix_all();
        return rest_ensure_response($result);
    }

    public static function persistence_audit(\WP_REST_Request $request) {
        $scanner = new \WebCareProScanner\WordPress\PersistenceScanner();
        $result = $scanner->audit_full();
        return rest_ensure_response($result);
    }

    public static function persistence_neutralize(\WP_REST_Request $request) {
        if (is_multisite() && !current_user_can('manage_network')) {
            return new \WP_Error('rest_forbidden', __('Multisite network administrator privileges required to neutralize persistence mechanisms.', 'webcare-pro-security'), ['status' => 403]);
        }

        $params = $request->get_json_params() ?: [];
        $type = sanitize_key($params['type'] ?? '');
        $id = sanitize_text_field(wp_unslash($params['id'] ?? ''));
        $bulk = !empty($params['bulk']);

        $scanner = new \WebCareProScanner\WordPress\PersistenceScanner();

        if ($bulk) {
            $result = $scanner->neutralize_all();
            return rest_ensure_response($result);
        }

        if (empty($type) || empty($id)) {
            return new \WP_Error('missing_params', __('Type and identifier are required.', 'webcare-pro-security'), ['status' => 400]);
        }

        $result = $scanner->neutralize_item($type, $id);
        if (!$result['success']) {
            return new \WP_Error('neutralize_failed', $result['message'], ['status' => 500]);
        }

        return rest_ensure_response($result);
    }

    public static function attack_chain_audit(\WP_REST_Request $request) {
        if (is_multisite() || !current_user_can('manage_options')) {
            return new \WP_Error('rest_forbidden', __('Administrator permission is required.', 'webcare-pro-security'), ['status' => 403]);
        }
        $id = $request->get_param('scan_id');
        $offset = $request->get_param('offset') ?? 0;
        $snapshot = $request->get_param('snapshot') ?? '';
        if (($id !== null && ((!is_string($id) && !is_int($id)) || !preg_match('/^[1-9][0-9]{0,15}$/D', (string) $id)))
            || (!is_string($offset) && !is_int($offset)) || !preg_match('/^[0-9]{1,9}$/D', (string) $offset)
            || (int) $offset % \WebCareProScanner\Forensics\AttackChainEngine::LIMIT !== 0 || !is_string($snapshot)
            || ($snapshot !== '' && !preg_match('/^[a-f0-9]{64}$/D', $snapshot)) || ((int) $offset > 0 && ($id === null || !$snapshot))) {
            return new \WP_Error('invalid_page', __('Choose a saved scan and a valid page.', 'webcare-pro-security'), ['status' => 400]);
        }
        try {
            $engine = new \WebCareProScanner\Forensics\AttackChainEngine();
            return rest_ensure_response($engine->audit_attack_chains($id === null ? null : (int) $id, (int) $offset, $snapshot));
        } catch (\Throwable) {
            return new \WP_Error('chain_unavailable', __('The scan changed or could not be read. Reload the first page.', 'webcare-pro-security'), ['status' => 409]);
        }
    }

    public static function get_remediation_backups() {
        $manager = new \WebCareProScanner\Remediation\RemediationManager();
        return rest_ensure_response([
            'backups' => $manager->get_backups(),
        ]);
    }

    public static function rollback_remediation(\WP_REST_Request $request) {
        $params = $request->get_json_params() ?: [];
        $backup_id = !empty($params['backup_id']) ? sanitize_text_field(wp_unslash($params['backup_id'])) : '';

        if (empty($backup_id)) {
            return new \WP_Error('missing_param', __('Missing backup_id parameter.', 'webcare-pro-security'), ['status' => 400]);
        }

        $manager = new \WebCareProScanner\Remediation\RemediationManager();
        $result = $manager->rollback_remediation($backup_id);

        return rest_ensure_response($result);
    }

    public static function remediate_delete_cron_hook(\WP_REST_Request $request) {
        $params = $request->get_json_params() ?: [];
        $hook_name = !empty($params['hook_name']) ? sanitize_text_field(wp_unslash($params['hook_name'])) : '';
        $issue_id = !empty($params['issue_id']) ? (int) $params['issue_id'] : null;

        if (empty($hook_name) && !empty($params['file_path'])) {
            $path = sanitize_text_field(wp_unslash($params['file_path']));
            if (strpos($path, 'cron:hook:') === 0) {
                $hook_name = substr($path, strlen('cron:hook:'));
            } else {
                $hook_name = $path;
            }
        }

        if (empty($hook_name)) {
            return new \WP_Error('missing_param', __('Missing hook_name parameter.', 'webcare-pro-security'), ['status' => 400]);
        }

        // Safety check: protect essential WordPress core cron hooks from being cleared
        $protected_core_crons = [
            'wp_version_check',
            'wp_update_plugins',
            'wp_update_themes',
            'recovery_mode_clean_expired_keys',
            'wp_scheduled_delete',
            'delete_expired_transients',
            'wp_privacy_delete_old_export_files',
        ];

        if (in_array($hook_name, $protected_core_crons, true)) {
            return new \WP_Error('protected_core_hook', __('Cannot delete essential WordPress core system cron hooks.', 'webcare-pro-security'), ['status' => 403]);
        }

        // Clear all scheduled instances of this cron hook
        $cleared = wp_clear_scheduled_hook($hook_name);

        if ($issue_id) {
            \WebCareProScanner\Vault\SqliteVault::updateFinding((int) $issue_id, ['status' => 'repaired']);
        }

        return rest_ensure_response([
            'success' => true,
            /* translators: %s: cron hook name */
            'message' => sprintf(__('Scheduled cron hook "%s" was successfully removed from the WordPress database.', 'webcare-pro-security'), $hook_name),
            'cleared' => $cleared,
            'hook'    => $hook_name,
        ]);
    }

    public static function get_database_row(\WP_REST_Request $request) {
        return self::content_request($request, false);
    }

    public static function remediate_database_row(\WP_REST_Request $request) {
        return self::content_request($request, true);
    }

    private static function content_request(\WP_REST_Request $request, bool $commit) {
        if (is_multisite() || !current_user_can('manage_options')) {
            return new \WP_Error('rest_forbidden', __('Administrator permission is required.', 'webcare-pro-security'), ['status' => 403]);
        }
        $params = $request->get_json_params();
        $keys = $commit ? ['issue_id', 'revision'] : ['issue_id'];
        if (!is_array($params) || array_diff(array_keys($params), $keys)
            || !is_int($params['issue_id'] ?? null) || $params['issue_id'] < 1
            || ($commit && (!is_string($params['revision'] ?? null) || !preg_match('/^[a-f0-9]{64}$/D', $params['revision'])))) {
            return new \WP_Error('invalid_request', __('Review a current content finding first.', 'webcare-pro-security'), ['status' => 400]);
        }
        try {
            $service = new \WebCareProScanner\Database\DatabaseRemediationManager();
            $result = $commit ? $service->clear_field($params['issue_id'], $params['revision']) : $service->review($params['issue_id']);
        } catch (\Throwable) {
            return new \WP_Error('content_unverified', __('Could not confirm the result. Check Recovery and the live content before retrying.', 'webcare-pro-security'), ['status' => 503]);
        }
        if (empty($result['success'])) {
            return new \WP_Error('content_unavailable', $result['message'], ['status' => 409]);
        }
        $response = new \WP_REST_Response($result, 200);
        $response->header('Cache-Control', 'private, no-store');
        return $response;
    }

    public static function review_user(\WP_REST_Request $request) {
        return self::account_request($request, false);
    }

    public static function remediate_user(\WP_REST_Request $request) {
        return self::account_request($request, true);
    }

    private static function account_request(\WP_REST_Request $request, bool $commit) {
        $data = $request->get_json_params();
        if (!is_array($data) || is_multisite() || !current_user_can('manage_options')) {
            return new \WP_Error('rest_forbidden', __('Administrator permission is required.', 'webcare-pro-security'), ['status' => 403]);
        }
        try {
            $result = \WebCareProScanner\WordPress\AccountAction::handle($data, $commit);
        } catch (\Throwable) {
            return new \WP_Error('account_check', __('Check WordPress Users and Recovery before trying again. The result could not be confirmed.', 'webcare-pro-security'), ['status' => 503]);
        }
        if (empty($result['success'])) {
            return new \WP_Error('account_changed', $result['error'] ?? __('Refresh and check the selection again.', 'webcare-pro-security'), ['status' => 409]);
        }
        $response = new \WP_REST_Response($result, 200);
        $response->header('Cache-Control', 'private, no-store');
        return $response;
    }

    /** Return only the account fields needed for individual review. */
    public static function get_user_backups(\WP_REST_Request $request) {
        try {
            $backups = (new \WebCareProScanner\WordPress\UserRemediationManager())->list_user_backups();
        } catch (\Throwable) {
            return new \WP_Error('account_read', __('Could not verify all saved account copies. Check private storage and try again.', 'webcare-pro-security'), ['status' => 503]);
        }
        return rest_ensure_response(['success' => true, 'backups' => $backups, 'count' => count($backups)]);
    }

    public static function restore_user_account(\WP_REST_Request $request) {
        return self::account_copy($request, false);
    }

    public static function delete_user_backup(\WP_REST_Request $request) {
        return self::account_copy($request, true);
    }

    private static function account_copy(\WP_REST_Request $request, bool $delete) {
        $body = $request->get_json_params();
        $name = $body['backup_file'] ?? null;
        $revision = $body['revision'] ?? null;
        if (!is_array($body) || count($body) !== 2 || !is_string($name) || !is_string($revision)
            || !preg_match('/^[a-f0-9]{64}$/D', $revision)
            || \WebCareProScanner\Security\RotationInventory::format('remediation-backups/' . $name) !== 'account') {
            return new \WP_Error('account_copy', __('Review an individual saved copy first.', 'webcare-pro-security'), ['status' => 400]);
        }
        try {
            $manager = new \WebCareProScanner\WordPress\UserRemediationManager();
            $result = $delete ? $manager->delete_backup_file($name, $revision) : $manager->restore_user($name, $revision);
        } catch (\Throwable) {
            return new \WP_Error('account_unavailable', __('Could not verify this change. Refresh and check the saved account.', 'webcare-pro-security'), ['status' => 503]);
        }
        if (empty($result['success'])) {
            return new \WP_Error('account_changed', $result['error'], ['status' => 409]);
        }
        return rest_ensure_response($result);
    }

    /**
     * Database: Get Rogue Administrator & Micro-Anomaly Audit
     */
    public static function get_rogue_admin_audit(\WP_REST_Request $request) {
        $audit = \WebCareProScanner\Database\RogueAdminAnomalyDetector::audit_users_and_anomalies();
        return rest_ensure_response([
            'success' => true,
            'audit'   => $audit,
        ]);
    }

    public static function get_remediation_transactions(\WP_REST_Request $request) {
        try {
            $list = \WebCareProScanner\Remediation\TransactionalRemediation::list_transactions();
        } catch (\Throwable) {
            return new \WP_Error('repair_read', __('Could not verify all repair records. Check private storage and refresh.', 'webcare-pro-security'), ['status' => 503]);
        }
        return rest_ensure_response(['success' => true, 'transactions' => $list, 'count' => count($list)]);
    }

    public static function rollback_remediation_transaction(\WP_REST_Request $request) {
        $params = $request->get_json_params();
        $tx_id = $params['tx_id'] ?? '';
        $revision = $params['revision'] ?? '';
        if (!is_array($params) || count($params) !== 2 || !is_string($tx_id) || !is_string($revision)
            || !preg_match('/^[a-f0-9]{64}$/D', $revision) || !\WebCareProScanner\Remediation\TransactionalRemediation::sanitize_tx_id($tx_id)) {
            return new \WP_Error('invalid_tx', __('Review the repair record first.', 'webcare-pro-security'), ['status' => 400]);
        }
        try {
            $result = \WebCareProScanner\Remediation\TransactionalRemediation::rollback_transaction($tx_id, $revision);
        } catch (\Throwable) {
            return new \WP_Error('repair_unavailable', __('Check the repair record before retrying. The change could not be confirmed.', 'webcare-pro-security'), ['status' => 503]);
        }
        if (empty($result['success'])) {
            return new \WP_Error('repair_changed', $result['message'], ['status' => 409]);
        }
        return rest_ensure_response([
            'success' => true, 'tx_id' => $tx_id, 'verification' => 'verified',
            'message' => __('Rollback verified. Check the affected pages and scan again.', 'webcare-pro-security'),
        ]);
    }

    public static function get_reinfection_watchdog_status() {
        return rest_ensure_response(\WebCareProScanner\Quarantine\ReinfectionWatchdog::get_status());
    }

    public static function register_reinfection_watch(\WP_REST_Request $request) {
        $params = $request->get_json_params() ?: [];
        $file_path = sanitize_text_field($params['file_path'] ?? '');
        $status = sanitize_key($params['expected_status'] ?? 'deleted');
        $clean_hash = sanitize_text_field($params['clean_hash'] ?? '');
        $reason = sanitize_text_field($params['reason'] ?? '');

        if (empty($file_path)) {
            return new \WP_Error('missing_param', __('Missing file_path parameter.', 'webcare-pro-security'), ['status' => 400]);
        }

        $res = \WebCareProScanner\Quarantine\ReinfectionWatchdog::register_watch($file_path, $status, $clean_hash ?: null, $reason);
        return rest_ensure_response($res);
    }

    public static function dismiss_reinfection_watch(\WP_REST_Request $request) {
        $params = $request->get_json_params() ?: [];
        $watch_id = sanitize_key($params['watch_id'] ?? '');
        if (empty($watch_id)) {
            return new \WP_Error('missing_param', __('Missing watch_id parameter.', 'webcare-pro-security'), ['status' => 400]);
        }

        $res = \WebCareProScanner\Quarantine\ReinfectionWatchdog::dismiss_watch($watch_id);
        return rest_ensure_response([
            'success' => $res,
            'message' => $res ? __('Watchdog monitor dismissed.', 'webcare-pro-security') : __('Watch not found.', 'webcare-pro-security'),
            'status'  => \WebCareProScanner\Quarantine\ReinfectionWatchdog::get_status(),
        ]);
    }

    public static function check_reinfection_watchdog_now() {
        $res = \WebCareProScanner\Quarantine\ReinfectionWatchdog::inspect_all_monitors();
        return rest_ensure_response(array_merge([
            'status' => \WebCareProScanner\Quarantine\ReinfectionWatchdog::get_status(),
        ], $res));
    }

    /**
     * Check whether a stored finding row is eligible for Surgical Clean when issue_id is provided.
     *
     * @param array<string, mixed> $finding Stored SqliteVault finding row.
     */
    public static function is_finding_surgical_eligible(array $finding): bool {
        $engine       = (string) ($finding['engine'] ?? '');
        $type         = (string) ($finding['type'] ?? '');
        $severity     = strtolower((string) ($finding['severity'] ?? ''));
        $corroborated = !empty($finding['malware_corroborated']);

        if (
            $engine === 'extension-review'
            || str_ends_with($type, '_checksums_unavailable')
            || in_array($type, [
                'inactive_plugin_artifact',
                'dropin_review',
                'exposed_sensitive_file',
                'unsafe_permissions',
                'perms_changed',
                'owner_changed',
                'symlink_created',
                'exposed_config_backup',
                'exposed_db_tool',
                'username_enumeration_risk',
                'generic_admin_username',
            ], true)
            || str_starts_with($type, 'wp_debug')
            || str_contains($type, 'missing_')
        ) {
            return false;
        }
        if (in_array($type, ['unknown_plugin_file', 'unknown_theme_file'], true) && !$corroborated) {
            return false;
        }
        if (!$corroborated && in_array($severity, ['info', 'low'], true)) {
            return false;
        }

        $eligible_engines = [
            'malware',
            'malware-webshell',
            'malware-obfuscation',
            'malware-deobfuscator',
            'malware-heuristic',
            'malware-hash',
            'malware-strings',
            'malware-javascript',
            'uploads-scanner',
            'self-healing-loop',
            'lotl-hook-sentinel',
        ];
        $eligible_types = [
            'modified',
            'modified_core_file',
            'modified_plugin_file',
            'modified_theme_file',
            'injected_critical_file',
            'injected_wp_config',
            'backdoored_dropin_file',
            'backdoored_mu_plugin',
            'malicious_dropin',
            'malicious_mu_plugin',
            'self_healing_malware_resurrection',
        ];

        return $corroborated || in_array($engine, $eligible_engines, true) || in_array($type, $eligible_types, true);
    }

    /**
     * POST /remediation/surgical-preview
     * Dry-run preview of surgical malware disinfection without modifying disk.
     */
    public static function remediate_surgical_preview(\WP_REST_Request $request): \WP_REST_Response|\WP_Error {
        $params    = $request->get_json_params() ?: [];
        $file_path = sanitize_text_field((string) ($params['file_path'] ?? ''));
        $issue_id  = !empty($params['issue_id']) ? (int) $params['issue_id'] : null;
        $resolved  = self::resolve_contained_abspath_file($file_path);
        if ($resolved === null) {
            return new \WP_Error('invalid_path', __('File path must exist inside the WordPress installation root.', 'webcare-pro-security'), ['status' => 400]);
        }
        if ($issue_id && class_exists(\WebCareProScanner\Vault\SqliteVault::class)) {
            $finding = \WebCareProScanner\Vault\SqliteVault::getFinding($issue_id);
            if (is_array($finding) && !self::is_finding_surgical_eligible($finding)) {
                return new \WP_Error('not_surgical_eligible', __('Surgical Clean is only available for confirmed malware, injection, or modified executable findings.', 'webcare-pro-security'), ['status' => 400]);
            }
        }

        return rest_ensure_response(\WebCareProScanner\Remediation\SurgicalDisinfector::preview($resolved));
    }

    /**
     * POST /remediation/surgical-apply
     * Executes confirmed surgical disinfection with vault snapshot and automatic PulseHealthCheck rollback.
     */
    public static function remediate_surgical_apply(\WP_REST_Request $request): \WP_REST_Response|\WP_Error {
        $params    = $request->get_json_params() ?: [];
        $file_path = sanitize_text_field((string) ($params['file_path'] ?? ''));
        $confirmed = !empty($params['confirmed']);
        $issue_id  = !empty($params['issue_id']) ? (int) $params['issue_id'] : null;
        $resolved  = self::resolve_contained_abspath_file($file_path);
        if ($resolved === null) {
            return new \WP_Error('invalid_path', __('File path must exist inside the WordPress installation root.', 'webcare-pro-security'), ['status' => 400]);
        }
        if ($issue_id && class_exists(\WebCareProScanner\Vault\SqliteVault::class)) {
            $finding = \WebCareProScanner\Vault\SqliteVault::getFinding($issue_id);
            if (is_array($finding) && !self::is_finding_surgical_eligible($finding)) {
                return new \WP_Error('not_surgical_eligible', __('Surgical Clean is only available for confirmed malware, injection, or modified executable findings.', 'webcare-pro-security'), ['status' => 400]);
            }
        }

        $res = \WebCareProScanner\Remediation\SurgicalDisinfector::disinfect($resolved, $confirmed, true);
        if (!empty($res['success']) && class_exists(\WebCareProScanner\Vault\SqliteVault::class)) {
            if ($issue_id) {
                \WebCareProScanner\Vault\SqliteVault::updateFinding($issue_id, ['status' => 'repaired']);
            }
            $normalized = function_exists('wp_normalize_path') ? wp_normalize_path($resolved) : str_replace('\\', '/', $resolved);
            \WebCareProScanner\Vault\SqliteVault::updateFindingsWhere(
                ['file_paths' => [$resolved, $normalized], 'status_not' => 'repaired'],
                ['status' => 'repaired']
            );
        }

        return rest_ensure_response($res);
    }

    private static function resolve_contained_abspath_file(string $file_path): ?string {
        if ($file_path === '' || is_link($file_path)) {
            return null;
        }
        $real_file = realpath($file_path);
        if ($real_file === false || !is_file($real_file)) {
            return null;
        }
        $wp_roots = \WebCareProScanner\Filesystem\PathValidator::get_wordpress_roots();
        if (!\WebCareProScanner\Filesystem\PathValidator::is_inside_any_root($real_file, $wp_roots)) {
            return null;
        }
        return $real_file;
    }
}
