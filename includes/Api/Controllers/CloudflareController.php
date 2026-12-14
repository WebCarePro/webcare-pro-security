<?php
declare(strict_types=1);

namespace WebCareProScanner\Api\Controllers;

use WebCareProScanner\Firewall\ThreatIntelNetwork;
use WebCareProScanner\Api\ScannerRoutes;
use WebCareProScanner\Edge\FreePlanAdvisor;
use WebCareProScanner\Edge\FreePlanOrchestrator;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * CloudflareController
 *
 * Cloudflare & Threat Intel REST Controller.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
require_once __DIR__ . '/AbstractApiController.php';

final class CloudflareController extends AbstractApiController {

    /**
     * Register endpoints for this domain.
     *
     * @param string   $namespace REST API route namespace.
     * @param callable $permission Permission callback.
     */
    public static function register(string $namespace, callable $permission): void {
        register_rest_route($namespace, '/threat-intel/status', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_threat_intel_status'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/threat-intel/sync', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'sync_threat_intel'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/threat-intel/cves', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_threat_intel_cves'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/threat-intel/advisory-snapshot/status', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_advisory_snapshot_status'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/threat-intel/advisory-snapshot/import', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'import_advisory_snapshot'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/threat-intel/advisory-snapshot/refresh', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'refresh_advisory_snapshot'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/cloudflare/status', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_cloudflare_status'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/cloudflare/free-policy-preview', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_cloudflare_free_policy_preview'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/cloudflare/free-capacity', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'check_free_capacity'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/cloudflare/origin-lock-audit', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_origin_lock_audit'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/cloudflare/verify', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'verify_cloudflare_credentials'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/cloudflare/deploy-rules', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'deploy_cloudflare_rules'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/cloudflare/deploy-free-offload', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'deploy_free_offload'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/cloudflare/flush-ban-batch', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'flush_edge_ban_batch'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/cloudflare/deploy-single-rule', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'deploy_single_cloudflare_rule'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/cloudflare/rate-limiting', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'toggle_cloudflare_rate_limiting'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/cloudflare/sync-ip', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'block_cloudflare_ip'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/cloudflare/sync-all-blocked-ips', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'sync_all_blocked_ips_to_cloudflare'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/cloudflare/banned-ips', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_cloudflare_banned_ips'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/cloudflare/unblock-ip', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'unblock_cloudflare_ip'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/cloudflare/purge-cache', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'purge_cloudflare_cache'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/cloudflare/inspect-rules', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'inspect_cloudflare_rules'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/cloudflare/whitelist-ip', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'whitelist_cloudflare_ip'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/cloudflare/whitelisted-ips', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_cloudflare_whitelisted_ips'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/cloudflare/remove-whitelisted-ip', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'remove_cloudflare_whitelisted_ip'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/cloudflare/disconnect', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'disconnect_cloudflare'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/cloudflare/firewall-events', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_cloudflare_firewall_events'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/cloudflare/fetch-firewall-events', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'fetch_cloudflare_firewall_events'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/cloudflare/clear-firewall-events', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'clear_cloudflare_firewall_events'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/threat-intel/network', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_threat_intel_network'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/threat-intel/sync', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'sync_threat_intel_network'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/threat-intel/reputation-check', [
            'methods'             => ['GET', 'POST'],
            'callback'            => [self::class, 'check_threat_intel_reputation'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/domain-reputation/status', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'get_domain_reputation_status'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/domain-reputation/check', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'check_domain_reputation_now'],
            'permission_callback' => $permission,
        ]);

    }

    /**
     * Threat Intelligence: Get Status
     */
    public static function get_threat_intel_status() {
        return rest_ensure_response(\WebCareProScanner\Firewall\ThreatIntelService::get_status());
    }

    /**
     * Threat Intelligence: Sync live data
     */
    public static function sync_threat_intel() {
        $result = \WebCareProScanner\Firewall\ThreatIntelService::sync_threat_data();
        return rest_ensure_response($result);
    }

    /**
     * Threat Intelligence: Get CVE catalog
     */
    public static function get_threat_intel_cves() {
        return rest_ensure_response([
            'cves' => \WebCareProScanner\Firewall\ThreatIntelService::get_cve_catalog(),
        ]);
    }

    /**
     * Cloudflare Edge Defense Handlers
     */
    public static function get_origin_lock_audit(\WP_REST_Request $request) {
        if (!self::ensure_cloudflare_service()) {
            return new \WP_Error('service_unavailable', __('Cloudflare service file is missing on this installation.', 'webcare-pro-security'), ['status' => 500]);
        }
        return rest_ensure_response(
            ['success' => true] + \WebCareProScanner\Cloudflare\CloudflareService::build_free_offload_summary()
        );
    }

    public static function get_cloudflare_status(\WP_REST_Request $request) {
        // Setup only needs local preferences. Never load remote rules or return credentials here.
        if ($request->get_param('view') === 'setup') {
            $settings = \WebCareProScanner\System\SettingsManager::get_settings();
            $has_token = trim((string) ($settings['cloudflare_api_token'] ?? '')) !== '';
            $has_zone = preg_match('/^[a-f0-9]{32}$/D', (string) ($settings['cloudflare_zone_id'] ?? '')) === 1;
            return rest_ensure_response([
                'success' => true,
                'status' => [
                    'configured' => !empty($settings['cloudflare_enabled']) && $has_token && $has_zone,
                    'has_token' => $has_token,
                    'auto_sync_bans' => !empty($settings['cloudflare_auto_sync_bans']),
                    'optional_features' => (array) ($settings['cloudflare_optional_features'] ?? []),
                ],
            ]);
        }
        if (!self::ensure_cloudflare_service()) {
            return new \WP_Error('service_unavailable', __('Cloudflare service file is missing on this installation.', 'webcare-pro-security'), ['status' => 500]);
        }
        $status = \WebCareProScanner\Cloudflare\CloudflareService::get_status();
        $definitions = \WebCareProScanner\Cloudflare\CloudflareService::get_rule_definitions();
        $compound_rules = \WebCareProScanner\Cloudflare\CloudflareService::get_compound_rule_definitions();
        $edge_advisor = \WebCareProScanner\Cloudflare\CloudflareService::get_edge_advisor();
        return rest_ensure_response([
            'success'        => true,
            'status'         => $status,
            'definitions'    => $definitions,
            'compound_rules' => $compound_rules,
            'edge_advisor'   => $edge_advisor,
        ]);
    }

    public static function verify_cloudflare_credentials(\WP_REST_Request $request) {
        if (!self::ensure_cloudflare_service()) {
            return new \WP_Error('service_unavailable', __('Cloudflare service file is missing on this installation. Please reinstall or update the plugin zip.', 'webcare-pro-security'), ['status' => 500]);
        }
        $params  = $request->get_json_params() ?: [];
        if (!is_array($params) || !is_string($params['token'] ?? '') || !is_string($params['zone_id'] ?? '')) {
            return new \WP_Error('invalid_credentials', __('Check the Cloudflare token and Zone ID fields.', 'webcare-pro-security'), ['status' => 400]);
        }
        $token   = !empty($params['token']) ? trim(sanitize_text_field($params['token'])) : null;
        $zone_id = !empty($params['zone_id']) ? trim(sanitize_text_field($params['zone_id'])) : null;

        if ($zone_id === null && $token === null) {
            $saved = \WebCareProScanner\System\SettingsManager::get_settings();
            $zone_id = (string) ($saved['cloudflare_zone_id'] ?? '');
        }
        if ($zone_id !== null && $zone_id !== '' && preg_match('/^[a-f0-9]{32}$/D', $zone_id) !== 1) {
            return new \WP_Error('invalid_zone', __('Enter the 32-character Zone ID from Cloudflare.', 'webcare-pro-security'), ['status' => 400]);
        }
        $result = \WebCareProScanner\Cloudflare\CloudflareService::verify_zone($zone_id, $token);
        if (!empty($result['success'])) {
            $host = strtolower(rtrim((string) wp_parse_url(home_url('/'), PHP_URL_HOST), '.'));
            $name = is_string($result['zone_name'] ?? null) ? strtolower(rtrim($result['zone_name'], '.')) : '';
            $id = $result['zone_id'] ?? null;
            if (!is_string($id) || !preg_match('/^[a-f0-9]{32}$/D', $id)
                || ($zone_id !== null && $zone_id !== '' && $id !== $zone_id)
                || !str_contains($name, '.') || !filter_var($name, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)
                || ($host !== $name && !str_ends_with($host, '.' . $name))) {
                return new \WP_Error('zone_mismatch', __('The returned zone does not match this website. Check the domain and Zone ID.', 'webcare-pro-security'), ['status' => 400]);
            }
        }
        return rest_ensure_response($result);
    }

    public static function deploy_cloudflare_rules(\WP_REST_Request $request) {
        if (!self::ensure_cloudflare_service()) {
            return new \WP_Error('service_unavailable', __('Cloudflare service file is missing.', 'webcare-pro-security'), ['status' => 500]);
        }
        $params = $request->get_json_params() ?: [];
        $rules  = is_array($params['rules'] ?? null) ? $params['rules'] : [];

        $result = \WebCareProScanner\Cloudflare\CloudflareService::deploy_custom_rules($rules);

        if (!empty($result['success']) && class_exists('\WebCareProScanner\System\WebCareActivityLogger')) {
            $current_user = wp_get_current_user();
            $user_login = ($current_user && $current_user->exists()) ? $current_user->user_login : 'admin';
            $client_ip = class_exists('\WebCareProScanner\Firewall\FirewallEngine')
                ? \WebCareProScanner\Firewall\FirewallEngine::get_client_ip()
                : (isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '127.0.0.1');

            \WebCareProScanner\System\WebCareActivityLogger::notice(
                'cloudflare_rules_deployed',
                'firewall',
                [
                    'rules_count' => count($rules),
                    'description' => sprintf('Cloudflare Edge WAF rules deployed (%d rules configured) by %s from IP %s.', count($rules), $user_login, $client_ip),
                ]
            );
        }

        return rest_ensure_response($result);
    }

    public static function deploy_single_cloudflare_rule(\WP_REST_Request $request) {
        if (!self::ensure_cloudflare_service()) {
            return new \WP_Error('service_unavailable', __('Cloudflare service file is missing.', 'webcare-pro-security'), ['status' => 500]);
        }
        $params   = $request->get_json_params() ?: [];
        $rule_key = sanitize_key($params['rule_key'] ?? '');
        $config   = is_array($params['config'] ?? null) ? $params['config'] : [];
        $enable   = !isset($params['enabled']) || !empty($params['enabled']);

        $result = \WebCareProScanner\Cloudflare\CloudflareService::deploy_single_rule($rule_key, $config, $enable);

        if (!empty($result['success']) && class_exists('\WebCareProScanner\System\WebCareActivityLogger')) {
            $current_user = wp_get_current_user();
            $user_login = ($current_user && $current_user->exists()) ? $current_user->user_login : 'admin';
            $client_ip = class_exists('\WebCareProScanner\Firewall\FirewallEngine')
                ? \WebCareProScanner\Firewall\FirewallEngine::get_client_ip()
                : (isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '127.0.0.1');

            $action_state = $enable ? 'enabled' : 'disabled';
            \WebCareProScanner\System\WebCareActivityLogger::notice(
                'cloudflare_rule_modified',
                'firewall',
                [
                    'rule_key'    => $rule_key,
                    'enabled'     => $enable,
                    'description' => sprintf('Cloudflare Edge rule "%s" was %s by %s from IP %s.', $rule_key, $action_state, $user_login, $client_ip),
                ]
            );
        }

        return rest_ensure_response($result);
    }

    public static function toggle_cloudflare_rate_limiting(\WP_REST_Request $request) {
        if (!self::ensure_cloudflare_service()) {
            return new \WP_Error('service_unavailable', __('Cloudflare service file is missing.', 'webcare-pro-security'), ['status' => 500]);
        }
        $params  = $request->get_json_params() ?: [];
        $enable  = !empty($params['enabled']);
        $options = is_array($params['options'] ?? null) ? $params['options'] : [];

        $result = \WebCareProScanner\Cloudflare\CloudflareService::toggle_rate_limiting($enable, $options);

        if (!empty($result['success']) && class_exists('\WebCareProScanner\System\WebCareActivityLogger')) {
            $current_user = wp_get_current_user();
            $user_login = ($current_user && $current_user->exists()) ? $current_user->user_login : 'admin';
            $client_ip = class_exists('\WebCareProScanner\Firewall\FirewallEngine')
                ? \WebCareProScanner\Firewall\FirewallEngine::get_client_ip()
                : (isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '127.0.0.1');

            $state_text = $enable ? 'activated' : 'paused';
            \WebCareProScanner\System\WebCareActivityLogger::notice(
                'cloudflare_rate_limiting_toggled',
                'firewall',
                [
                    'enabled'     => $enable,
                    'description' => sprintf('Cloudflare Edge rate limiting was %s by %s from IP %s.', $state_text, $user_login, $client_ip),
                ]
            );
        }

        return rest_ensure_response($result);
    }

    public static function block_cloudflare_ip(\WP_REST_Request $request) {
        if (!self::ensure_cloudflare_service()) {
            return new \WP_Error('service_unavailable', __('Cloudflare service file is missing.', 'webcare-pro-security'), ['status' => 500]);
        }
        $params = $request->get_json_params() ?: [];
        $ip     = sanitize_text_field($params['ip'] ?? '');
        $reason = sanitize_text_field($params['reason'] ?? 'Manual block via Security Scanner');

        $result = \WebCareProScanner\Cloudflare\CloudflareService::block_ip($ip, $reason);

        if (!empty($result['success']) && class_exists('\WebCareProScanner\System\WebCareActivityLogger')) {
            $current_user = wp_get_current_user();
            $user_login = ($current_user && $current_user->exists()) ? $current_user->user_login : 'admin';
            $client_ip = class_exists('\WebCareProScanner\Firewall\FirewallEngine')
                ? \WebCareProScanner\Firewall\FirewallEngine::get_client_ip()
                : (isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '127.0.0.1');

            \WebCareProScanner\System\WebCareActivityLogger::notice(
                'cloudflare_ip_blocked',
                'firewall',
                [
                    'ip'          => $ip,
                    'reason'      => $reason,
                    'rule_id'     => $result['rule_id'] ?? '',
                    'description' => sprintf('IP %s manually blocked at Cloudflare Edge by %s from IP %s. Reason: %s', $ip, $user_login, $client_ip, $reason),
                ]
            );
        }

        return rest_ensure_response($result);
    }

    /**
     * Batch synchronize all active locally blocked IP addresses and CIDR subnets to Cloudflare Edge.
     *
     * @param \WP_REST_Request $request
     * @return \WP_REST_Response|\WP_Error
     */
    public static function sync_all_blocked_ips_to_cloudflare(\WP_REST_Request $request) {
        if (!self::ensure_cloudflare_service()) {
            return new \WP_Error('service_unavailable', __('Cloudflare service file is missing.', 'webcare-pro-security'), ['status' => 500]);
        }

        $settings = \WebCareProScanner\System\SettingsManager::get_settings();
        $zone_id  = $settings['cloudflare_zone_id'] ?? '';
        if (empty($zone_id) || empty($settings['cloudflare_api_token'])) {
            return new \WP_Error('cloudflare_not_configured', __('Cloudflare credentials not configured. Please connect your Cloudflare API Token and Zone ID first.', 'webcare-pro-security'), ['status' => 400]);
        }

        // 1. Gather all locally blocked IPs and subnets
        $waf_settings = get_option('webcareproscan_waf_settings', []);
        $raw_blocked  = is_array($waf_settings) ? (string) ($waf_settings['waf_blocked_ips'] ?? '') : '';
        $lines        = array_filter(array_map('trim', explode("\n", $raw_blocked)));
        $unique_ips   = array_values(array_unique($lines));

        // Also check metadata ledger for reasons
        $all_block_meta = class_exists('\WebCareProScanner\Firewall\FirewallEngine')
            ? \WebCareProScanner\Firewall\FirewallEngine::get_all_block_meta()
            : [];

        // 2. Fetch active edge bans ledger
        $active_edge_bans = get_option('webcareproscan_cf_active_edge_bans', []);
        if (!is_array($active_edge_bans)) {
            $active_edge_bans = [];
        }

        $synced_count         = 0;
        $already_synced_count = 0;
        $failed_count         = 0;
        $errors               = [];

        foreach ($unique_ips as $entry) {
            if ($entry === '') {
                continue;
            }

            // Already synced according to ledger
            if (isset($active_edge_bans[$entry])) {
                $already_synced_count++;
                continue;
            }

            $reason = !empty($all_block_meta[$entry]['reason'])
                ? (string) $all_block_meta[$entry]['reason']
                : __('Local WAF blocked IP synchronized to Cloudflare Edge', 'webcare-pro-security');

            $res = \WebCareProScanner\Cloudflare\CloudflareService::block_ip($entry, $reason);
            if (!empty($res['success'])) {
                $synced_count++;
            } else {
                $failed_count++;
                $errors[] = sprintf('%s: %s', $entry, $res['message'] ?? 'Failed');
            }
        }

        if ($synced_count > 0 && class_exists('\WebCareProScanner\System\WebCareActivityLogger')) {
            $current_user = wp_get_current_user();
            $user_login   = ($current_user && $current_user->exists()) ? $current_user->user_login : 'admin';
            \WebCareProScanner\System\WebCareActivityLogger::notice(
                'cloudflare_batch_sync_completed',
                'firewall',
                [
                    'synced_count'         => $synced_count,
                    'already_synced_count' => $already_synced_count,
                    'total_blocked'        => count($unique_ips),
                    'failed_count'         => $failed_count,
                    'description'          => sprintf('Admin %s batch synchronized %d local blocked IPs to Cloudflare Edge (%d were already active at edge).', $user_login, $synced_count, $already_synced_count),
                ]
            );
        }

        return rest_ensure_response([
            'success'              => true,
            'synced_count'         => $synced_count,
            'already_synced_count' => $already_synced_count,
            'total_blocked'        => count($unique_ips),
            'failed_count'         => $failed_count,
            'errors'               => $errors,
            'message'              => sprintf(
                /* translators: 1: synced count, 2: already synced count */
                __('Successfully pushed %1$d IPs to Cloudflare Edge (%2$d already active at Edge).', 'webcare-pro-security'),
                $synced_count,
                $already_synced_count
            ),
        ]);
    }

    public static function get_cloudflare_banned_ips(\WP_REST_Request $request) {
        if (!self::ensure_cloudflare_service()) {
            return new \WP_Error('service_unavailable', __('Cloudflare service file is missing.', 'webcare-pro-security'), ['status' => 500]);
        }
        $page     = max(1, (int) $request->get_param('page'));
        $per_page = max(1, min(100, (int) ($request->get_param('per_page') ?: 50)));

        $result = \WebCareProScanner\Cloudflare\CloudflareService::get_banned_ips($page, $per_page);
        return rest_ensure_response($result);
    }

    public static function unblock_cloudflare_ip(\WP_REST_Request $request) {
        if (!self::ensure_cloudflare_service()) {
            return new \WP_Error('service_unavailable', __('Cloudflare service file is missing.', 'webcare-pro-security'), ['status' => 500]);
        }
        $params  = $request->get_json_params() ?: [];
        $rule_id = sanitize_text_field($params['rule_id'] ?? '');
        $target_ip = sanitize_text_field(trim($params['ip'] ?? ''));

        if (!empty($rule_id)) {
            $result = \WebCareProScanner\Cloudflare\CloudflareService::unblock_ip($rule_id);
        } elseif (!empty($target_ip)) {
            $result = \WebCareProScanner\Cloudflare\CloudflareService::unblock_ip_by_address($target_ip);
        } else {
            return new \WP_Error('invalid_param', __('Either rule_id or ip is required to unblock.', 'webcare-pro-security'), ['status' => 400]);
        }

        if (!empty($result['success']) && class_exists('\WebCareProScanner\System\WebCareActivityLogger')) {
            $current_user = wp_get_current_user();
            $user_login = ($current_user && $current_user->exists()) ? $current_user->user_login : 'admin';
            $client_ip = class_exists('\WebCareProScanner\Firewall\FirewallEngine')
                ? \WebCareProScanner\Firewall\FirewallEngine::get_client_ip()
                : (isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '127.0.0.1');

            $ip_text = !empty($target_ip) ? sprintf('IP %s', $target_ip) : sprintf('Rule %s', $rule_id);
            $desc = !empty($target_ip)
                ? sprintf('Cloudflare Edge block rule for IP %s removed by %s from IP %s (Rule ID: %s).', $target_ip, $user_login, $client_ip, $rule_id)
                : sprintf('Cloudflare Edge block rule %s removed by %s from IP %s.', $rule_id, $user_login, $client_ip);

            \WebCareProScanner\System\WebCareActivityLogger::notice(
                'cloudflare_ip_unblocked',
                'firewall',
                [
                    'ip'          => $target_ip,
                    'rule_id'     => $rule_id,
                    'description' => $desc,
                ]
            );
        }

        return rest_ensure_response($result);
    }

    public static function purge_cloudflare_cache(\WP_REST_Request $request) {
        if (!self::ensure_cloudflare_service()) {
            return new \WP_Error('service_unavailable', __('Cloudflare service file is missing.', 'webcare-pro-security'), ['status' => 500]);
        }
        $params = $request->get_json_params() ?: [];
        $files  = !empty($params['files']) && is_array($params['files']) ? array_map('esc_url_raw', $params['files']) : null;

        $result = \WebCareProScanner\Cloudflare\CloudflareService::purge_cache($files);

        if (!empty($result['success']) && class_exists('\WebCareProScanner\System\WebCareActivityLogger')) {
            $current_user = wp_get_current_user();
            $user_login = ($current_user && $current_user->exists()) ? $current_user->user_login : 'admin';
            $client_ip = class_exists('\WebCareProScanner\Firewall\FirewallEngine')
                ? \WebCareProScanner\Firewall\FirewallEngine::get_client_ip()
                : (isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '127.0.0.1');

            $target_desc = !empty($files) ? sprintf('%d specific file(s)', count($files)) : 'all cached assets (Everything)';
            \WebCareProScanner\System\WebCareActivityLogger::notice(
                'cloudflare_cache_purged',
                'firewall',
                [
                    'target'      => $target_desc,
                    'description' => sprintf('Cloudflare Edge cache purged (%s) by %s from IP %s.', $target_desc, $user_login, $client_ip),
                ]
            );
        }

        return rest_ensure_response($result);
    }

    public static function inspect_cloudflare_rules(\WP_REST_Request $request) {
        if (!self::ensure_cloudflare_service()) {
            return new \WP_Error('service_unavailable', __('Cloudflare service file is missing.', 'webcare-pro-security'), ['status' => 500]);
        }
        $settings = \WebCareProScanner\System\SettingsManager::get_settings();
        $zone_id = $settings['cloudflare_zone_id'] ?? '';
        $result = \WebCareProScanner\Cloudflare\CloudflareService::inspect_edge_rules($zone_id);
        return rest_ensure_response($result);
    }

    public static function get_cloudflare_whitelisted_ips(\WP_REST_Request $request) {
        if (!self::ensure_cloudflare_service()) {
            return new \WP_Error('service_unavailable', __('Cloudflare service file is missing.', 'webcare-pro-security'), ['status' => 500]);
        }
        $page     = max(1, (int) $request->get_param('page'));
        $per_page = max(1, min(100, (int) ($request->get_param('per_page') ?: 50)));

        $result = \WebCareProScanner\Cloudflare\CloudflareService::get_whitelisted_ips($page, $per_page);
        return rest_ensure_response($result);
    }

    public static function remove_cloudflare_whitelisted_ip(\WP_REST_Request $request) {
        if (!self::ensure_cloudflare_service()) {
            return new \WP_Error('service_unavailable', __('Cloudflare service file is missing.', 'webcare-pro-security'), ['status' => 500]);
        }
        $params  = $request->get_json_params() ?: [];
        $rule_id = sanitize_text_field($params['rule_id'] ?? '');
        $target_ip = sanitize_text_field(trim($params['ip'] ?? ''));

        $result = \WebCareProScanner\Cloudflare\CloudflareService::unblock_ip($rule_id);
        if (!empty($result['success'])) {
            $result['message'] = __('Whitelisted IP rule successfully removed from Cloudflare Edge.', 'webcare-pro-security');

            if (class_exists('\WebCareProScanner\System\WebCareActivityLogger')) {
                $current_user = wp_get_current_user();
                $user_login = ($current_user && $current_user->exists()) ? $current_user->user_login : 'admin';
                $client_ip = class_exists('\WebCareProScanner\Firewall\FirewallEngine')
                    ? \WebCareProScanner\Firewall\FirewallEngine::get_client_ip()
                    : (isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '127.0.0.1');

                $desc = !empty($target_ip)
                    ? sprintf('Cloudflare Edge allowlist rule for IP %s removed by %s from IP %s (Rule ID: %s).', $target_ip, $user_login, $client_ip, $rule_id)
                    : sprintf('Cloudflare Edge allowlist rule %s removed by %s from IP %s.', $rule_id, $user_login, $client_ip);

                \WebCareProScanner\System\WebCareActivityLogger::notice(
                    'cloudflare_whitelist_removed',
                    'firewall',
                    [
                        'ip'          => $target_ip,
                        'rule_id'     => $rule_id,
                        'description' => $desc,
                    ]
                );
            }
        }
        return rest_ensure_response($result);
    }

    public static function whitelist_cloudflare_ip(\WP_REST_Request $request) {
        if (!self::ensure_cloudflare_service()) {
            return new \WP_Error('service_unavailable', __('Cloudflare service file is missing.', 'webcare-pro-security'), ['status' => 500]);
        }
        $params = $request->get_json_params() ?: [];
        $ip     = sanitize_text_field($params['ip'] ?? '');
        $notes  = sanitize_text_field($params['notes'] ?? 'Administrator / Developer Whitelist via WebCare');

        $result = \WebCareProScanner\Cloudflare\CloudflareService::whitelist_ip($ip, $notes);

        if (!empty($result['success']) && class_exists('\WebCareProScanner\System\WebCareActivityLogger')) {
            $current_user = wp_get_current_user();
            $user_login = ($current_user && $current_user->exists()) ? $current_user->user_login : 'admin';
            $client_ip = class_exists('\WebCareProScanner\Firewall\FirewallEngine')
                ? \WebCareProScanner\Firewall\FirewallEngine::get_client_ip()
                : (isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '127.0.0.1');

            \WebCareProScanner\System\WebCareActivityLogger::notice(
                'cloudflare_ip_whitelisted',
                'firewall',
                [
                    'ip'          => $ip,
                    'notes'       => $notes,
                    'rule_id'     => $result['rule_id'] ?? '',
                    'description' => sprintf('IP %s added to Cloudflare Edge Allowlist by %s from IP %s. Notes: %s', $ip, $user_login, $client_ip, $notes),
                ]
            );
        }

        return rest_ensure_response($result);
    }

    public static function disconnect_cloudflare(\WP_REST_Request $request) {
        if (!self::ensure_cloudflare_service()) {
            return new \WP_Error('service_unavailable', __('Cloudflare service file is missing.', 'webcare-pro-security'), ['status' => 500]);
        }
        $result = \WebCareProScanner\Cloudflare\CloudflareService::disconnect();
        return rest_ensure_response($result);
    }

    public static function get_cloudflare_firewall_events(\WP_REST_Request $request) {
        if (!self::ensure_cloudflare_service()) {
            return new \WP_Error('service_unavailable', __('Cloudflare service file is missing.', 'webcare-pro-security'), ['status' => 500]);
        }
        $result = \WebCareProScanner\Cloudflare\CloudflareService::get_stored_firewall_events();
        return rest_ensure_response($result);
    }

    public static function fetch_cloudflare_firewall_events(\WP_REST_Request $request) {
        if (!self::ensure_cloudflare_service()) {
            return new \WP_Error('service_unavailable', __('Cloudflare service file is missing.', 'webcare-pro-security'), ['status' => 500]);
        }
        $params = $request->get_json_params() ?: [];
        $limit  = isset($params['limit']) ? intval($params['limit']) : 100;

        $result = \WebCareProScanner\Cloudflare\CloudflareService::fetch_and_store_firewall_events($limit);
        return rest_ensure_response($result);
    }

    public static function clear_cloudflare_firewall_events(\WP_REST_Request $request) {
        if (!self::ensure_cloudflare_service()) {
            return new \WP_Error('service_unavailable', __('Cloudflare service file is missing.', 'webcare-pro-security'), ['status' => 500]);
        }
        $result = \WebCareProScanner\Cloudflare\CloudflareService::clear_stored_firewall_events();
        return rest_ensure_response($result);
    }

    public static function get_threat_intel_network(\WP_REST_Request $request) {
        $telemetry = ThreatIntelNetwork::get_network_telemetry();
        return rest_ensure_response([
            'success'   => true,
            'telemetry' => $telemetry,
        ]);
    }

    public static function sync_threat_intel_network(\WP_REST_Request $request) {
        $res = ThreatIntelNetwork::sync_all_feeds();
        $telemetry = ThreatIntelNetwork::get_network_telemetry();
        return rest_ensure_response([
            'success'   => true,
            'sync'      => $res,
            'telemetry' => $telemetry,
            'message'   => sprintf(
                /* translators: 1: total active threat IPs, 2: total Tor nodes */
                __('Threat intelligence feeds synchronized! Active pool: %1$d botnet IPs, %2$d Tor exit nodes.', 'webcare-pro-security'),
                $res['total_active_ips'] ?? 0,
                $res['tor_exit_nodes_count'] ?? 0
            ),
        ]);
    }

    public static function check_threat_intel_reputation(\WP_REST_Request $request) {
        $ip = sanitize_text_field($request->get_param('ip') ?: '');
        if (empty($ip)) {
            $ip = isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '127.0.0.1';
        }

        $assessment = ThreatIntelNetwork::calculate_reputation_score($ip);
        return rest_ensure_response([
            'success'    => true,
            'assessment' => $assessment,
        ]);
    }

    public static function get_domain_reputation_status() {
        return rest_ensure_response(\WebCareProScanner\Firewall\DomainReputationMonitor::run_reputation_audit(false));
    }

    public static function check_domain_reputation_now() {
        return rest_ensure_response(\WebCareProScanner\Firewall\DomainReputationMonitor::run_reputation_audit(true));
    }

    /**
     * Compute deterministic 4-state Cloudflare Edge connection status from local options
     * without making any outbound API calls.
     *
     * States: 'disconnected' | 'connected' | 'pending' | 'applied'
     *
     * @return array<string, mixed>
     */
    public static function build_edge_connection_state(): array {
        $settings = \WebCareProScanner\System\SettingsManager::get_settings();
        $enabled  = !empty($settings['cloudflare_enabled']);
        $has_token = trim((string) ($settings['cloudflare_api_token'] ?? '')) !== '';
        $has_zone  = trim((string) ($settings['cloudflare_zone_id'] ?? '')) !== '';
        $configured = $enabled && $has_token && $has_zone;

        $active_bans = get_option(\WebCareProScanner\Firewall\CAF\CloudflareIpListSynchronizer::OPTION_ACTIVE_EDGE_BANS, []);
        if (!is_array($active_bans)) {
            $active_bans = [];
        }

        $pending_unban_count = 0;
        $active_edge_count   = 0;
        foreach ($active_bans as $meta) {
            if (!is_array($meta)) {
                continue;
            }
            $entry_state = (string) ($meta['state'] ?? 'active');
            $unban_status = (string) ($meta['unban_status'] ?? '');
            if ($entry_state === 'pending_unban' || $unban_status === 'pending_credentials' || $unban_status === 'unban_retry') {
                $pending_unban_count++;
            } else {
                $active_edge_count++;
            }
        }

        $last_sync = get_option('webcareproscan_caf_last_cf_slot_sync', []);
        if (!is_array($last_sync)) {
            $last_sync = [];
        }
        $confirmed_at    = (int) ($last_sync['confirmed_at'] ?? ($last_sync['timestamp'] ?? 0));
        $confirmed_state = (string) ($last_sync['confirmed_state'] ?? '');
        $needs_reconciliation = $confirmed_state === 'reconciliation_required';
        $ruleset_version = (string) ($last_sync['ruleset_version'] ?? '');
        $omitted_clauses = is_array($last_sync['omitted_clauses'] ?? null) ? $last_sync['omitted_clauses'] : [];

        if (!$configured) {
            $status = 'disconnected';
        } elseif ($pending_unban_count > 0 || $needs_reconciliation) {
            $status = 'pending';
        } elseif ($confirmed_at > 0 && ($confirmed_state === '' || $confirmed_state === 'applied')) {
            $status = 'applied';
        } else {
            $status = 'connected';
        }

        return [
            'status'                  => $status,
            'configured'              => $configured,
            'enabled'                 => $enabled,
            'auto_sync_bans'          => !empty($settings['cloudflare_auto_sync_bans']),
            'optional_features'       => is_array($settings['cloudflare_optional_features'] ?? null)
                ? $settings['cloudflare_optional_features'] : [],
            'pending_unban_count'     => $pending_unban_count,
            'active_edge_bans'        => $active_edge_count,
            'confirmed_at'            => $confirmed_at,
            'confirmed_state'         => $confirmed_state !== '' ? $confirmed_state : ($confirmed_at > 0 ? 'applied' : 'unapplied'),
            'ruleset_version'         => $ruleset_version,
            'omitted_clauses'         => $omitted_clauses,
            'has_outstanding_changes' => $pending_unban_count > 0 || $needs_reconciliation,
        ];
    }

    /** Only an explicit admin action may read zone capacity. Never accept a zone or token here. */
    public static function check_free_capacity(\WP_REST_Request $request): \WP_REST_Response {
        $params = $request->get_json_params();
        if (!current_user_can('manage_options')) {
            return new \WP_REST_Response(['success' => false, 'reason' => 'permission_required'], 403);
        }
        if (!is_array($params) || array_keys($params) !== ['family'] || !is_string($params['family'])
            || !FreePlanAdvisor::supports($params['family'])) {
            return new \WP_REST_Response(['success' => false, 'reason' => 'invalid_family'], 400);
        }
        return new \WP_REST_Response(FreePlanAdvisor::capacity($params['family']), 200);
    }

    /** Build the manual preview locally, even with no token or outbound permissions. */
    public static function get_cloudflare_free_policy_preview(\WP_REST_Request $request) {
        $optimizer = new \WebCareProScanner\Firewall\CAF\CloudflareSlotOptimizer();
        $advisor = FreePlanAdvisor::preview();
        $omitted = [];
        $rule1 = $optimizer->compile_rule1_perimeter_expression(false, $omitted);
        $rule3 = $optimizer->compile_rule3_bot_challenge_expression(false, $omitted);
        $rule4 = $optimizer->compile_rule4_sqli_lfi_expression(false, $omitted);

        $preview_rules = [
            [
                'slot'        => 1,
                'name'        => 'Sensitive Files, Uploads Executables & Backup Archives',
                'action'      => 'block',
                'recommended' => true,
                'expression'  => $rule1,
                'bytes'       => strlen($rule1),
                'valid'       => $optimizer->validate_wirefilter_expression($rule1),
                'notes'       => __('Review sensitive file and download paths before adding this rule. Keep one custom slot for the zone owner.', 'webcare-pro-security'),
            ],
            [
                'slot'        => 2,
                'name'        => 'Automated Login & Scanner Challenge',
                'action'      => 'managed_challenge',
                'recommended' => false,
                'expression'  => $rule3,
                'bytes'       => strlen($rule3),
                'valid'       => $optimizer->validate_wirefilter_expression($rule3),
                'notes'       => __('Review login, comment and integration traffic first. Challenges can interrupt forms and automated clients.', 'webcare-pro-security'),
            ],
            [
                'slot'        => 3,
                'name'        => 'SQLi, LFI & User Enumeration Shield',
                'action'      => 'block',
                'recommended' => false,
                'expression'  => $rule4,
                'bytes'       => strlen($rule4),
                'valid'       => $optimizer->validate_wirefilter_expression($rule4),
                'notes'       => __('Optional slot. Blocks common SQL injection, path traversal, and author enumeration probes at the edge.', 'webcare-pro-security'),
            ],
        ];

        // A copied filter must never silently cover sibling hosts in a shared zone.
        $scoped = [];
        if ($advisor['host'] !== '') {
            $host = \WebCareProScanner\Edge\CloudflareClient::siteHostExpression();
            foreach ($preview_rules as $rule) {
                $rule['expression'] = '(' . $host . ') and (' . $rule['expression'] . ')';
                $rule['bytes'] = strlen($rule['expression']);
                $rule['valid'] = $rule['valid'] && $optimizer->validate_wirefilter_expression(
                    $rule['expression'], FreePlanOrchestrator::MAX_WIREFILTER_BYTES
                );
                $scoped[] = $rule;
            }
        }

        $rate_limit = \WebCareProScanner\Edge\FreePlanOrchestrator::compileFreeRateLimitRule();
        $rate_limit_preview = [
            'name'         => __('Optional Login Burst Rate Limit (zone-wide)', 'webcare-pro-security'),
            'action'       => $rate_limit['action'],
            'period_secs'  => $rate_limit['ratelimit']['period'],
            'requests_max' => $rate_limit['ratelimit']['requests_per_period'],
            'expression'   => $rate_limit['expression'],
            'notes'        => __('The Free Plan rule applies to all request methods on this path across the zone. Per-account lockouts remain at the WordPress origin.', 'webcare-pro-security'),
        ];

        return rest_ensure_response([
            'success'            => true,
            'requires_api_token' => false,
            'generated_at'       => time(),
            'quotas'             => [
                'custom_rules_max'        => 5,
                'owner_reserved_slots'    => 1,
                'rate_limit_rules_max'    => 1,
                'rate_limit_window_secs'  => 10,
                'max_expression_bytes'    => FreePlanOrchestrator::MAX_WIREFILTER_BYTES,
                'supports_custom_log'     => false,
                'supports_regex'          => false,
            ],
            'edge_state'             => self::build_edge_connection_state(),
            'rules'                  => $scoped,
            'advisor'                => $advisor,
            'rate_limit_preview'     => $rate_limit_preview,
            'free_plan_orchestrator' => FreePlanOrchestrator::compilePlanPreview(),
            'free_plan_status'       => FreePlanOrchestrator::status(),
        ]);
    }

    /**
     * Deploy full Cloudflare Free Plan 4+1 WAF + 1 Rate Limit + 1 Origin-Secret Transform offload.
     */
    public static function deploy_free_offload(\WP_REST_Request $request): \WP_REST_Response {
        $params = $request->get_json_params();
        if (!is_array($params) || !is_string($params['operation'] ?? null)
            || !in_array($params['operation'], ['apply', 'rollback', 'check'], true)
            || (isset($params['zone_id']) && !is_string($params['zone_id']))) {
            return new \WP_REST_Response(['success' => false, 'reason' => 'explicit_operation_required'], 400);
        }
        $zoneId = sanitize_text_field($params['zone_id'] ?? '');
        $check = $params['operation'] === 'check';
        $res = $check ? FreePlanOrchestrator::deployFullFreeOffload($zoneId, [], 'check')
            : FreePlanOrchestrator::queue($zoneId, $params['operation']);
        return new \WP_REST_Response($res, $res['success'] ? ($check ? 200 : 202) : 400);
    }

    /**
     * Flush queued async IP bans to Cloudflare Free Account Custom IP List.
     */
    public static function flush_edge_ban_batch(\WP_REST_Request $request): \WP_REST_Response {
        if (!\WebCareProScanner\Kernel\PrivacyGateway::isChannelAllowed(\WebCareProScanner\Kernel\PrivacyGateway::CHANNEL_CLOUDFLARE_EDGE)) {
            return new \WP_REST_Response(['success' => false, 'privacy_blocked' => true], 403);
        }
        $synchronizer = new \WebCareProScanner\Firewall\CAF\CloudflareIpListSynchronizer();
        return new \WP_REST_Response(['success' => true, 'synced_ips' => $synchronizer->process_sync_queue()]);
    }

    /**
     * Return local signed advisory snapshot status and freshness metadata (Section 3 / PR2).
     */
    public static function get_advisory_snapshot_status(\WP_REST_Request $request) {
        $status = \WebCareProScanner\Firewall\AdvisorySnapshotStore::get_status();
        return rest_ensure_response([
            'success'  => true,
            'snapshot' => $status,
        ]);
    }

    public static function refresh_advisory_snapshot(\WP_REST_Request $request): \WP_REST_Response {
        return rest_ensure_response(\WebCareProScanner\Firewall\AdvisorySnapshotRefresh::refresh());
    }

    /**
     * Import an offline signed compact advisory snapshot JSON payload (Section 3 / PR2).
     * Fails closed on invalid signature, revoked key, or malformed schema while preserving
     * the last known-good snapshot.
     */
    public static function import_advisory_snapshot(\WP_REST_Request $request) {
        $params = $request->get_json_params();
        $raw_json = '';
        $allow_unsigned = false;

        if (is_array($params) && isset($params['snapshot_json']) && is_string($params['snapshot_json'])) {
            $raw_json = $params['snapshot_json'];
            $allow_unsigned = !empty($params['allow_unsigned']);
        } else {
            $raw_json = (string) $request->get_body();
            $allow_unsigned = !empty($request->get_param('allow_unsigned'));
        }

        $res = \WebCareProScanner\Firewall\AdvisorySnapshotStore::import_snapshot_json($raw_json, $allow_unsigned);
        if (empty($res['success'])) {
            return new \WP_REST_Response([
                'success' => false,
                'message' => (string) ($res['error'] ?? __('Advisory snapshot import failed.', 'webcare-pro-security')),
            ], 400);
        }

        return rest_ensure_response([
            'success'  => true,
            'meta'     => $res['meta'] ?? [],
            'snapshot' => \WebCareProScanner\Firewall\AdvisorySnapshotStore::get_status(),
        ]);
    }

    /**
     * Helper to load CloudflareService reliably
     */
    public static function ensure_cloudflare_service(): bool {
        if (!class_exists('\WebCareProScanner\Cloudflare\CloudflareService')) {
            $candidates = [
                WEBCAREPROSCAN_PATH . 'includes/Cloudflare/CloudflareService.php',
                WEBCAREPROSCAN_PATH . 'includes/cloudflare/CloudflareService.php',
                WEBCAREPROSCAN_PATH . 'includes/Firewall/CloudflareService.php',
            ];
            foreach ($candidates as $file) {
                if (file_exists($file)) {
                    require_once $file;
                    break;
                }
            }
        }
        return class_exists('\WebCareProScanner\Cloudflare\CloudflareService');
    }
}
