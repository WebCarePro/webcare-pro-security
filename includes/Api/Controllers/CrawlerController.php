<?php
declare(strict_types=1);

namespace WebCareProScanner\Api\Controllers;

use WP_REST_Request;
use WP_REST_Response;
use WebCareProScanner\Firewall\BotReconDefense;
use WebCareProScanner\Firewall\CustomCrawlerRegistry;
use WebCareProScanner\Firewall\FirewallEngine;
use WebCareProScanner\Firewall\OfficialCrawlerRegistry;
use WebCareProScanner\System\SettingsManager;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * CrawlerController
 *
 * Domain-scoped lazy REST controller for Search Engines & Custom Crawlers management.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
require_once __DIR__ . '/AbstractApiController.php';

final class CrawlerController extends AbstractApiController {

    /**
     * Register endpoints for this domain.
     *
     * @param string   $namespace REST API route namespace.
     * @param callable $permission Permission callback.
     */
    public static function register(string $namespace, callable $permission): void {
        register_rest_route($namespace, '/crawlers/list', [
            'methods'             => 'GET',
            'callback'            => [self::class, 'list_crawlers'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/crawlers/save', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'save_crawler'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/crawlers/delete', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'delete_crawler'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/crawlers/sync', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'sync_crawlers'],
            'permission_callback' => $permission,
        ]);

        register_rest_route($namespace, '/crawlers/test', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'test_crawler'],
            'permission_callback' => $permission,
        ]);
    }

    /**
     * GET /crawlers/list
     */
    public static function list_crawlers(): WP_REST_Response {
        $built_in = OfficialCrawlerRegistry::get_built_in_directory();
        $custom   = CustomCrawlerRegistry::get_all_crawlers();

        return new WP_REST_Response([
            'success'      => true,
            'built_in'     => $built_in['crawlers'],
            'last_sync_at' => $built_in['last_sync_at'],
            'custom'       => $custom,
        ], 200);
    }

    /**
     * POST /crawlers/save
     */
    public static function save_crawler(WP_REST_Request $request): WP_REST_Response {
        $params = $request->get_json_params();
        if (!is_array($params)) {
            $params = $request->get_body_params();
        }

        $res = CustomCrawlerRegistry::save_crawler(is_array($params) ? $params : []);
        if (empty($res['success'])) {
            return new WP_REST_Response([
                'success' => false,
                'message' => (string) ($res['message'] ?? __('Unable to save search engine configuration.', 'webcare-pro-security')),
            ], 400);
        }

        $entry        = $res['entry'] ?? [];
        $sync_message = '';
        if (!empty($entry['id']) && !empty($entry['feed_url']) && !empty($params['sync_now'])) {
            $sync_res = CustomCrawlerRegistry::sync_feed_for_crawler((string) $entry['id']);
            if (!empty($sync_res['entry'])) {
                $entry = $sync_res['entry'];
            }
            $sync_message = ' ' . (string) ($sync_res['message'] ?? '');
        }

        return new WP_REST_Response([
            'success' => true,
            'entry'   => $entry,
            'custom'  => CustomCrawlerRegistry::get_all_crawlers(),
            'message' => trim((string) $res['message'] . $sync_message),
        ], 200);
    }

    /**
     * POST /crawlers/delete
     */
    public static function delete_crawler(WP_REST_Request $request): WP_REST_Response {
        $params = $request->get_json_params();
        if (!is_array($params)) {
            $params = $request->get_body_params();
        }
        $id = sanitize_key((string) ($params['id'] ?? $request->get_param('id') ?? ''));

        if ($id === '' || !CustomCrawlerRegistry::delete_crawler($id)) {
            return new WP_REST_Response([
                'success' => false,
                'message' => __('Custom search engine not found or cannot be deleted (check webcare-policy.php if code-defined).', 'webcare-pro-security'),
            ], 404);
        }

        return new WP_REST_Response([
            'success' => true,
            'custom'  => CustomCrawlerRegistry::get_all_crawlers(),
            'message' => __('Custom search engine removed.', 'webcare-pro-security'),
        ], 200);
    }

    /**
     * POST /crawlers/sync
     */
    public static function sync_crawlers(WP_REST_Request $request): WP_REST_Response {
        $params = $request->get_json_params();
        if (!is_array($params)) {
            $params = $request->get_body_params();
        }
        $target    = sanitize_key((string) ($params['target'] ?? 'all'));
        $custom_id = sanitize_key((string) ($params['id'] ?? ''));

        if ($custom_id !== '') {
            $sync = CustomCrawlerRegistry::sync_feed_for_crawler($custom_id);
            return new WP_REST_Response([
                'success' => !empty($sync['success']),
                'entry'   => $sync['entry'] ?? null,
                'custom'  => CustomCrawlerRegistry::get_all_crawlers(),
                'message' => (string) ($sync['message'] ?? ''),
            ], !empty($sync['success']) ? 200 : 400);
        }

        $report = [];
        if ($target === 'all' || $target === 'builtin') {
            $report['built_in'] = OfficialCrawlerRegistry::sync_all_feeds_manual();
        }

        $built_in = OfficialCrawlerRegistry::get_built_in_directory();

        return new WP_REST_Response([
            'success'      => true,
            'report'       => $report,
            'last_sync_at' => $built_in['last_sync_at'],
            'built_in'     => $built_in['crawlers'],
            'custom'       => CustomCrawlerRegistry::get_all_crawlers(),
            'message'      => __('Official crawler IP prefix feeds synchronized.', 'webcare-pro-security'),
        ], 200);
    }

    /**
     * POST /crawlers/test
     * Dry-run verification simulator for IP + User-Agent + URI + Method.
     */
    public static function test_crawler(WP_REST_Request $request): WP_REST_Response {
        $params = $request->get_json_params();
        if (!is_array($params)) {
            $params = $request->get_body_params();
        }

        $ip     = trim(sanitize_text_field((string) ($params['ip'] ?? '')));
        $ua     = trim(sanitize_text_field((string) ($params['user_agent'] ?? '')));
        $uri    = trim(sanitize_text_field((string) ($params['uri'] ?? '/')));
        $method = strtoupper(trim(sanitize_text_field((string) ($params['method'] ?? 'GET'))));
        if ($uri === '') {
            $uri = '/';
        }

        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return new WP_REST_Response([
                'success' => false,
                'message' => __('Provide a valid IPv4 or IPv6 address to test.', 'webcare-pro-security'),
            ], 400);
        }

        if ($ua === '') {
            return new WP_REST_Response([
                'success' => false,
                'message' => __('Provide a User-Agent string to test.', 'webcare-pro-security'),
            ], 400);
        }

        $settings      = SettingsManager::get_settings();
        $is_read_only  = BotReconDefense::is_read_only_public_crawl($uri, $method);
        $custom_res    = CustomCrawlerRegistry::inspect_request($ip, $ua, $uri, $method);
        $builtin_id    = OfficialCrawlerRegistry::is_verified_search_or_preview_crawler($ip, $ua, !empty($settings['waf_ai_allow_search_citations']));
        $search_engine = BotReconDefense::is_genuine_search_engine($ip, $ua, $uri, $method);
        $ai_citation   = !empty($settings['waf_ai_allow_search_citations']) && BotReconDefense::is_verified_ai_citation_bot($ip, $ua, $uri, $method);
        $cf_protected  = BotReconDefense::is_ip_verified_crawler($ip);

        $verdict = 'unverified';
        $summary = __('Traffic does not match a verified built-in or custom search engine origin. Automated bots from this IP remain subject to behavioral verification.', 'webcare-pro-security');

        if ($custom_res['action'] === 'block') {
            $verdict = 'blocked_custom';
            $summary = $custom_res['reason'];
        } elseif ($custom_res['action'] === 'allow' && $custom_res['verified']) {
            $verdict = 'verified_custom';
            $summary = $custom_res['reason'];
        } elseif ($is_read_only && ($builtin_id || $search_engine || $ai_citation)) {
            $verdict = 'verified_builtin';
            $summary = __('Verified against built-in official crawler CIDRs or cached FCrDNS on a read-only public URL.', 'webcare-pro-security');
        } elseif (!$is_read_only) {
            $verdict = 'blocked_non_crawl';
            $summary = __('Rejected by Read-Only Crawl Jail: crawlers are restricted to public GET/HEAD/OPTIONS URLs and never exempted on wp-login, xmlrpc, wp-admin, or POST requests.', 'webcare-pro-security');
        }

        return new WP_REST_Response([
            'success'      => true,
            'verdict'      => $verdict,
            'summary'      => $summary,
            'read_only'    => $is_read_only,
            'cf_protected' => $cf_protected,
            'custom'       => $custom_res,
        ], 200);
    }
}
