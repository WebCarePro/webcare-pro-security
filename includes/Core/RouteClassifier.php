<?php
declare(strict_types=1);

namespace WebCareProScanner\Core;

use WebCareProScanner\Contracts\RouteClass;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * RouteClassifier
 *
 * Ultra-fast (<0.02ms) deterministic route classification based purely on request URI and environment.
 * Maps incoming HTTP requests to their corresponding RouteClass enum without executing database queries.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class RouteClassifier {

    /**
     * Classify incoming request into a deterministic RouteClass.
     *
     * @param array<string, mixed> $server Usually $_SERVER
     * @return RouteClass
     */
    public static function classify(array $server): RouteClass {
        $method = strtoupper((string) ($server['REQUEST_METHOD'] ?? 'GET'));
        $path = strtolower(CanonicalRouteParser::get_normalized_path($server));
        $path_trailing = rtrim($path, '/') . '/';
        $resolved_rest_lower = strtolower(CanonicalRouteParser::resolve_rest_route($server));

        $admin_prefix = '/wp-admin/';
        if (function_exists('admin_url')) {
            $parsed_admin = (string) (wp_parse_url((string) admin_url(), PHP_URL_PATH) ?: '');
            if ($parsed_admin !== '') {
                $admin_prefix = strtolower(rtrim(CanonicalRouteParser::normalize_path($parsed_admin), '/')) . '/';
            }
        }

        // 1. Admin AJAX / Post
        if (preg_match('#(?:^|/)wp-admin/admin-(?:ajax|post)\.php(?:/|$)#', $path) === 1) {
            return RouteClass::AdminAjax;
        }

        // 2. Admin UI (strictly anchored prefix match to block PATH_INFO `/wp-login.php/wp-admin/` smuggling)
        if (str_starts_with($path_trailing, $admin_prefix) || str_starts_with($path_trailing, '/wp-admin/')) {
            return RouteClass::AdminUi;
        }

        // 3. Auth / Login & XML-RPC Entrypoints (bounded segment match before REST query inspection)
        if (preg_match('#(?:^|/)(?:wp-login\.php|wp-signup\.php|xmlrpc\.php)(?:/|$)#', $path) === 1) {
            return RouteClass::AuthLogin;
        }

        // 4. Commerce Routes (WooCommerce checkout, cart, Store API checkout/cart, API webhooks, dynamic slugs)
        $commerce_matched = false;

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- WAF route canonicalization must retain percent-encoded octets prior to rawurldecode() / parse_str()
        $uri_raw = (string) ($server['REQUEST_URI'] ?? (isset($_SERVER['REQUEST_URI']) ? wp_unslash($_SERVER['REQUEST_URI']) : '/'));
        $uri = str_replace(["\0", "\r", "\n"], '', $uri_raw);
        $query_str = (string) (wp_parse_url($uri, PHP_URL_QUERY) ?? '');
        $query_params = [];
        if ($query_str !== '') {
            parse_str($query_str, $query_params);
        }
        $has_explicit_uri = array_key_exists('REQUEST_URI', $server);
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        $has_wc_ajax = isset($query_params['wc-ajax']) || (!$has_explicit_uri && isset($_GET['wc-ajax']));
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        $has_wc_api  = isset($query_params['wc-api']) || (!$has_explicit_uri && isset($_GET['wc-api']));
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        $has_edd_listener = isset($query_params['edd-listener']) || (!$has_explicit_uri && isset($_GET['edd-listener']));

        $is_store_commerce_rest = $resolved_rest_lower !== '' && (
            preg_match('#^/(?:wc/store/v1/(?:checkout|cart|batch)|wc-stripe|wc-paypal|payu|afterpay|airwallex|surecart|dokan/v1|cartflows)(?:/|$)#', $resolved_rest_lower) === 1
        );

        if (
            preg_match('#/(?:checkout|cart|wc-api)(?:/|$)#', $path_trailing) === 1
            || $has_wc_ajax
            || $has_wc_api
            || $has_edd_listener
            || $is_store_commerce_rest
        ) {
            $commerce_matched = true;
        }

        // Match against compiled localized slugs if manifest exists
        if (!$commerce_matched && class_exists(CompiledStackManifest::class)) {
            $manifest = CompiledStackManifest::load_for_request();
            if (!empty($manifest['commerce_slugs']) && is_array($manifest['commerce_slugs'])) {
                foreach ($manifest['commerce_slugs'] as $c_slug) {
                    $c_slug_clean = strtolower(trim((string) $c_slug, '/'));
                    if ($c_slug_clean !== '' && preg_match('#/' . preg_quote($c_slug_clean, '#') . '(?:/|$)#', $path_trailing) === 1) {
                        $commerce_matched = true;
                        break;
                    }
                }
            }
        }

        if ($commerce_matched) {
            return RouteClass::Commerce;
        }

        // 5. GraphQL (bounded path-segment match before REST query inspection)
        if (preg_match('#/graphql(?:/|$)#', $path_trailing) === 1) {
            return RouteClass::GraphQL;
        }

        // 6. REST API (path-based REST prefix or front-controller `?rest_route=` query form)
        if ($resolved_rest_lower !== '') {
            return RouteClass::RestApi;
        }

        // 7. Membership / Account Routes (strict segment-boundary matching so slugs like /accountant/ stay PublicGet)
        $membership_matched = preg_match('#/(?:my-account|account|portal|membership)(?:/|$)#', $path_trailing) === 1;

        // Match against compiled localized membership slugs if manifest exists
        if (!$membership_matched && class_exists(CompiledStackManifest::class)) {
            $manifest = CompiledStackManifest::load_for_request();
            if (!empty($manifest['membership_slugs']) && is_array($manifest['membership_slugs'])) {
                foreach ($manifest['membership_slugs'] as $m_slug) {
                    $m_slug_clean = strtolower(trim((string) $m_slug, '/'));
                    if ($m_slug_clean !== '' && preg_match('#/' . preg_quote($m_slug_clean, '#') . '(?:/|$)#', $path_trailing) === 1) {
                        $membership_matched = true;
                        break;
                    }
                }
            }
        }

        if ($membership_matched) {
            return RouteClass::Membership;
        }

        // 8. Public Standard Requests (Differentiate GET vs Mutation)
        if (!in_array($method, ['GET', 'HEAD', 'OPTIONS'], true)) {
            return RouteClass::PublicMutation;
        }

        return RouteClass::PublicGet;
    }
}
