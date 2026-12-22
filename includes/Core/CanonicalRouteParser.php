<?php
declare(strict_types=1);

namespace WebCareProScanner\Core;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * CanonicalRouteParser
 *
 * Single authoritative normalizer and parser for request URIs and REST API routes.
 * Ensures consistent route evaluation across RouteClassifier, RestRouter, and MicroWaf.
 *
 * Handles:
 * - Percent-encoded traversal and path segments (e.g. /%77p-json/ -> /wp-json/)
 * - Redundant slashes and directory normalizations
 * - Query-based REST parameters (?rest_route=/...)
 * - Subdirectory installations via rest_get_url_prefix()
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class CanonicalRouteParser {

    /**
     * Normalize a raw URI or path into a canonical path:
     * 1. Strips control characters (NUL, CR, LF).
     * 2. Strips query string and fragment.
     * 3. Runs up to 3 passes of rawurldecode() until stable.
     * 4. Collapses repeated slashes and backslashes.
     * 5. Resolves '.' and '..' dot-segments via a path-segment stack, preserving leading '/' and trailing '/'.
     *
     * @param string $raw_uri Raw URI or path string.
     * @return string Canonical normalized path.
     */
    public static function normalize_path(string $raw_uri): string {
        $clean = str_replace(["\0", "\r", "\n"], '', $raw_uri);
        $path = (string) strtok($clean, '?#');

        for ($i = 0; $i < 3; $i++) {
            $prev = $path;
            $path = rawurldecode($path);
            $path = str_replace(["\0", "\r", "\n"], '', $path);
            if ($path === $prev) {
                break;
            }
        }

        $collapsed = preg_replace('#[\\\\/]+#', '/', $path);
        if (!is_string($collapsed) || $collapsed === '') {
            return '/';
        }

        $has_trailing_slash = str_ends_with($collapsed, '/') && strlen($collapsed) > 1;
        $segments = explode('/', trim($collapsed, '/'));
        $stack = [];
        foreach ($segments as $seg) {
            if ($seg === '' || $seg === '.') {
                continue;
            }
            if ($seg === '..') {
                array_pop($stack);
            } else {
                $stack[] = $seg;
            }
        }

        if (empty($stack)) {
            return '/';
        }

        $result = '/' . implode('/', $stack);
        if ($has_trailing_slash) {
            $result .= '/';
        }

        return $result;
    }

    /**
     * Parse and normalize the incoming request path from server environment.
     *
     * Note: If a caller passes $server['REQUEST_URI'], it must already be unslashed once.
     * When falling back to $_SERVER['REQUEST_URI'], wp_unslash() is called automatically.
     *
     * @param array<string, mixed> $server Reference to $_SERVER or array.
     * @return string Normalized leading-and-trailing slash path (e.g. '/wp-json/wp/v2/posts/').
     */
    public static function get_normalized_path(array $server = []): string {
        $has_explicit_uri = array_key_exists('REQUEST_URI', $server);
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- WAF route canonicalization must retain percent-encoded octets prior to rawurldecode() / parse_str()
        $uri_raw = (string) ($server['REQUEST_URI'] ?? (isset($_SERVER['REQUEST_URI']) ? wp_unslash($_SERVER['REQUEST_URI']) : '/'));
        return self::normalize_path($uri_raw);
    }

    /**
     * Determine whether a normalized path targets the WordPress front controller (`/` or `/index.php`)
     * or a subdirectory WordPress site root front controller.
     *
     * @param string $normalized_path Canonical normalized path.
     * @return bool
     */
    public static function is_front_controller_path(string $normalized_path): bool {
        $trimmed = strtolower(rtrim($normalized_path, '/'));
        if ($trimmed === '' || $trimmed === '/index.php') {
            return true;
        }
        if (function_exists('home_url')) {
            $home_path = strtolower(rtrim((string) (wp_parse_url((string) home_url('/'), PHP_URL_PATH) ?: ''), '/'));
            if ($home_path !== '' && ($trimmed === $home_path || $trimmed === $home_path . '/index.php')) {
                return true;
            }
        }
        return false;
    }

    /**
     * Infer the early REST route. WordPress's dispatch hooks remain authoritative.
     * Explicit snapshots must never inherit form data from an unrelated request.
     *
     * @param array<string, mixed> $server Server snapshot, with an unslashed URI.
     * @param array<string, mixed>|null $form Form fields only, never cookies or JSON.
     * @param array<string, mixed>|null $query Parsed query fields, if available.
     */
    public static function resolve_rest_route(array $server = [], ?array $form = null, ?array $query = null): string {
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compare raw paths before canonicalization.
        $current = isset($_SERVER['REQUEST_URI']) ? (string) wp_unslash($_SERVER['REQUEST_URI']) : '';
        $uri = (string) ($server['REQUEST_URI'] ?? $current);
        $live = !isset($server['REQUEST_URI']) || ($current !== '' && $uri === $current);
        $path = self::normalize_path($uri);
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Normalize the actual entry script separately from the URL.
        $script = (string) ($server['SCRIPT_NAME'] ?? ($live && isset($_SERVER['SCRIPT_NAME']) ? wp_unslash($_SERVER['SCRIPT_NAME']) : ''));
        $script = $script !== '' ? self::normalize_path($script) : '';
        $physical_script = '~/(?!index\.php(?:/|$))[^/]+\.php(?:/|$)~i';
        if (preg_match('~/(?:wp-admin(?:/|$)|\.)~i', $path) || preg_match($physical_script, $path)
            || preg_match($physical_script, $script)) {
            return '';
        }

        if ($query === null) {
            $query = [];
            $raw_query = (string) wp_parse_url($uri, PHP_URL_QUERY);
            if ($raw_query !== '') {
                parse_str($raw_query, $query);
            }
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Only classify the current request.
            if ($live && !isset($query['rest_route']) && isset($_GET['rest_route'])) {
                // phpcs:ignore WordPress.Security.NonceVerification.Recommended,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Keep route octets intact for normalize_path after rejecting invalid types.
                $query['rest_route'] = is_string($_GET['rest_route']) ? wp_unslash($_GET['rest_route']) : false;
            }
        }
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- WordPress also reads public query vars from form submissions.
        if ($form === null && $live && isset($_POST['rest_route'])) {
            // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Keep route octets intact for normalize_path after rejecting invalid types.
            $form = ['rest_route' => is_string($_POST['rest_route']) ? wp_unslash($_POST['rest_route']) : false];
        }
        if (isset($form['rest_route'], $query['rest_route']) && $form['rest_route'] !== $query['rest_route']) {
            return '';
        }

        $route = $form['rest_route'] ?? $query['rest_route'] ?? null;
        if ($route !== null) {
            // Ordinary permalinks can dispatch REST. Files cannot acquire a REST exception.
            if (!is_string($route) || $route === '' || !str_starts_with($route, '/')
                || (preg_match('~/[^/]+\.[a-z0-9]{1,12}/?$~i', $path) && !self::is_front_controller_path($path))) {
                return '';
            }
            return rtrim(self::normalize_path($route), '/') ?: '/';
        }

        $prefix = function_exists('rest_get_url_prefix') ? rest_get_url_prefix() : 'wp-json';
        $prefix = trim($prefix, '/');
        if ($prefix === '' || !preg_match('~/' . preg_quote($prefix, '~') . '(/.*)?$~i', $path, $match)) {
            return '';
        }
        return rtrim($match[1] ?? '', '/') ?: '/';
    }

    /**
     * Check if the current request is an internal or external REST API request.
     *
     * @param array<string, mixed> $server
     */
    public static function is_rest_request(array $server = []): bool {
        return self::resolve_rest_route($server) !== '';
    }
}
