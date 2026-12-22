<?php
declare(strict_types=1);

namespace WebCareProScanner\Api;

use WebCareProScanner\Auth\TwoFactorAuth;
use WebCareProScanner\Firewall\Core\ClientIpResolver;
use WebCareProScanner\Firewall\Core\FastLocalStore;
use WebCareProScanner\Security\SecretVault;
use WebCareProScanner\System\AuditLogger;
use WebCareProScanner\System\SettingsManager;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * McpOAuthServer
 *
 * Standards-compliant OAuth 2.1 (PKCE S256, RFC 9728 Protected Resource Metadata,
 * RFC 8414 Authorization Server Metadata, RFC 7591 Dynamic Client Registration,
 * RFC 8707 Resource Indicators) for WebCare Pro Security & Firewall's MCP Gateway.
 *
 * Designed for Google Gemini Apps Developer Mode, ChatGPT, and Claude Connectors
 * with path-scoped discovery so other MCP/OAuth plugins on the same WordPress
 * domain cannot hijack WebCare Pro authentication.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class McpOAuthServer {

    public const string OPTION_CLIENTS       = 'webcareproscan_mcp_oauth_clients';
    private const string FAST_STORE_PENDING_NS = 'mcp_oauth_dcr_pending';
    private const string FAST_STORE_PAIRING_NS = 'mcp_dcr';
    private const string FAST_STORE_PAIRING_KEY = 'pairing_until';
    private const int PENDING_CLIENT_TTL = 3600;
    public const string OPTION_BUILTIN       = 'webcareproscan_mcp_oauth_builtin_client';
    public const string OPTION_TOKENS        = 'webcareproscan_mcp_oauth_tokens';
    public const string OPTION_CONSUMED_REFRESH = 'webcareproscan_mcp_oauth_consumed_rt';
    public const string TRANSIENT_CODE_PREFIX = 'webcareproscan_mcp_oauth_code_';

    private const int ACCESS_TOKEN_TTL_SECONDS  = 3600;
    private const int REFRESH_TOKEN_TTL_SECONDS = 2592000; // 30 days
    private const int AUTH_CODE_TTL_SECONDS     = 300;
    private const int MAX_DCR_CLIENTS           = 50;
    private const int MAX_DCR_PER_IP_HOUR       = 10;
    private const int MAX_DCR_PER_SUBNET_HOUR   = 25;
    private const int MAX_ACTIVE_TOKENS         = 100;
    private const int MAX_REQUESTS_PER_WINDOW   = 30;

    // Only this registered native callback may vary its port (RFC 8252 §7.3).
    private const string VSCODE_NATIVE_CALLBACK = 'http://127.0.0.1:33418/';

    private static bool $hooks_registered = false;

    /**
     * Register lightweight discovery & authorization listeners cleanly.
     */
    public static function init(): void {
        if (self::$hooks_registered) {
            return;
        }
        self::$hooks_registered = true;

        add_action('parse_request', [__CLASS__, 'maybe_intercept_special_routes'], 0);
        add_filter('rest_post_dispatch', [__CLASS__, 'attach_mcp_headers_on_rest_response'], 10, 3);
    }

    /**
     * Reset hook registration flag for isolated unit tests.
     */
    public static function reset_for_testing(): void {
        self::$hooks_registered = false;
        self::close_dcr_pairing_window();
    }

    /**
     * Build the canonical MCP Resource URL exposed via RFC 9728 metadata.
     */
    public static function get_resource_url(): string {
        if (function_exists('rest_url')) {
            return untrailingslashit((string) rest_url('webcare-pro-security/v1/mcp/rpc'));
        }
        return untrailingslashit((string) home_url('/wp-json/webcare-pro-security/v1/mcp/rpc'));
    }

    /**
     * Build the canonical OAuth 2.1 Authorization Server Issuer URL.
     */
    public static function get_issuer_url(): string {
        if (function_exists('rest_url')) {
            return untrailingslashit((string) rest_url('webcare-pro-security/v1/mcp/oauth'));
        }
        return untrailingslashit((string) home_url('/wp-json/webcare-pro-security/v1/mcp/oauth'));
    }

    /**
     * Build the Protected Resource Metadata URL advertised in 401 WWW-Authenticate headers.
     */
    public static function get_protected_resource_metadata_url(): string {
        return self::get_issuer_url() . '/protected-resource';
    }

    /**
     * Build the browser-facing OAuth 2.1 Authorization endpoint URL outside REST_REQUEST
     * so standard WordPress admin authentication cookies work without REST nonce loops.
     */
    public static function get_authorization_endpoint_url(): string {
        $has_pretty = function_exists('get_option') && !empty(get_option('permalink_structure', ''));
        if ($has_pretty && function_exists('home_url')) {
            return untrailingslashit((string) home_url('/webcare-mcp-oauth/authorize'));
        }
        return function_exists('add_query_arg')
            ? (string) add_query_arg(['webcare_mcp_oauth' => 'authorize'], (string) home_url('/'))
            : '/?webcare_mcp_oauth=authorize';
    }

    /**
     * Build standard RFC 9728 WWW-Authenticate header value pointing strictly to WebCare Pro's metadata.
     */
    public static function build_www_authenticate_header(string $error = ''): string {
        $parts = [
            'realm="WebCare Pro MCP"',
            'resource_metadata="' . self::get_protected_resource_metadata_url() . '"',
            'scope="mcp"',
        ];
        if ($error !== '') {
            $parts[] = 'error="' . preg_replace('/[^a-z0-9_\-]/i', '', $error) . '"';
        }
        return 'Bearer ' . implode(', ', $parts);
    }

    /**
     * Determine whether an incoming request targets WebCare Pro's path-scoped OAuth discovery,
     * interactive authorize route, or MCP endpoints.
     */
    public static function is_mcp_or_oauth_request_path(string $raw_uri): bool {
        $path = strtolower((string) (wp_parse_url($raw_uri, PHP_URL_PATH) ?: $raw_uri));
        $trimmed = '/' . trim($path, '/');

        if (
            str_starts_with($trimmed, '/wp-json/webcare-pro-security/v1/mcp')
            || str_starts_with($trimmed, '/webcare-mcp-oauth/authorize')
            || str_contains(strtolower($raw_uri), 'webcare_mcp_oauth=authorize')
            || str_contains(strtolower($raw_uri), 'rest_route=/webcare-pro-security/v1/mcp')
        ) {
            return true;
        }

        return self::match_well_known_route($trimmed) !== null;
    }

    /**
     * Match strictly path-scoped RFC 9728 / RFC 8414 well-known paths belonging ONLY to WebCare Pro Security.
     * Deliberately leaves root `/.well-known/oauth-protected-resource` untouched so coexisting plugins are never broken.
     */
    private static function match_well_known_route(string $normalized_path): ?string {
        $trimmed = rtrim(strtolower($normalized_path), '/');
        if (in_array($trimmed, [
            '/.well-known/oauth-protected-resource/wp-json/webcare-pro-security/v1/mcp/rpc',
            '/.well-known/oauth-protected-resource/wp-json/webcare-pro-security/v1/mcp',
        ], true)) {
            return 'protected_resource';
        }

        if (in_array($trimmed, [
            '/.well-known/oauth-authorization-server/wp-json/webcare-pro-security/v1/mcp/oauth',
            '/.well-known/openid-configuration/wp-json/webcare-pro-security/v1/mcp/oauth',
            '/.well-known/oauth-authorization-server/wp-json/webcare-pro-security/v1',
        ], true)) {
            return 'authorization_server';
        }

        return null;
    }

    /**
     * Attach RFC 9728 WWW-Authenticate on 401 MCP responses and CORS/no-store headers on MCP/OAuth REST routes.
     *
     * @param mixed            $result
     * @param mixed            $server
     * @param \WP_REST_Request $request
     * @return mixed
     */
    public static function attach_mcp_headers_on_rest_response(
        mixed $result,
        mixed $server,
        \WP_REST_Request $request
    ): mixed {
        unset($server);
        if (!is_object($result) || !method_exists($result, 'header') || !method_exists($result, 'get_status')) {
            return $result;
        }
        $route = strtolower((string) $request->get_route());

        if (str_starts_with($route, '/webcare-pro-security/v1/mcp/oauth/')) {
            $result->header('Cache-Control', 'no-store');
            $result->header('Pragma', 'no-cache');
            $result->header('Vary', 'Origin');
            $allowed_origin = self::resolve_allowed_cors_origin($request);
            if ($allowed_origin !== '') {
                $result->header('Access-Control-Allow-Origin', $allowed_origin);
                $result->header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
                $result->header('Access-Control-Allow-Headers', 'Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id');
            }
            return $result;
        }

        if (str_starts_with($route, '/webcare-pro-security/v1/mcp/')) {
            $result->header('Cache-Control', 'no-store');
            if ((int) $result->get_status() === 401 && SettingsManager::get('mcp_enabled', false)) {
                $data  = method_exists($result, 'get_data') ? $result->get_data() : null;
                $code  = is_array($data) ? (string) ($data['code'] ?? '') : '';
                $error = in_array($code, ['mcp_token_expired', 'mcp_invalid_token'], true) ? 'invalid_token' : '';
                $result->header('WWW-Authenticate', self::build_www_authenticate_header($error));
            }
        }

        return $result;
    }

    /**
     * Handle path-scoped RFC 9728 / RFC 8414 well-known discovery and the browser `/webcare-mcp-oauth/authorize` route.
     */
    public static function maybe_intercept_special_routes(): void {
        if (!SettingsManager::get('mcp_enabled', false)) {
            return;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Route dispatch only
        $query_marker = isset($_GET['webcare_mcp_oauth']) ? sanitize_key(wp_unslash((string) $_GET['webcare_mcp_oauth'])) : '';
        $method       = isset($_SERVER['REQUEST_METHOD']) ? strtoupper(sanitize_text_field(wp_unslash((string) $_SERVER['REQUEST_METHOD']))) : 'GET';
        $raw_uri      = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash((string) $_SERVER['REQUEST_URI'])) : '';
        $path         = '/' . trim((string) (wp_parse_url($raw_uri, PHP_URL_PATH) ?: $raw_uri), '/');
        $well_known   = self::match_well_known_route($path);

        if ($well_known === 'protected_resource') {
            if ($method === 'OPTIONS') {
                self::emit_json_and_exit([], 204);
            }
            self::emit_json_and_exit(self::get_protected_resource_metadata(), 200);
        }

        if ($well_known === 'authorization_server') {
            if ($method === 'OPTIONS') {
                self::emit_json_and_exit([], 204);
            }
            self::emit_json_and_exit(self::get_authorization_server_metadata(), 200);
        }

        $home_path = untrailingslashit((string) (wp_parse_url(home_url(), PHP_URL_PATH) ?? ''));
        $rel_path  = strtolower(rtrim($path, '/'));
        if ($home_path !== '' && $home_path !== '/' && str_starts_with($rel_path, strtolower($home_path) . '/')) {
            $rel_path = substr($rel_path, strlen($home_path));
        }
        if ($query_marker === 'authorize' || $rel_path === '/webcare-mcp-oauth/authorize') {
            self::handle_browser_authorize_request();
        }
    }

    /**
     * Build RFC 9728 Protected Resource Metadata payload.
     *
     * @return array<string, mixed>
     */
    public static function get_protected_resource_metadata(): array {
        return [
            'resource'                              => self::get_resource_url(),
            'authorization_servers'                 => [self::get_issuer_url()],
            'scopes_supported'                      => ['mcp'],
            'bearer_methods_supported'              => ['header'],
            'resource_name'                         => __('WebCare Pro Security & Firewall MCP Server', 'webcare-pro-security'),
        ];
    }

    /**
     * Build RFC 8414 Authorization Server Metadata payload.
     *
     * @return array<string, mixed>
     */
    public static function get_authorization_server_metadata(): array {
        $issuer = self::get_issuer_url();
        return [
            'issuer'                                => $issuer,
            'authorization_endpoint'                => self::get_authorization_endpoint_url(),
            'token_endpoint'                        => $issuer . '/token',
            'registration_endpoint'                 => $issuer . '/register',
            'revocation_endpoint'                   => $issuer . '/revoke',
            'response_types_supported'              => ['code'],
            'response_modes_supported'              => ['query'],
            'grant_types_supported'                 => ['authorization_code', 'refresh_token'],
            'code_challenge_methods_supported'      => ['S256'],
            'token_endpoint_auth_methods_supported' => ['none', 'client_secret_post', 'client_secret_basic'],
            'scopes_supported'                      => ['mcp'],
        ];
    }

    /**
     * Check whether Dynamic Client Registration is currently open via explicit toggle or active FastStateStore pairing window.
     */
    public static function is_dcr_registration_open(): bool {
        if (!SettingsManager::get('mcp_enabled', false)) {
            return false;
        }
        if ((bool) SettingsManager::get('mcp_dcr_enabled', false)) {
            return true;
        }
        return self::get_dcr_pairing_window_until() > time();
    }

    /**
     * Open a temporary Dynamic Client Registration pairing window (default: 15 minutes)
     * stored strictly in Vault\FastStateStore (zero wp_options writes).
     */
    public static function open_dcr_pairing_window(int $duration_seconds = 900): int {
        $clamped = max(60, min(3600, $duration_seconds));
        $until   = time() + $clamped;
        if (class_exists(\WebCareProScanner\Vault\FastStateStore::class)) {
            \WebCareProScanner\Vault\FastStateStore::set(self::FAST_STORE_PAIRING_NS, self::FAST_STORE_PAIRING_KEY, $until, $clamped);
        }
        return $until;
    }

    /**
     * Immediately close any active DCR pairing window in Vault\FastStateStore.
     */
    public static function close_dcr_pairing_window(): void {
        if (class_exists(\WebCareProScanner\Vault\FastStateStore::class)) {
            \WebCareProScanner\Vault\FastStateStore::delete(self::FAST_STORE_PAIRING_NS, self::FAST_STORE_PAIRING_KEY);
        }
    }

    /**
     * Read the active DCR pairing window expiration timestamp from Vault\FastStateStore.
     */
    public static function get_dcr_pairing_window_until(): int {
        if (!class_exists(\WebCareProScanner\Vault\FastStateStore::class)) {
            return 0;
        }
        $until = (int) \WebCareProScanner\Vault\FastStateStore::get(self::FAST_STORE_PAIRING_NS, self::FAST_STORE_PAIRING_KEY, 0);
        return $until > time() ? $until : 0;
    }

    /**
     * Resolve an explicitly allowed CORS origin for MCP OAuth discovery/endpoints (never emits '*').
     */
    public static function resolve_allowed_cors_origin(?\WP_REST_Request $request = null): string {
        $raw_origin = '';
        if ($request !== null) {
            $raw_origin = trim((string) $request->get_header('Origin'));
        }
        if ($raw_origin === '' && isset($_SERVER['HTTP_ORIGIN']) && is_string($_SERVER['HTTP_ORIGIN'])) {
            $raw_origin = trim(sanitize_text_field(wp_unslash($_SERVER['HTTP_ORIGIN'])));
        }
        if ($raw_origin === '' || strlen($raw_origin) > 512 || preg_match('/[\x00-\x20\x7F]/', $raw_origin) === 1) {
            return '';
        }

        $parsed = wp_parse_url($raw_origin);
        if (!is_array($parsed)) {
            return '';
        }
        $scheme = strtolower((string) ($parsed['scheme'] ?? ''));
        $host   = strtolower((string) ($parsed['host'] ?? ''));
        $port   = isset($parsed['port']) ? (int) $parsed['port'] : 0;
        if (
            !in_array($scheme, ['http', 'https'], true)
            || $host === ''
            || !empty($parsed['path'])
            || !empty($parsed['query'])
            || !empty($parsed['fragment'])
            || !empty($parsed['user'])
            || !empty($parsed['pass'])
        ) {
            return '';
        }
        $canonical = $scheme . '://' . $host . ($port > 0 ? ':' . $port : '');

        // 1. Exact same-site origin
        $site_parsed = wp_parse_url((string) home_url('/'));
        if (is_array($site_parsed)) {
            $site_scheme = strtolower((string) ($site_parsed['scheme'] ?? ''));
            $site_host   = strtolower((string) ($site_parsed['host'] ?? ''));
            $site_port   = isset($site_parsed['port']) ? (int) $site_parsed['port'] : 0;
            if ($site_scheme !== '' && $site_host !== '') {
                $site_origin = $site_scheme . '://' . $site_host . ($site_port > 0 ? ':' . $site_port : '');
                if (hash_equals($site_origin, $canonical)) {
                    return $canonical;
                }
            }
        }

        // 2. Localhost / loopback development connectors
        if (in_array($host, ['localhost', '127.0.0.1', '::1', '[::1]'], true)) {
            return $canonical;
        }

        // 3. Trusted HTTPS AI connector web origins
        if ($scheme === 'https') {
            // phpcs:disable PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Trusted OAuth 2.1 browser CORS hostname allowlist, not an offloaded asset.
            $trusted_cors_hosts = apply_filters('webcareproscan_mcp_oauth_allowed_cors_hosts', [
                'oauth-redirect.googleusercontent.com',
                'gemini.google.com',
                'aistudio.google.com',
                'claude.ai',
                'chatgpt.com',
                'platform.openai.com',
                'vscode.dev',
                'insiders.vscode.dev',
            ]);
            // phpcs:enable PluginCheck.CodeAnalysis.Offloading.OffloadedContent
            if (is_array($trusted_cors_hosts) && in_array($host, $trusted_cors_hosts, true)) {
                return $canonical;
            }
        }

        // 4. Exact origins belonging to already-approved DCR client redirect URIs
        $approved = get_option(self::OPTION_CLIENTS, []);
        if (is_array($approved)) {
            foreach ($approved as $client) {
                if (!is_array($client) || empty($client['redirect_uris']) || !is_array($client['redirect_uris'])) {
                    continue;
                }
                foreach ($client['redirect_uris'] as $redir_uri) {
                    if (!is_string($redir_uri) || $redir_uri === '') {
                        continue;
                    }
                    $rp = wp_parse_url($redir_uri);
                    if (!is_array($rp)) {
                        continue;
                    }
                    $r_scheme = strtolower((string) ($rp['scheme'] ?? ''));
                    $r_host   = strtolower((string) ($rp['host'] ?? ''));
                    $r_port   = isset($rp['port']) ? (int) $rp['port'] : 0;
                    if ($r_scheme !== '' && $r_host !== '') {
                        $r_origin = $r_scheme . '://' . $r_host . ($r_port > 0 ? ':' . $r_port : '');
                        if (hash_equals($r_origin, $canonical)) {
                            return $canonical;
                        }
                    }
                }
            }
        }

        return '';
    }

    /**
     * Normalize an IPv4 or IPv6 address to its rate-limiting subnet (/24 IPv4, /48 IPv6).
     */
    private static function resolve_client_subnet(string $ip): string {
        $ip = trim($ip);
        $bin = @inet_pton($ip);
        if ($bin === false) {
            return $ip;
        }
        if (strlen($bin) === 4) {
            $bin[3] = "\0";
            $net    = @inet_ntop($bin);
            return is_string($net) ? $net . '/24' : $ip;
        }
        if (strlen($bin) === 16) {
            $masked = substr($bin, 0, 6) . str_repeat("\0", 10);
            $net    = @inet_ntop($masked);
            return is_string($net) ? $net . '/48' : $ip;
        }
        return $ip;
    }

    /**
     * Handle RFC 7591 Dynamic Client Registration (POST /mcp/oauth/register).
     */
    public static function handle_dcr_register(\WP_REST_Request $request): \WP_REST_Response {
        if (!SettingsManager::get('mcp_enabled', false)) {
            return new \WP_REST_Response(['error' => 'server_disabled', 'error_description' => 'MCP Server is disabled.'], 403);
        }

        if (!self::is_dcr_registration_open()) {
            return new \WP_REST_Response([
                'error'             => 'registration_disabled',
                'error_description' => __('Dynamic Client Registration is locked. Open a temporary pairing window in WebCare Pro MCP settings to register a new client.', 'webcare-pro-security'),
            ], 403);
        }

        $client_ip = ClientIpResolver::get_client_ip();
        $shared    = ClientIpResolver::is_shared_proxy_peer($client_ip);
        if ($shared) {
            // Bound the number of distinct callback sets before allocating any registration buckets.
            $limited = FastLocalStore::increment('mcp_oauth_dcr_rl', 'shared-total', HOUR_IN_SECONDS)['count'] > self::MAX_DCR_CLIENTS;
        } else {
            $limited = FastLocalStore::increment('mcp_oauth_dcr_rl', hash('sha256', $client_ip), HOUR_IN_SECONDS)['count'] > self::MAX_DCR_PER_IP_HOUR
                || FastLocalStore::increment('mcp_oauth_dcr_subnet_rl', hash('sha256', self::resolve_client_subnet($client_ip)), HOUR_IN_SECONDS)['count'] > self::MAX_DCR_PER_SUBNET_HOUR;
        }
        if ($limited) {
            return self::oauth_error_response('too_many_requests', __('Too many client registrations. Please retry later.', 'webcare-pro-security'), 429);
        }

        $params = $request->get_json_params();
        if (!is_array($params) || empty($params)) {
            $params = $request->get_body_params();
        }
        if (!is_array($params)) {
            $params = [];
        }

        $raw_uris = $params['redirect_uris'] ?? [];
        if (!is_array($raw_uris) || empty($raw_uris) || count($raw_uris) > 10) {
            return new \WP_REST_Response([
                'error'             => 'invalid_redirect_uri',
                'error_description' => __('A non-empty list of valid HTTPS (or loopback) redirect_uris is required.', 'webcare-pro-security'),
            ], 400);
        }

        $validated_uris = [];
        foreach ($raw_uris as $u) {
            if (!is_string($u) || !self::is_valid_dcr_redirect_uri($u)) {
                return new \WP_REST_Response([
                    'error'             => 'invalid_redirect_uri',
                    'error_description' => __('All redirect_uris must use HTTPS (or loopback HTTP) without fragments or wildcards.', 'webcare-pro-security'),
                ], 400);
            }
            $validated_uris[] = $u;
        }
        $validated_uris = array_values(array_unique($validated_uris));
        if ($shared) {
            $callbacks = $validated_uris;
            sort($callbacks, SORT_STRING);
            $key = hash('sha256', "callbacks\0" . implode("\0", $callbacks));
            if (FastLocalStore::increment('mcp_oauth_dcr_rl', $key, HOUR_IN_SECONDS)['count'] > self::MAX_DCR_PER_IP_HOUR) {
                return self::oauth_error_response('too_many_requests', __('Too many client registrations. Please retry later.', 'webcare-pro-security'), 429);
            }
        }

        $auth_method = strtolower(sanitize_text_field((string) ($params['token_endpoint_auth_method'] ?? 'none')));
        if (!in_array($auth_method, ['none', 'client_secret_post', 'client_secret_basic'], true)) {
            return new \WP_REST_Response([
                'error'             => 'invalid_client_metadata',
                'error_description' => __('Unsupported token_endpoint_auth_method. Supported: none, client_secret_post, client_secret_basic.', 'webcare-pro-security'),
            ], 400);
        }

        $client_name = sanitize_text_field((string) ($params['client_name'] ?? 'External MCP Client'));
        $client_name = substr($client_name !== '' ? $client_name : 'External MCP Client', 0, 120);

        $client_id         = 'wcp_dcr_' . bin2hex(random_bytes(16));
        $issued_secret     = $auth_method === 'none' ? '' : ('wcp_sec_' . bin2hex(random_bytes(24)));
        $secret_digest     = $issued_secret !== '' ? self::hash_secret($issued_secret) : '';
        $now               = time();

        // Store pending unapproved client individually in zero-SQL FastLocalStore so attackers cannot
        // evict an administrator's pending client_id or churn wp_options before consent approval.
        $client_record = [
            'client_id'                  => $client_id,
            'client_name'                => $client_name,
            'redirect_uris'              => $validated_uris,
            'token_endpoint_auth_method' => $auth_method,
            'secret_digest'              => $secret_digest,
            'created_at'                 => $now,
            'type'                       => 'dcr',
        ];
        $stored = \WebCareProScanner\Firewall\Core\FastLocalStore::set(
            self::FAST_STORE_PENDING_NS,
            $client_id,
            $client_record,
            self::PENDING_CLIENT_TTL
        );
        if ($stored !== true) {
            return self::oauth_error_response('temporarily_unavailable', 'Client registration is temporarily unavailable.', 503);
        }

        if (class_exists(AuditLogger::class)) {
            AuditLogger::log('MCP_OAUTH_DCR_REGISTERED', sprintf('Registered MCP OAuth client %1$s (%2$s)', $client_id, $client_name));
        }

        $response_body = [
            'client_id'                  => $client_id,
            'client_id_issued_at'        => $now,
            'client_name'                => $client_name,
            'redirect_uris'              => $validated_uris,
            'grant_types'                => ['authorization_code', 'refresh_token'],
            'response_types'             => ['code'],
            'token_endpoint_auth_method' => $auth_method,
            'scope'                      => 'mcp',
        ];
        if ($issued_secret !== '') {
            $response_body['client_secret']            = $issued_secret;
            $response_body['client_secret_expires_at'] = 0;
        }

        return new \WP_REST_Response($response_body, 201);
    }

    /**
     * Get or provision the built-in static OAuth client credentials (for manual OAuth Client ID/Secret entry).
     *
     * @return array{client_id: string, client_secret: string, created_at: int}
     */
    public static function get_or_create_builtin_client(bool $force_rotate = false): array {
        $stored = get_option(self::OPTION_BUILTIN, null);
        if (
            !$force_rotate
            && is_array($stored)
            && !empty($stored['client_id'])
            && !empty($stored['client_secret_enc'])
        ) {
            $plain = self::decrypt_secret((string) $stored['client_secret_enc']);
            if ($plain !== '') {
                return [
                    'client_id'     => (string) $stored['client_id'],
                    'client_secret' => $plain,
                    'created_at'    => (int) ($stored['created_at'] ?? 0),
                ];
            }
        }

        $client_id     = 'webcare_mcp_' . bin2hex(random_bytes(12));
        $client_secret = 'wcp_oauth_sec_' . bin2hex(random_bytes(24));
        $now           = time();

        update_option(self::OPTION_BUILTIN, [
            'client_id'         => $client_id,
            'client_secret_enc' => self::encrypt_secret($client_secret),
            'secret_digest'     => self::hash_secret($client_secret),
            'created_at'        => $now,
        ], false);

        if ($force_rotate && class_exists(AuditLogger::class)) {
            AuditLogger::log('MCP_OAUTH_CLIENT_ROTATED', 'Rotated built-in MCP OAuth Client ID & Secret.');
        }

        return [
            'client_id'     => $client_id,
            'client_secret' => $client_secret,
            'created_at'    => $now,
        ];
    }

    /**
     * Return admin summary & redacted/revealable credentials metadata for WP Admin UI.
     *
     * @return array<string, mixed>
     */
    public static function get_admin_oauth_summary(bool $include_secret = false): array {
        $builtin = self::get_or_create_builtin_client(false);
        $dcr     = get_option(self::OPTION_CLIENTS, []);
        $tokens  = self::prune_expired_tokens(get_option(self::OPTION_TOKENS, []));

        return [
            'success'                    => true,
            'oauth_enabled'              => true,
            'client_id'                  => $builtin['client_id'],
            'client_secret'              => $include_secret ? $builtin['client_secret'] : 'wcp_oauth_sec_••••••••',
            'created_at'                 => $builtin['created_at'],
            'protected_resource_url'     => self::get_protected_resource_metadata_url(),
            'authorization_server_url'   => self::get_issuer_url() . '/metadata',
            'authorization_endpoint'     => self::get_authorization_endpoint_url(),
            'token_endpoint'             => self::get_issuer_url() . '/token',
            'registration_endpoint'      => self::get_issuer_url() . '/register',
            'dcr_clients_count'          => is_array($dcr) ? count($dcr) : 0,
            'active_sessions_count'      => count($tokens),
        ];
    }

    /**
     * Revoke every active OAuth 2.1 access and refresh token immediately.
     */
    public static function revoke_all_tokens(): int {
        return self::with_state_lock(static fn (): int => self::clear_token_state()) ?? 0;
    }

    private static function clear_token_state(): int {
        $tokens = get_option(self::OPTION_TOKENS, []);
        $count  = is_array($tokens) ? count($tokens) : 0;
        delete_option(self::OPTION_TOKENS);
        if (class_exists(AuditLogger::class)) {
            AuditLogger::log('MCP_OAUTH_ALL_TOKENS_REVOKED', sprintf('Administrator revoked all %d active MCP OAuth sessions.', $count));
        }
        return $count;
    }

    /**
     * Evaluate an Authorization Code + PKCE request for both GET consent rendering and POST approval,
     * returning a testable structured result (`render_html`, `redirect`, `login_redirect`, or `error`).
     *
     * @param array<string, mixed> $params
     * @param string               $method
     * @return array<string, mixed>
     */
    public static function process_authorize_request(array $params, string $method = 'GET'): array {
        if (!SettingsManager::get('mcp_enabled', false)) {
            return [
                'action'      => 'error',
                'status'      => 403,
                'error'       => 'server_disabled',
                'description' => __('WebCare Pro MCP Server is currently disabled in WordPress Admin.', 'webcare-pro-security'),
            ];
        }

        $response_type = sanitize_key((string) ($params['response_type'] ?? ''));
        $client_id     = sanitize_text_field((string) ($params['client_id'] ?? ''));
        $redirect_uri  = is_string($params['redirect_uri'] ?? null) ? $params['redirect_uri'] : '';
        $scope         = sanitize_text_field((string) ($params['scope'] ?? 'mcp'));
        $scope         = trim($scope) !== '' ? trim($scope) : 'mcp';
        $scope_tokens  = preg_split('/\s+/', $scope) ?: [];
        if (empty($scope_tokens) || !empty(array_diff($scope_tokens, ['mcp']))) {
            return [
                'action'      => 'error',
                'status'      => 400,
                'error'       => 'invalid_scope',
                'description' => __('Only the "mcp" OAuth scope is supported.', 'webcare-pro-security'),
            ];
        }
        $scope         = 'mcp';
        $resource      = trim((string) ($params['resource'] ?? ''));
        $challenge     = trim((string) ($params['code_challenge'] ?? ''));
        $challenge_m   = strtoupper(sanitize_text_field((string) ($params['code_challenge_method'] ?? '')));
        $state         = (string) ($params['state'] ?? '');

        if ($response_type !== 'code') {
            return [
                'action'      => 'error',
                'status'      => 400,
                'error'       => 'unsupported_response_type',
                'description' => __('Only OAuth 2.1 response_type=code with PKCE S256 is supported.', 'webcare-pro-security'),
            ];
        }

        $client = self::resolve_registered_client($client_id);
        if ($client === null) {
            return [
                'action'      => 'error',
                'status'      => 400,
                'error'       => 'invalid_client',
                'description' => __('Unknown MCP OAuth client_id. Remove and reconnect the server in Gemini Developer Mode to use Dynamic Client Registration, or copy the OAuth Client ID from WebCare Pro -> Settings -> MCP.', 'webcare-pro-security'),
            ];
        }

        // Strict OAuth 2.1 redirect_uri validation BEFORE any redirect (prevents open redirects)
        if ($redirect_uri === '' || !self::is_allowed_redirect_for_client($client, $redirect_uri)) {
            return [
                'action'      => 'error',
                'status'      => 400,
                'error'       => 'invalid_redirect_uri',
                'description' => __('The redirect_uri does not match this client\'s verified callback allowlist.', 'webcare-pro-security'),
            ];
        }

        if ($challenge === '' || $challenge_m !== 'S256' || preg_match('/\A[A-Za-z0-9\-_]{43,128}\z/', $challenge) !== 1) {
            return [
                'action'   => 'redirect',
                'location' => self::append_query($redirect_uri, [
                    'error'             => 'invalid_request',
                    'error_description' => 'OAuth 2.1 requires PKCE code_challenge with S256.',
                    'state'             => $state,
                ]),
            ];
        }

        if ($resource !== '' && !self::is_matching_mcp_resource($resource)) {
            return [
                'action'   => 'redirect',
                'location' => self::append_query($redirect_uri, [
                    'error'             => 'invalid_target',
                    'error_description' => 'Requested resource does not match WebCare Pro MCP endpoint.',
                    'state'             => $state,
                ]),
            ];
        }

        if (strlen($state) > 2048) {
            return [
                'action'   => 'redirect',
                'location' => self::append_query($redirect_uri, [
                    'error'             => 'invalid_request',
                    'error_description' => 'State parameter exceeds maximum allowed length.',
                ]),
            ];
        }

        if (!is_user_logged_in()) {
            $current_url = self::append_query(self::get_authorization_endpoint_url(), [
                'response_type'         => 'code',
                'client_id'             => $client_id,
                'redirect_uri'          => $redirect_uri,
                'scope'                 => $scope !== '' ? $scope : 'mcp',
                'resource'              => $resource,
                'code_challenge'        => $challenge,
                'code_challenge_method' => 'S256',
                'state'                 => $state,
            ]);
            return [
                'action'   => 'login_redirect',
                'location' => wp_login_url($current_url),
            ];
        }

        if (!current_user_can('manage_options')) {
            return [
                'action'      => 'error',
                'status'      => 403,
                'error'       => 'access_denied',
                'description' => __('Only WordPress Administrators (manage_options) may authorize external AI MCP access.', 'webcare-pro-security'),
            ];
        }

        // Browser consent runs outside admin_init and REST. Recheck on submission even if the form is already open.
        if (TwoFactorAuth::needs_forced_2fa_onboarding(get_current_user_id())) {
            return [
                'action'      => 'error',
                'status'      => 403,
                'error'       => 'access_denied',
                'description' => __('Complete two-factor authentication setup in WordPress before connecting this app.', 'webcare-pro-security'),
            ];
        }

        if (strtoupper($method) === 'POST') {
            $nonce_val = (string) ($params['_wpnonce'] ?? '');
            if (!wp_verify_nonce($nonce_val, self::consent_action($client_id, $redirect_uri, $challenge))) {
                return [
                    'action'      => 'error',
                    'status'      => 403,
                    'error'       => 'invalid_nonce',
                    'description' => __('Security check failed. Reload the authorization page and try again.', 'webcare-pro-security'),
                ];
            }

            $decision = sanitize_key((string) ($params['decision'] ?? 'deny'));
            if ($decision !== 'approve') {
                return [
                    'action'   => 'redirect',
                    'location' => self::append_query($redirect_uri, [
                        'error' => 'access_denied',
                        'state' => $state,
                    ]),
                ];
            }

            if (($client['type'] ?? '') === 'dcr' && !self::approve_client($client_id)) {
                return [
                    'action' => 'error',
                    'status' => 503,
                    'error' => 'temporarily_unavailable',
                    'description' => __('The client could not be approved. Refresh the authorization page and try again.', 'webcare-pro-security'),
                ];
            }

            $code = 'wcp_code_' . bin2hex(random_bytes(24));
            $code_record = [
                'client_id'      => $client_id,
                'redirect_uri'   => $redirect_uri,
                'code_challenge' => $challenge,
                'resource'       => $resource !== '' ? $resource : self::get_resource_url(),
                'scope'          => $scope !== '' ? $scope : 'mcp',
                'user_id'        => get_current_user_id(),
                'expires_at'     => time() + self::AUTH_CODE_TTL_SECONDS,
            ];
            set_transient(self::TRANSIENT_CODE_PREFIX . hash('sha256', $code), $code_record, self::AUTH_CODE_TTL_SECONDS + 30);

            if (class_exists(AuditLogger::class)) {
                AuditLogger::log('MCP_OAUTH_AUTHORIZED', sprintf('Admin #%1$d authorized MCP OAuth client %2$s (%3$s).', get_current_user_id(), $client_id, $client['client_name']));
            }

            return [
                'action'   => 'redirect',
                'location' => self::append_query($redirect_uri, [
                    'code'  => $code,
                    'state' => $state,
                ]),
                'code'     => $code,
            ];
        }

        return [
            'action' => 'consent',
            'html'   => self::render_consent_html([
                'client_id'    => $client_id,
                'client_name'  => (string) ($client['client_name'] ?? 'External MCP Client'),
                'redirect_uri' => $redirect_uri,
                'scope'        => $scope !== '' ? $scope : 'mcp',
                'resource'     => $resource !== '' ? $resource : self::get_resource_url(),
                'challenge'    => $challenge,
                'state'        => $state,
            ]),
        ];
    }

    /**
     * Keep the usual per-visitor budget on verified connections. Behind an unknown
     * proxy, bound total work and separate registered clients without storing arbitrary IDs.
     */
    private static function client_rate_limited(string $namespace, string $client_id): bool {
        $subject = ClientIpResolver::get_client_ip();
        if (ClientIpResolver::is_shared_proxy_peer($subject)) {
            if (FastLocalStore::increment($namespace, 'shared-total', 300)['count'] > 3 * self::MAX_ACTIVE_TOKENS) {
                return true;
            }
            $builtin  = get_option(self::OPTION_BUILTIN, []);
            $approved = get_option(self::OPTION_CLIENTS, []);
            $known    = $client_id !== '' && (
                (is_array($builtin) && ($builtin['client_id'] ?? '') === $client_id)
                || (is_array($approved) && isset($approved[$client_id]))
            );
            $subject = $known ? 'client:' . $client_id : 'unknown';
        }
        return FastLocalStore::increment($namespace, hash('sha256', $subject), 300)['count'] > self::MAX_REQUESTS_PER_WINDOW;
    }

    /**
     * Handle POST /mcp/oauth/token (Authorization Code + PKCE S256 and Refresh Token grants).
     */
    public static function handle_token_request(\WP_REST_Request $request): \WP_REST_Response {
        if (!SettingsManager::get('mcp_enabled', false)) {
            return self::oauth_error_response('server_disabled', 'MCP Server is disabled.', 403);
        }

        $params = self::extract_token_request_params($request);
        [$client_id, $client_secret] = self::extract_client_credentials($request, $params);
        if (self::client_rate_limited('mcp_oauth_token_rl', $client_id)) {
            return self::oauth_error_response('too_many_requests', 'Too many OAuth token requests. Please retry later.', 429);
        }

        $grant_type = sanitize_key((string) ($params['grant_type'] ?? ''));
        if (in_array($grant_type, ['authorization_code', 'refresh_token'], true)) {
            $response = self::with_state_lock(static fn (): \WP_REST_Response => $grant_type === 'authorization_code'
                ? self::exchange_authorization_code($params, $client_id, $client_secret)
                : self::exchange_refresh_token($params, $client_id, $client_secret));
            return $response ?? self::oauth_error_response('temporarily_unavailable', 'Token state is temporarily unavailable.', 503);
        }

        return self::oauth_error_response('unsupported_grant_type', 'Supported grant_type values: authorization_code, refresh_token.', 400);
    }

    /**
     * Handle POST /mcp/oauth/revoke (RFC 7009 token revocation with rate limiting and confidential client auth).
     */
    public static function handle_revoke_request(\WP_REST_Request $request): \WP_REST_Response {
        if (!SettingsManager::get('mcp_enabled', false)) {
            return self::oauth_error_response('server_disabled', 'MCP Server is disabled.', 403);
        }

        $params = self::extract_token_request_params($request);
        [$client_id, $client_secret] = self::extract_client_credentials($request, $params);
        if (self::client_rate_limited('mcp_oauth_revoke_rl', $client_id)) {
            return self::oauth_error_response('too_many_requests', 'Too many token revocation requests. Please retry later.', 429);
        }

        $token = trim((string) ($params['token'] ?? ''));
        return self::with_state_lock(static fn (): \WP_REST_Response => self::revoke_token_request($client_id, $client_secret, $token))
            ?? self::oauth_error_response('temporarily_unavailable', 'Token state is temporarily unavailable.', 503);
    }

    private static function revoke_token_request(string $client_id, string $client_secret, string $token): \WP_REST_Response {
        if ($token !== '') {
            $digest = self::hash_token($token);
            $tokens = get_option(self::OPTION_TOKENS, []);
            if (is_array($tokens) && !empty($tokens)) {
                $changed = false;
                foreach ($tokens as $idx => $rec) {
                    if (!is_array($rec)) {
                        continue;
                    }
                    if (
                        hash_equals((string) ($rec['access_digest'] ?? ''), $digest)
                        || hash_equals((string) ($rec['refresh_digest'] ?? ''), $digest)
                    ) {
                        $owner_client_id = (string) ($rec['client_id'] ?? '');
                        $owner_client    = $owner_client_id !== '' ? self::resolve_registered_client($owner_client_id) : null;
                        $requires_secret = is_array($owner_client) && (($owner_client['token_endpoint_auth_method'] ?? 'none') !== 'none');

                        if ($requires_secret) {
                            if (
                                $client_id === ''
                                || !hash_equals($owner_client_id, $client_id)
                                || !self::verify_client_secret_if_required($owner_client, $client_secret)
                            ) {
                                return self::oauth_error_response('invalid_client', 'Client authentication required to revoke this token.', 401);
                            }
                        } elseif ($client_id !== '' && $owner_client_id !== '' && !hash_equals($owner_client_id, $client_id)) {
                            return self::oauth_error_response('invalid_client', 'Token does not belong to the specified client.', 401);
                        }

                        unset($tokens[$idx]);
                        $changed = true;
                    }
                }
                if ($changed) {
                    update_option(self::OPTION_TOKENS, array_values($tokens), false);
                }
            }
        }

        return new \WP_REST_Response(['revoked' => true], 200);
    }

    /**
     * Verify an OAuth 2.1 Bearer access token presented in Authorization: Bearer ... header.
     *
     * @return array{allowed: bool, reason: string, user_id?: int, client_id?: string}
     */
    public static function verify_access_token(string $raw_token): array {
        if (!str_starts_with($raw_token, 'wcp_oauth_at_')) {
            return ['allowed' => false, 'reason' => 'invalid_token'];
        }

        $tokens = get_option(self::OPTION_TOKENS, []);
        if (!is_array($tokens) || empty($tokens)) {
            return ['allowed' => false, 'reason' => 'invalid_token'];
        }

        $digest = self::hash_token($raw_token);
        $now    = time();

        foreach ($tokens as $rec) {
            if (!is_array($rec) || empty($rec['access_digest'])) {
                continue;
            }
            if (!hash_equals((string) $rec['access_digest'], $digest)) {
                continue;
            }
            if ((int) ($rec['access_expires_at'] ?? 0) <= $now) {
                return ['allowed' => false, 'reason' => 'expired'];
            }
            $uid = (int) ($rec['user_id'] ?? 0);
            if ($uid <= 0 || !self::user_is_active_admin($uid)) {
                return ['allowed' => false, 'reason' => 'insufficient_privileges'];
            }

            return [
                'allowed'   => true,
                'reason'    => '',
                'user_id'   => $uid,
                'client_id' => (string) ($rec['client_id'] ?? ''),
                'scope'     => (string) ($rec['scope'] ?? 'mcp'),
            ];
        }

        return ['allowed' => false, 'reason' => 'invalid_token'];
    }

    /**
     * Exchange single-use authorization code + PKCE verifier for Access & Refresh tokens.
     *
     * @param array<string, mixed> $params
     */
    private static function exchange_authorization_code(array $params, string $client_id, string $client_secret): \WP_REST_Response {
        $code          = trim((string) ($params['code'] ?? ''));
        $redirect_uri  = is_string($params['redirect_uri'] ?? null) ? $params['redirect_uri'] : '';
        $code_verifier = trim((string) ($params['code_verifier'] ?? ''));
        $resource      = trim((string) ($params['resource'] ?? ''));

        if ($code === '' || $code_verifier === '') {
            return self::oauth_error_response('invalid_request', 'Missing authorization code or PKCE code_verifier.', 400);
        }

        if (preg_match('/\A[A-Za-z0-9\-._~]{43,128}\z/', $code_verifier) !== 1) {
            return self::oauth_error_response('invalid_grant', 'Malformed PKCE code_verifier.', 400);
        }

        $tkey   = self::TRANSIENT_CODE_PREFIX . hash('sha256', $code);
        $record = get_transient($tkey);

        if (!is_array($record) || (int) ($record['expires_at'] ?? 0) <= time()) {
            if ($record !== false) {
                delete_transient($tkey);
            }
            return self::oauth_error_response('invalid_grant', 'Authorization code is invalid or has expired.', 400);
        }

        // Consume authorization code immediately on first exchange attempt (RFC 6749 §4.1.2 single-use enforcement)
        if (!delete_transient($tkey)) {
            return self::oauth_error_response('invalid_grant', 'Authorization code is no longer available.', 400);
        }

        if ($client_id === '' || !hash_equals((string) ($record['client_id'] ?? ''), $client_id)) {
            return self::oauth_error_response('invalid_client', 'Client ID mismatch.', 401);
        }

        $client = self::resolve_registered_client($client_id);
        if ($client === null || !self::verify_client_secret_if_required($client, $client_secret)) {
            return self::oauth_error_response('invalid_client', 'Invalid client credentials.', 401);
        }

        if ($redirect_uri === '' || !hash_equals((string) ($record['redirect_uri'] ?? ''), $redirect_uri)
            || !self::is_allowed_redirect_for_client($client, $redirect_uri)
        ) {
            return self::oauth_error_response('invalid_grant', 'Redirect URI mismatch.', 400);
        }

        $expected_challenge = (string) ($record['code_challenge'] ?? '');
        $computed_challenge = rtrim(strtr(base64_encode(hash('sha256', $code_verifier, true)), '+/', '-_'), '=');
        if ($expected_challenge === '' || !hash_equals($expected_challenge, $computed_challenge)) {
            return self::oauth_error_response('invalid_grant', 'PKCE verification failed.', 400);
        }

        if ($resource !== '' && !self::is_matching_mcp_resource($resource)) {
            return self::oauth_error_response('invalid_target', 'Requested resource mismatch.', 400);
        }

        $uid = (int) ($record['user_id'] ?? 0);
        if ($uid <= 0 || !self::user_is_active_admin($uid)) {
            return self::oauth_error_response('access_denied', 'Authorizing administrator account no longer holds manage_options capability.', 403);
        }

        return self::issue_token_pair($client_id, $uid, (string) ($record['scope'] ?? 'mcp'));
    }

    /**
     * Exchange valid refresh token (single-use with rotation) for a fresh token pair.
     *
     * @param array<string, mixed> $params
     */
    private static function exchange_refresh_token(array $params, string $client_id, string $client_secret): \WP_REST_Response {
        $refresh_token = trim((string) ($params['refresh_token'] ?? ''));
        if ($refresh_token === '' || !str_starts_with($refresh_token, 'wcp_oauth_rt_')) {
            return self::oauth_error_response('invalid_grant', 'Missing or invalid refresh_token.', 400);
        }

        $client = self::resolve_registered_client($client_id);
        if ($client === null || !self::verify_client_secret_if_required($client, $client_secret)) {
            return self::oauth_error_response('invalid_client', 'Invalid client credentials.', 401);
        }

        $digest = self::hash_token($refresh_token);
        $tokens = self::prune_expired_tokens(get_option(self::OPTION_TOKENS, []));
        $now    = time();

        // Reuse detection: if a rotated refresh token is replayed, revoke its entire token family immediately.
        $consumed_raw = get_option(self::OPTION_CONSUMED_REFRESH, []);
        $consumed = is_array($consumed_raw) ? array_filter($consumed_raw, static fn($e) => is_array($e) && (int) ($e['expires_at'] ?? 0) > $now) : [];
        if (isset($consumed[$digest])) {
            $compromised_family = (string) ($consumed[$digest]['family_id'] ?? '');
            if ($compromised_family !== '') {
                $remaining = array_values(array_filter(
                    $tokens,
                    static fn($rec) => is_array($rec) && !hash_equals($compromised_family, (string) ($rec['family_id'] ?? ''))
                ));
                update_option(self::OPTION_TOKENS, $remaining, false);
            }
            update_option(self::OPTION_CONSUMED_REFRESH, $consumed, false);
            AuditLogger::log_operational('mcp_oauth_refresh_reuse_detected', ['client_id' => $client_id]);
            return self::oauth_error_response('invalid_grant', 'Refresh token reuse detected; token family revoked.', 400);
        }

        $matched_idx = null;
        $matched_rec = null;
        foreach ($tokens as $idx => $rec) {
            if (!empty($rec['refresh_digest']) && hash_equals((string) $rec['refresh_digest'], $digest)) {
                $matched_idx = $idx;
                $matched_rec = $rec;
                break;
            }
        }

        if ($matched_rec === null || (int) ($matched_rec['refresh_expires_at'] ?? 0) <= $now) {
            return self::oauth_error_response('invalid_grant', 'Refresh token is expired or revoked.', 400);
        }

        if (!hash_equals((string) ($matched_rec['client_id'] ?? ''), $client_id)) {
            return self::oauth_error_response('invalid_client', 'Refresh token was not issued to this client.', 401);
        }

        $uid = (int) ($matched_rec['user_id'] ?? 0);
        if ($uid <= 0 || !self::user_is_active_admin($uid)) {
            unset($tokens[$matched_idx]);
            update_option(self::OPTION_TOKENS, array_values($tokens), false);
            return self::oauth_error_response('access_denied', 'User privileges revoked.', 403);
        }

        $family_id = (string) ($matched_rec['family_id'] ?? bin2hex(random_bytes(16)));
        $consumed[$digest] = [
            'family_id'  => $family_id,
            'expires_at' => (int) ($matched_rec['refresh_expires_at'] ?? ($now + self::REFRESH_TOKEN_TTL_SECONDS)),
        ];
        if (count($consumed) > 250) {
            uasort($consumed, static fn($a, $b) => ((int) ($a['expires_at'] ?? 0)) <=> ((int) ($b['expires_at'] ?? 0)));
            $consumed = array_slice($consumed, -250, null, true);
        }
        update_option(self::OPTION_CONSUMED_REFRESH, $consumed, false);

        unset($tokens[$matched_idx]);
        return self::issue_token_pair($client_id, $uid, (string) ($matched_rec['scope'] ?? 'mcp'), array_values($tokens), $family_id);
    }

    /**
     * Mint a new CSPRNG access token + refresh token and persist digests in non-autoloaded option storage.
     */
    private static function issue_token_pair(string $client_id, int $user_id, string $scope, ?array $tokens = null, ?string $family_id = null): \WP_REST_Response {
        $access_token  = 'wcp_oauth_at_' . bin2hex(random_bytes(32));
        $refresh_token = 'wcp_oauth_rt_' . bin2hex(random_bytes(32));
        $now           = time();

        $tokens ??= self::prune_expired_tokens(get_option(self::OPTION_TOKENS, []));
        $tokens[] = [
            'client_id'          => $client_id,
            'user_id'            => $user_id,
            'scope'              => $scope,
            'family_id'          => $family_id ?? bin2hex(random_bytes(16)),
            'access_digest'      => self::hash_token($access_token),
            'refresh_digest'     => self::hash_token($refresh_token),
            'access_expires_at'  => $now + self::ACCESS_TOKEN_TTL_SECONDS,
            'refresh_expires_at' => $now + self::REFRESH_TOKEN_TTL_SECONDS,
            'issued_at'          => $now,
        ];

        if (count($tokens) > self::MAX_ACTIVE_TOKENS) {
            $tokens = array_slice($tokens, -self::MAX_ACTIVE_TOKENS);
        }

        if (!update_option(self::OPTION_TOKENS, array_values($tokens), false)) {
            return self::oauth_error_response('temporarily_unavailable', 'Token state could not be saved.', 503);
        }

        return new \WP_REST_Response([
            'access_token'  => $access_token,
            'token_type'    => 'Bearer',
            'expires_in'    => self::ACCESS_TOKEN_TTL_SECONDS,
            'refresh_token' => $refresh_token,
            'scope'         => $scope,
        ], 200);
    }

    /**
     * Handle interactive HTTP GET / POST request on `/webcare-mcp-oauth/authorize`.
     */
    private static function handle_browser_authorize_request(): void {
        $method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper(sanitize_text_field(wp_unslash((string) $_SERVER['REQUEST_METHOD']))) : 'GET';
        if ($method === 'POST') {
            // phpcs:ignore WordPress.Security.NonceVerification.Missing -- wp_verify_nonce checked inside process_authorize_request()
            $raw_params = $_POST;
        } else {
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Standard OAuth 2.1 GET authorization request parameters
            $raw_params = $_GET;
        }

        $unslashed = [];
        foreach ((array) $raw_params as $k => $v) {
            if (is_string($v)) {
                $unslashed[(string) $k] = wp_unslash($v);
            }
        }

        $res    = self::process_authorize_request($unslashed, $method);
        $action = (string) ($res['action'] ?? 'error');

        if ($action === 'login_redirect' || $action === 'redirect') {
            $loc = (string) ($res['location'] ?? home_url('/'));
            if (!headers_sent()) {
                header('Cache-Control: no-store');
                header('Pragma: no-cache');
                header('Location: ' . esc_url_raw($loc), true, 302);
            }
            exit;
        }

        if ($action === 'consent') {
            self::emit_html_and_exit((string) ($res['html'] ?? ''), 200);
        }

        $status = (int) ($res['status'] ?? 400);
        $html   = self::render_error_html(
            (string) ($res['error'] ?? 'oauth_error'),
            (string) ($res['description'] ?? __('OAuth request could not be completed.', 'webcare-pro-security'))
        );
        self::emit_html_and_exit($html, $status);
    }

    /**
     * Resolve built-in or DCR OAuth client definition by client_id.
     *
     * @return array<string, mixed>|null
     */
    private static function resolve_registered_client(string $client_id): ?array {
        if ($client_id === '') {
            return null;
        }

        $builtin = self::get_or_create_builtin_client(false);
        if (hash_equals($builtin['client_id'], $client_id)) {
            $stored = get_option(self::OPTION_BUILTIN, []);
            return [
                'client_id'                  => $builtin['client_id'],
                'client_name'                => __('WebCare Pro Built-in OAuth Client (Gemini / AI Connectors)', 'webcare-pro-security'),
                'token_endpoint_auth_method' => 'client_secret_post',
                'secret_digest'              => is_array($stored) ? (string) ($stored['secret_digest'] ?? self::hash_secret($builtin['client_secret'])) : self::hash_secret($builtin['client_secret']),
                'type'                       => 'builtin',
            ];
        }

        $clients = get_option(self::OPTION_CLIENTS, []);
        if (is_array($clients) && isset($clients[$client_id]) && is_array($clients[$client_id])) {
            return $clients[$client_id];
        }

        return self::get_pending_client($client_id);
    }

    /**
     * Retrieve a single non-expired pending DCR client from zero-SQL FastLocalStore.
     *
     * @return array<string, mixed>|null
     */
    private static function get_pending_client(string $client_id): ?array {
        if ($client_id === '') {
            return null;
        }
        $record = \WebCareProScanner\Firewall\Core\FastLocalStore::get(self::FAST_STORE_PENDING_NS, $client_id, null);
        if (!is_array($record)) {
            return null;
        }
        if ((int) ($record['created_at'] ?? 0) <= (time() - self::PENDING_CLIENT_TTL)) {
            \WebCareProScanner\Firewall\Core\FastLocalStore::delete(self::FAST_STORE_PENDING_NS, $client_id);
            return null;
        }
        return $record;
    }

    private static function approve_client(string $client_id): bool {
        return self::with_state_lock(static function () use ($client_id): bool {
            $approved = (array) get_option(self::OPTION_CLIENTS, []);
            if (isset($approved[$client_id])) {
                return true;
            }
            $pending = self::get_pending_client($client_id);
            if ($pending === null || count($approved) >= self::MAX_DCR_CLIENTS) {
                return false;
            }
            $approved[$client_id] = $pending;
            if (!update_option(self::OPTION_CLIENTS, $approved, false)) {
                return false;
            }
            \WebCareProScanner\Firewall\Core\FastLocalStore::delete(self::FAST_STORE_PENDING_NS, $client_id);
            return true;
        }) === true;
    }

    private static function with_state_lock(callable $work): mixed {
        $dir = \WebCareProScanner\Firewall\Core\WafVaultManager::require_private_subdir('oauth-state');
        if ($dir === null) {
            return null;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- flock requires a local stream resource.
        $file = @fopen($dir . '/state.lock', 'c+b');
        if (!is_resource($file)) {
            return null;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Restrict OAuth state lock ownership.
        @chmod($dir . '/state.lock', 0600);
        try {
            if (!flock($file, LOCK_EX | LOCK_NB)) {
                return null;
            }
            // Reload after locking in case this request was already holding an option cache entry.
            foreach ([self::OPTION_CLIENTS, self::OPTION_TOKENS] as $option) {
                wp_cache_delete($option, 'options');
            }
            wp_cache_delete('notoptions', 'options');
            return $work();
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing the stream releases its exclusive lock.
            fclose($file);
        }
    }

    /**
     * Bind approval to the callback and PKCE request presented to the administrator.
     */
    private static function consent_action(string $client_id, string $redirect_uri, string $challenge): string {
        return 'webcare_mcp_oauth_consent_' . hash('sha256', $client_id . "\0" . $redirect_uri . "\0" . $challenge);
    }

    /**
     * Validate exact callbacks at authorization and again at code exchange (RFC 9700 §2.1).
     *
     * @param array<string, mixed> $client
     */
    private static function is_allowed_redirect_for_client(array $client, string $redirect_uri): bool {
        if (!self::is_valid_dcr_redirect_uri($redirect_uri)) {
            return false;
        }

        if (($client['type'] ?? '') === 'dcr') {
            return is_array($client['redirect_uris'] ?? null) && in_array($redirect_uri, $client['redirect_uris'], true);
        }
        if (($client['type'] ?? '') !== 'builtin') {
            return false;
        }
        // phpcs:disable PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Exact OAuth callback registrations. No remote assets are loaded.
        $registered = apply_filters('webcareproscan_mcp_oauth_builtin_redirect_uris', [
            'https://claude.ai/api/mcp/auth_callback',
            'https://chatgpt.com/connector_platform_oauth_redirect',
            'https://vscode.dev/redirect',
            self::VSCODE_NATIVE_CALLBACK,
        ], $client['client_id']);
        // phpcs:enable PluginCheck.CodeAnalysis.Offloading.OffloadedContent
        if (!is_array($registered)) {
            return false;
        }
        if (in_array($redirect_uri, $registered, true)) {
            return true;
        }
        // The port is variable only for this native client's fixed loopback address and root path.
        return in_array(self::VSCODE_NATIVE_CALLBACK, $registered, true)
            && preg_match('~\Ahttp://127\.0\.0\.1:[1-9][0-9]{0,4}/\z~', $redirect_uri) === 1;
    }

    /**
     * Validate DCR / OAuth redirect URI syntax (strict HTTPS or loopback HTTP, no fragments or wildcards).
     */
    private static function is_valid_dcr_redirect_uri(string $uri): bool {
        if ($uri === '' || strlen($uri) > 1024 || str_contains($uri, '#') || str_contains($uri, '*')
            || str_contains($uri, '\\') || preg_match('/[\x00-\x20\x7f]/', $uri) !== 0
        ) {
            return false;
        }
        if (filter_var($uri, FILTER_VALIDATE_URL) === false) {
            return false;
        }

        $parsed = wp_parse_url($uri);
        $scheme = strtolower((string) ($parsed['scheme'] ?? ''));
        $host   = strtolower((string) ($parsed['host'] ?? ''));

        if ($host === '' || isset($parsed['user']) || isset($parsed['pass']) || ($parsed['port'] ?? 1) < 1) {
            return false;
        }
        if ($scheme === 'https') {
            return true;
        }
        if ($scheme === 'http' && in_array($host, ['localhost', '127.0.0.1', '::1', '[::1]'], true)) {
            return true;
        }

        return false;
    }

    /**
     * Confirm an optional RFC 8707 resource indicator matches WebCare Pro's MCP endpoint.
     */
    private static function is_matching_mcp_resource(string $resource): bool {
        $norm_cand = untrailingslashit(strtolower(trim($resource)));
        $norm_rpc  = untrailingslashit(strtolower(self::get_resource_url()));
        $norm_base = preg_replace('#/rpc$#', '', $norm_rpc);

        if ($norm_cand === $norm_rpc || ($norm_base !== '' && $norm_cand === $norm_base)) {
            return true;
        }

        $cand_parts  = wp_parse_url($norm_cand);
        $rpc_parts   = wp_parse_url($norm_rpc);
        $cand_scheme = strtolower((string) ($cand_parts['scheme'] ?? ''));
        $rpc_scheme  = strtolower((string) ($rpc_parts['scheme'] ?? ''));
        $cand_port   = (int) ($cand_parts['port'] ?? ($cand_scheme === 'https' ? 443 : 80));
        $rpc_port    = (int) ($rpc_parts['port'] ?? ($rpc_scheme === 'https' ? 443 : 80));
        $cand_path   = untrailingslashit((string) ($cand_parts['path'] ?? ''));
        $rpc_path    = untrailingslashit((string) ($rpc_parts['path'] ?? ''));
        $cand_host   = strtolower((string) ($cand_parts['host'] ?? ''));
        $rpc_host    = strtolower((string) ($rpc_parts['host'] ?? ''));

        return $cand_scheme === $rpc_scheme
            && $cand_port === $rpc_port
            && $cand_host === $rpc_host
            && ($cand_path === $rpc_path || $cand_path === preg_replace('#/rpc$#', '', $rpc_path));
    }

    /**
     * Check client_secret verification according to registered auth method.
     *
     * @param array<string, mixed> $client
     */
    private static function verify_client_secret_if_required(array $client, string $presented_secret): bool {
        $digest = (string) ($client['secret_digest'] ?? '');
        if ($digest === '' && ($client['token_endpoint_auth_method'] ?? 'none') === 'none') {
            return true; // Public PKCE client
        }
        if ($digest === '' || $presented_secret === '') {
            return false;
        }
        return hash_equals($digest, self::hash_secret($presented_secret));
    }

    /**
     * Extract request params cleanly from form-urlencoded or JSON body.
     *
     * @return array<string, mixed>
     */
    private static function extract_token_request_params(\WP_REST_Request $request): array {
        $body = $request->get_body_params();
        if (is_array($body) && !empty($body)) {
            return $body;
        }
        $json = $request->get_json_params();
        if (is_array($json) && !empty($json)) {
            return $json;
        }
        return $request->get_params();
    }

    /**
     * Extract client_id and client_secret from HTTP Basic Auth header or request body.
     *
     * @param array<string, mixed> $params
     * @return array{0: string, 1: string}
     */
    private static function extract_client_credentials(\WP_REST_Request $request, array $params): array {
        $client_id     = sanitize_text_field((string) ($params['client_id'] ?? ''));
        $client_secret = (string) ($params['client_secret'] ?? '');

        $auth = (string) $request->get_header('Authorization');
        if (preg_match('/\ABasic[ \t]+([A-Za-z0-9+\/=]+)\z/i', trim($auth), $m)) {
            $decoded = base64_decode($m[1], true);
            if (is_string($decoded) && str_contains($decoded, ':')) {
                [$basic_id, $basic_secret] = explode(':', $decoded, 2);
                if ($client_id === '') {
                    $client_id = rawurldecode($basic_id);
                }
                if ($client_secret === '') {
                    $client_secret = rawurldecode($basic_secret);
                }
            }
        }

        return [trim($client_id), trim($client_secret)];
    }

    /**
     * Remove expired refresh+access token entries from storage.
     *
     * @param mixed $raw_tokens
     * @return list<array<string, mixed>>
     */
    private static function prune_expired_tokens(mixed $raw_tokens): array {
        if (!is_array($raw_tokens)) {
            return [];
        }
        $now = time();
        $out = [];
        foreach ($raw_tokens as $rec) {
            if (!is_array($rec)) {
                continue;
            }
            if ((int) ($rec['refresh_expires_at'] ?? 0) > $now) {
                $out[] = $rec;
            }
        }
        return $out;
    }

    private static function user_is_active_admin(int $user_id): bool {
        if ($user_id <= 0 || !function_exists('user_can')) {
            return false;
        }
        return (bool) user_can($user_id, 'manage_options');
    }

    private static function hash_token(string $token): string {
        $salt = function_exists('wp_salt') ? (string) wp_salt('auth') : 'webcare_mcp_oauth_salt';
        return hash_hmac('sha256', $token, $salt);
    }

    private static function hash_secret(string $secret): string {
        if (function_exists('wp_salt')) {
            $salt = (string) wp_salt('secure_auth');
        } elseif (class_exists(\WebCareProScanner\Vault\SecretVault::class)) {
            $salt = \WebCareProScanner\Vault\SecretVault::deriveSubkey('mcp-oauth-hash');
        } else {
            throw new \RuntimeException('Cryptographic salt unavailable for OAuth secret hashing.');
        }
        return hash_hmac('sha256', $secret, $salt);
    }

    private static function encrypt_secret(string $plaintext): string {
        if ($plaintext === '') {
            return '';
        }
        if (!class_exists(SecretVault::class)) {
            throw new \RuntimeException('SecretVault is required to encrypt OAuth secrets.');
        }
        return SecretVault::encrypt($plaintext);
    }

    private static function decrypt_secret(string $ciphertext): string {
        if ($ciphertext === '') {
            return '';
        }
        if (!class_exists(SecretVault::class)) {
            return '';
        }
        $decrypted = SecretVault::decrypt($ciphertext);
        return is_string($decrypted) ? $decrypted : '';
    }

    /**
     * Build standard OAuth 2.1 JSON error response.
     */
    private static function oauth_error_response(string $error, string $description, int $status): \WP_REST_Response {
        return new \WP_REST_Response([
            'error'             => $error,
            'error_description' => $description,
        ], $status);
    }

    /**
     * Append query parameters safely to a URL using rawurlencode.
     *
     * @param array<string, string> $query
     */
    private static function append_query(string $base_url, array $query): string {
        $filtered = [];
        foreach ($query as $k => $v) {
            if ($v !== '') {
                $filtered[$k] = $v;
            }
        }
        if (empty($filtered)) {
            return $base_url;
        }
        $sep = str_contains($base_url, '?') ? '&' : '?';
        return $base_url . $sep . http_build_query($filtered, '', '&', PHP_QUERY_RFC3986);
    }

    private static function render_enqueued_oauth_styles(string $handle, string $css): string {
        if (!function_exists('wp_register_style') || !function_exists('wp_add_inline_style') || !function_exists('wp_print_styles')) {
            return '';
        }
        $ver = defined('WEBCAREPROSCAN_VERSION') ? WEBCAREPROSCAN_VERSION : '0.0.1';
        wp_register_style($handle, false, [], $ver);
        wp_add_inline_style($handle, $css);
        $ob_level = ob_get_level();
        ob_start();
        try {
            wp_print_styles($handle);
            return (string) ob_get_clean();
        } finally {
            while (ob_get_level() > $ob_level) {
                ob_end_clean();
            }
        }
    }

    /**
     * Render clean, escaped, frame-protected OAuth 2.1 consent UI.
     *
     * @param array<string, string> $ctx
     */
    private static function render_consent_html(array $ctx): string {
        $site_name = function_exists('get_bloginfo') ? (string) get_bloginfo('name') : 'WordPress Site';
        $user      = function_exists('wp_get_current_user') ? wp_get_current_user() : null;
        $user_lbl  = ($user && !empty($user->user_login)) ? (string) $user->user_login : 'Administrator';
        $nonce     = wp_create_nonce(self::consent_action($ctx['client_id'], $ctx['redirect_uri'], $ctx['challenge']));
        $action    = self::get_authorization_endpoint_url();
        $scope_txt = $ctx['scope'] !== '' ? $ctx['scope'] : 'mcp';
        $callback  = explode('?', $ctx['redirect_uri'], 2)[0];

        /* translators: 1: AI client name, 2: site name */
        $subtitle = sprintf(esc_html__('%1$s is requesting OAuth 2.1 access to WebCare Pro Security MCP on %2$s.', 'webcare-pro-security'), esc_html($ctx['client_name']), esc_html($site_name));

        $css = 'body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#090d16;color:#f1f5f9;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:20px}'
            . '.card{background:#0f172a;border:1px solid rgba(255,255,255,.12);border-radius:14px;max-width:460px;width:100%;padding:28px;box-shadow:0 20px 50px rgba(0,0,0,.45)}'
            . 'h1{font-size:19px;margin:0 0 8px;color:#fff}p{font-size:13.5px;color:#cbd5e1;line-height:1.5;margin:0 0 18px}'
            . '.box{background:#1e293b;border:1px solid rgba(255,255,255,.08);border-radius:10px;padding:14px;font-size:12.5px;margin-bottom:20px}'
            . '.row{display:flex;justify-content:space-between;gap:10px;padding:4px 0}.lbl{color:#94a3b8}.val{color:#f8fafc;font-weight:600;word-break:break-all;text-align:right}'
            . '.btns{display:flex;gap:10px}.btn{flex:1;padding:10px 14px;border-radius:8px;font-size:13px;font-weight:700;border:none;cursor:pointer}'
            . '.allow{background:#4f46e5;color:#fff}.allow:hover{background:#4338ca}.deny{background:#1e293b;color:#cbd5e1;border:1px solid rgba(255,255,255,.14)}';
        $style_html = self::render_enqueued_oauth_styles('webcareproscan-mcp-oauth-consent', $css);

        return '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            . '<title>' . esc_html__('Authorize WebCare Pro MCP Access', 'webcare-pro-security') . '</title>'
            . $style_html . '</head><body>'
            . '<div class="card">'
            . '<h1>' . esc_html__('Authorize WebCare Pro MCP Access', 'webcare-pro-security') . '</h1>'
            . '<p>' . $subtitle . '</p>'
            . '<div class="box">'
            . '<div class="row"><span class="lbl">' . esc_html__('Signed in as', 'webcare-pro-security') . '</span><span class="val">' . esc_html($user_lbl) . '</span></div>'
            . '<div class="row"><span class="lbl">' . esc_html__('Scope', 'webcare-pro-security') . '</span><span class="val">' . esc_html($scope_txt) . '</span></div>'
            . '<div class="row"><span class="lbl">' . esc_html__('Callback address', 'webcare-pro-security') . '</span><span class="val">' . esc_html($callback) . '</span></div>'
            . '<div class="row"><span class="lbl">' . esc_html__('Resource', 'webcare-pro-security') . '</span><span class="val">' . esc_html($ctx['resource']) . '</span></div>'
            . '</div>'
            . '<form method="post" action="' . esc_url($action) . '">'
            . '<input type="hidden" name="_wpnonce" value="' . esc_attr($nonce) . '">'
            . '<input type="hidden" name="response_type" value="code">'
            . '<input type="hidden" name="client_id" value="' . esc_attr($ctx['client_id']) . '">'
            . '<input type="hidden" name="redirect_uri" value="' . esc_attr($ctx['redirect_uri']) . '">'
            . '<input type="hidden" name="scope" value="' . esc_attr($scope_txt) . '">'
            . '<input type="hidden" name="resource" value="' . esc_attr($ctx['resource']) . '">'
            . '<input type="hidden" name="code_challenge" value="' . esc_attr($ctx['challenge']) . '">'
            . '<input type="hidden" name="code_challenge_method" value="S256">'
            . '<input type="hidden" name="state" value="' . esc_attr($ctx['state']) . '">'
            . '<div class="btns">'
            . '<button type="submit" name="decision" value="deny" class="btn deny">' . esc_html__('Deny', 'webcare-pro-security') . '</button>'
            . '<button type="submit" name="decision" value="approve" class="btn allow">' . esc_html__('Approve Connection', 'webcare-pro-security') . '</button>'
            . '</div></form></div></body></html>';
    }

    /**
     * Render clean HTML error response without redirecting to unverified callback URLs.
     */
    private static function render_error_html(string $error, string $description): string {
        $css = 'body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#090d16;color:#f1f5f9;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:20px}'
            . '.card{background:#0f172a;border:1px solid rgba(239,68,68,.4);border-radius:14px;max-width:460px;width:100%;padding:28px}'
            . 'h1{font-size:18px;margin:0 0 8px;color:#f87171}p{font-size:13.5px;color:#cbd5e1;line-height:1.5;margin:0}code{color:#38bdf8}';
        $style_html = self::render_enqueued_oauth_styles('webcareproscan-mcp-oauth-error', $css);

        return '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            . '<title>' . esc_html__('WebCare Pro MCP OAuth Error', 'webcare-pro-security') . '</title>'
            . $style_html . '</head><body>'
            . '<div class="card"><h1>' . esc_html__('OAuth Authorization Error', 'webcare-pro-security') . '</h1>'
            . '<p><strong>' . esc_html($error) . ':</strong> ' . esc_html($description) . '</p></div></body></html>';
    }

    /**
     * Emit JSON discovery response with standard OAuth + CORS headers.
     *
     * @param array<string, mixed> $payload
     */
    private static function emit_json_and_exit(array $payload, int $status): void {
        if (!headers_sent()) {
            status_header($status);
            header('Content-Type: application/json; charset=utf-8');
            header('Cache-Control: no-store');
            header('Vary: Origin');
            $allowed_origin = self::resolve_allowed_cors_origin(null);
            if ($allowed_origin !== '') {
                header('Access-Control-Allow-Origin: ' . $allowed_origin);
                header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
                header('Access-Control-Allow-Headers: Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id');
            }
        }
        // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- JSON response payload encoded via wp_json_encode
        echo wp_json_encode($payload, JSON_UNESCAPED_SLASHES);
        exit;
    }

    /**
     * Emit HTML consent/error page with strict anti-clickjacking headers.
     */
    private static function emit_html_and_exit(string $html, int $status): void {
        if (!headers_sent()) {
            status_header($status);
            header('Content-Type: text/html; charset=utf-8');
            header('Cache-Control: no-store');
            header('X-Frame-Options: DENY');
            header("Content-Security-Policy: frame-ancestors 'none'");
        }
        // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- All dynamic values pre-escaped inside render_*_html()
        echo $html;
        exit;
    }
}
