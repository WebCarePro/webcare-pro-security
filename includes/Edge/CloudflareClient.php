<?php
declare(strict_types=1);

namespace WebCareProScanner\Edge;

use WebCareProScanner\Cloudflare\CloudflareService;
use WebCareProScanner\Kernel\PrivacyGateway;
use WebCareProScanner\System\SettingsManager;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * CloudflareClient
 *
 * Clean-slate PrivacyGateway-routed Cloudflare v4 REST client enforcing Strict Local Mode
 * channel consent (`cloudflare_edge`), HTTPS-only transport, `redirection => 0`, and
 * Account Custom IP List / Transform Ruleset operations for the Cloudflare Free Plan.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class CloudflareClient {

    public const string API_BASE                 = 'https://api.cloudflare.com/client/v4';

    /**
     * Send an authenticated request to Cloudflare v4 API through PrivacyGateway.
     *
     * @param string                    $endpoint
     * @param string                    $method
     * @param array<string, mixed>|null $body
     * @param string|null               $overrideToken
     * @return array<string, mixed>
     */
    public static function request(
        string $endpoint,
        string $method = 'GET',
        ?array $body = null,
        ?string $overrideToken = null
    ): array {
        if (is_callable(CloudflareService::$mock_request_handler)) {
            $mocked = (CloudflareService::$mock_request_handler)($endpoint, $method, $body, $overrideToken);
            if (is_array($mocked)) {
                return $mocked;
            }
        }

        $settings = class_exists(SettingsManager::class) ? SettingsManager::get_settings() : [];
        $token    = ($overrideToken !== null && trim($overrideToken) !== '')
            ? trim($overrideToken)
            : trim((string) ($settings['cloudflare_api_token'] ?? ''));

        if ($token === '') {
            return [
                'success' => false,
                'errors'  => [['message' => __('Cloudflare API Token is missing.', 'webcare-pro-security')]],
            ];
        }

        $url        = self::API_BASE . '/' . ltrim($endpoint, '/');
        $httpMethod = strtoupper($method);
        $args       = [
            'method'      => $httpMethod,
            'timeout'     => 15,
            'redirection' => 0,
            'sslverify'   => true,
            'headers'     => [
                'Authorization' => 'Bearer ' . $token,
                'Content-Type'  => 'application/json',
                'User-Agent'    => 'WebCare-Pro-Security/' . (defined('WEBCAREPROSCAN_VERSION') ? WEBCAREPROSCAN_VERSION : '0.0.1'),
            ],
        ];

        if ($body !== null && in_array($httpMethod, ['POST', 'PUT', 'PATCH', 'DELETE'], true)) {
            $args['body'] = (string) wp_json_encode($body);
        }

        $response = PrivacyGateway::httpRequest(PrivacyGateway::CHANNEL_CLOUDFLARE_EDGE, $url, $args);
        if (is_wp_error($response)) {
            $errCode = $response->get_error_code();
            $errMsg  = $response->get_error_message();
            return [
                'success'         => false,
                'status'          => 0,
                'privacy_blocked' => ($errCode === 'webcare_privacy_blocked'),
                'error'           => $errMsg,
                'message'         => $errMsg,
                'errors'          => [['message' => $errMsg]],
            ];
        }

        $code    = (int) wp_remote_retrieve_response_code($response);
        $rawBody = (string) wp_remote_retrieve_body($response);
        if ($rawBody === '' || !json_validate($rawBody)) {
            return [
                'success'   => false,
                'http_code' => $code,
                'errors'    => [[
                    'message' => sprintf(
                        /* translators: %d: HTTP status code returned by Cloudflare API */
                        __('Invalid response from Cloudflare API (HTTP %d).', 'webcare-pro-security'),
                        $code
                    ),
                ]],
            ];
        }

        $decoded = json_decode($rawBody, true);
        if (!is_array($decoded)) {
            return [
                'success'   => false,
                'http_code' => $code,
                'errors'    => [[
                    'message' => sprintf(
                        /* translators: %d: HTTP status code returned by Cloudflare API */
                        __('Unparseable response from Cloudflare API (HTTP %d).', 'webcare-pro-security'),
                        $code
                    ),
                ]],
            ];
        }

        $decoded['http_code'] = $code;
        return $decoded;
    }

    /**
     * Verify credentials and zone access.
     *
     * @return array<string, mixed>
     */
    public static function verifyZone(?string $zoneId = null, ?string $token = null): array {
        return CloudflareService::verify_zone($zoneId, $token);
    }

    /**
     * Resolve Cloudflare Account ID from settings or Zone metadata (required for Free Account IP Lists).
     */
    public static function resolveAccountId(string $zoneId, ?string $token = null): string {
        $settings = class_exists(SettingsManager::class) ? SettingsManager::get_settings() : [];
        $stored   = trim((string) ($settings['cloudflare_account_id'] ?? ''));
        if ($stored !== '' && preg_match('/\A[a-f0-9]{32}\z/i', $stored) === 1) {
            return $stored;
        }
        if ($zoneId === '') {
            return '';
        }

        $res = self::request('zones/' . rawurlencode($zoneId), 'GET', null, $token);
        if (!empty($res['success']) && is_array($res['result'] ?? null)) {
            $acctId = trim((string) ($res['result']['account']['id'] ?? ''));
            if ($acctId !== '' && preg_match('/\A[a-f0-9]{32}\z/i', $acctId) === 1) {
                return $acctId;
            }
        }
        return '';
    }

    /**
     * Ensure the Cloudflare Free Account Custom IP List (`$webcare_blocklist`) exists (up to 10,000 items free).
     *
     * @return array{success: bool, list_id: string, name: string, num_items: int, message?: string}
     */
    public static function ensureAccountIpList(
        string $accountId,
        string $listName = 'webcare_blocklist',
        ?string $token = null
    ): array {
        $cleanName = (string) preg_replace('/[^a-z0-9_]/', '_', strtolower(trim($listName)));
        if ($accountId === '' || $cleanName === '') {
            return [
                'success'   => false,
                'list_id'   => '',
                'name'      => $cleanName,
                'num_items' => 0,
                'message'   => __('Cloudflare Account ID or IP list name is missing.', 'webcare-pro-security'),
            ];
        }

        $lists = self::request('accounts/' . rawurlencode($accountId) . '/rules/lists', 'GET', null, $token);
        if (!empty($lists['success']) && is_array($lists['result'] ?? null)) {
            foreach ($lists['result'] as $list) {
                if (is_array($list) && strtolower((string) ($list['name'] ?? '')) === $cleanName) {
                    return [
                        'success'   => true,
                        'list_id'   => (string) ($list['id'] ?? ''),
                        'name'      => $cleanName,
                        'num_items' => (int) ($list['num_items'] ?? 0),
                    ];
                }
            }
        } elseif (!empty($lists['privacy_blocked'])) {
            return [
                'success'   => false,
                'list_id'   => '',
                'name'      => $cleanName,
                'num_items' => 0,
                'message'   => (string) ($lists['message'] ?? ''),
            ];
        }

        $created = self::request(
            'accounts/' . rawurlencode($accountId) . '/rules/lists',
            'POST',
            [
                'name'        => $cleanName,
                'kind'        => 'ip',
                'description' => 'WebCare Pro Security automated edge IP blocklist',
            ],
            $token
        );

        if (!empty($created['success']) && is_array($created['result'] ?? null)) {
            return [
                'success'   => true,
                'list_id'   => (string) ($created['result']['id'] ?? ''),
                'name'      => $cleanName,
                'num_items' => (int) ($created['result']['num_items'] ?? 0),
            ];
        }

        return [
            'success'   => false,
            'list_id'   => '',
            'name'      => $cleanName,
            'num_items' => 0,
            'message'   => (string) ($created['errors'][0]['message'] ?? __('Failed to provision Cloudflare Account IP List.', 'webcare-pro-security')),
        ];
    }

    /**
     * Batch-append IP items into the Cloudflare Account IP List (1 API call per batch).
     *
     * @param list<array{ip: string, comment: string}> $items
     * @return array<string, mixed>
     */
    public static function pushIpBatchToAccountList(
        string $accountId,
        string $listId,
        array $items,
        ?string $token = null
    ): array {
        if ($accountId === '' || $listId === '' || empty($items)) {
            return ['success' => false, 'message' => __('Missing Account IP List batch payload.', 'webcare-pro-security')];
        }

        return self::request(
            'accounts/' . rawurlencode($accountId) . '/rules/lists/' . rawurlencode($listId) . '/items',
            'POST',
            $items,
            $token
        );
    }

    /**
     * Batch-delete item IDs from the Cloudflare Account IP List.
     *
     * @param list<string> $itemIds
     * @return array<string, mixed>
     */
    public static function deleteIpItemsFromAccountList(
        string $accountId,
        string $listId,
        array $itemIds,
        ?string $token = null
    ): array {
        if ($accountId === '' || $listId === '' || empty($itemIds)) {
            return ['success' => false, 'message' => __('Missing Account IP List item IDs.', 'webcare-pro-security')];
        }

        $payload = [
            'items' => array_map(static fn(string $id): array => ['id' => $id], array_values($itemIds)),
        ];

        return self::request(
            'accounts/' . rawurlencode($accountId) . '/rules/lists/' . rawurlencode($listId) . '/items',
            'DELETE',
            $payload,
            $token
        );
    }

    /** Restrict custom and transform rules to the current site's canonical hostname. */
    public static function siteHostExpression(): string {
        $host = wp_parse_url(home_url('/'), PHP_URL_HOST);
        if (!is_string($host)) {
            return 'false';
        }
        $host = strtolower(rtrim($host, '.'));
        if (!str_contains($host, '.') || !filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)) {
            return 'false';
        }
        return 'http.host eq "' . $host . '"';
    }
}
