<?php
declare(strict_types=1);

namespace WebCareProScanner\Edge;

use WebCareProScanner\Cloudflare\CloudflareService;
use WebCareProScanner\Cloudflare\OwnedRulesetWriter;
use WebCareProScanner\System\SettingsManager;

if (!defined('ABSPATH')) {
    exit;
}

/** Local planning and explicit, read-only inventory. No rule writes or visitor requests. */
final class FreePlanAdvisor {
    private const array FAMILIES = [
        'cache' => [10, ['http_request_cache_settings']],
        'redirect' => [10, ['http_request_dynamic_redirect']],
        'compression' => [10, ['http_response_compression']],
        'configuration' => [10, ['http_config_settings']],
        'transform' => [10, ['http_request_transform', OwnedRulesetWriter::TRANSFORM, 'http_response_headers_transform']],
        'custom' => [5, [OwnedRulesetWriter::CUSTOM]],
        'rate' => [1, [OwnedRulesetWriter::RATE_LIMIT]],
    ];

    public static function supports(string $family): bool {
        return isset(self::FAMILIES[$family]);
    }

    /** The plan limits never represent a live zone inventory. */
    public static function preview(): array {
        $settings = SettingsManager::get_settings();
        $zone = (string) ($settings['cloudflare_zone_id'] ?? '');
        $limits = [];
        foreach (self::FAMILIES as $key => [$limit]) {
            $limits[$key] = ['limit' => $limit, 'reserved' => $key === 'custom' ? FreePlanOrchestrator::OWNER_RESERVED_SLOTS : 0];
        }
        $site = self::siteScope(home_url('/'), site_url('/'));
        return [
            'host' => $site['host'] ?? '',
            'can_check' => $site !== null && self::connected($zone),
            'families' => $limits,
            'recipes' => $site === null ? [] : self::recipes($site),
        ];
    }

    /** Refuse ambiguous paths and cross-host WordPress installations. */
    public static function siteScope(string $home, string $wordpress): ?array {
        $parts = [];
        foreach (['home' => $home, 'wordpress' => $wordpress] as $name => $url) {
            $parsed = wp_parse_url($url);
            $host = strtolower(rtrim((string) ($parsed['host'] ?? ''), '.'));
            $path = rtrim((string) ($parsed['path'] ?? ''), '/');
            if (!is_array($parsed) || !in_array($parsed['scheme'] ?? '', ['http', 'https'], true)
                || array_intersect(['user', 'pass', 'port', 'query', 'fragment'], array_keys($parsed))
                || !str_contains($host, '.') || filter_var($host, FILTER_VALIDATE_IP)
                || !filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)
                || (isset($parts['host']) && $parts['host'] !== $host)
                || strlen($path) > 128 || !preg_match('#^(?:/[a-zA-Z0-9_-]+)*$#D', $path)) {
                return null;
            }
            $parts['host'] = $host;
            $parts[$name] = $path;
        }
        $parts['https'] = str_starts_with($home, 'https://') && str_starts_with($wordpress, 'https://');
        return $parts;
    }

    /** Expressions are inert and are never passed to deployment. */
    private static function recipes(array $site): array {
        $scope = '(http.host eq "' . $site['host'] . '")';
        $wp = strtolower($site['wordpress']);
        $home = strtolower($site['home']);
        $path = 'lower(http.request.uri.path)';
        $private = [
            $path . ' in {"' . $wp . '/wp-admin" "' . $wp . '/wp-login.php" "' . $wp . '/wp-cron.php" "' . $wp . '/xmlrpc.php"}',
            'starts_with(' . $path . ', "' . $wp . '/wp-admin/")',
        ];
        foreach (['wp-json', 'cart', 'checkout', 'my-account', 'wc-api', 'edd-api'] as $route) {
            $start = $home . '/' . $route;
            $private[] = '(' . $path . ' eq "' . $start . '" or starts_with(' . $path . ', "' . $start . '/"))';
        }
        foreach (['wordpress_', 'wp-postpass_', 'comment_author_', 'wp_woocommerce_session_', 'woocommerce_items_in_cart', 'woocommerce_cart_hash', 'edd_items_in_cart', 'PHPSESSID'] as $cookie) {
            $private[] = 'http.cookie contains "' . $cookie . '"';
        }
        foreach (['rest_route=', 'wc-ajax=', 'wc-api=', 'add-to-cart=', 'preview=', 'download_file=', 'eddfile='] as $query) {
            $private[] = 'lower(http.request.uri.query) contains "' . $query . '"';
        }
        $private[] = 'any(http.request.headers["authorization"][*] ne "")';
        $recipes = [
            'cache' => ['expression' => $scope . ' and (' . implode(' or ', $private) . ')'],
            'compression' => ['expression' => $scope . ' and (ends_with(' . $path . ', ".css") or ends_with(' . $path . ', ".js") or ends_with(' . $path . ', ".svg"))'],
            'transform' => ['expression' => $scope],
            'configuration' => ['expression' => $scope],
            'custom' => ['expression' => $scope . ' and http.request.method eq "POST" and http.request.uri.path eq "'
                . $site['wordpress'] . '/wp-login.php" and cf.waf.credential_check.password_leaked'],
        ];
        if ($site['https']) {
            $recipes['redirect'] = [
                'expression' => $scope . ' and not ssl and http.request.method in {"GET" "HEAD"} and not starts_with(http.request.uri.path, "/.well-known/")',
                'target' => 'concat("https://' . $site['host'] . '", http.request.uri.path)',
            ];
        }
        return array_filter($recipes, static fn(array $recipe): bool =>
            strlen($recipe['expression']) <= FreePlanOrchestrator::MAX_WIREFILTER_BYTES);
    }

    private static function connected(string $zone): bool {
        return preg_match('/^[0-9a-f]{32}$/D', $zone) === 1 && FreePlanDeployment::allowed($zone);
    }

    /** Only site-configured credentials and fixed phase names can reach the provider. */
    public static function capacity(string $family): array {
        $zone = (string) (SettingsManager::get_settings()['cloudflare_zone_id'] ?? '');
        if (!self::supports($family) || !self::connected($zone)) {
            return self::unknown('permission_required');
        }
        $site = self::siteScope(home_url('/'), site_url('/'));
        if (!$site) {
            return self::unknown('site_scope');
        }
        $base = 'zones/' . $zone;
        $reason = null;
        $info = self::read($base, $reason);
        if ($reason !== null) {
            return self::unknown($reason);
        }
        $zoneName = is_string($info['name'] ?? null) ? strtolower(rtrim($info['name'], '.')) : '';
        if (!$info || ($info['id'] ?? '') !== $zone || $zoneName === '' || !str_contains($zoneName, '.')
            || !filter_var($zoneName, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)
            || ($info['status'] ?? '') !== 'active' || ($info['paused'] ?? null) !== false
            || !is_string($info['plan']['name'] ?? null)
            || !in_array(strtolower($info['plan']['name']), ['free', 'free website'], true)
            || ($site['host'] !== $zoneName && !str_ends_with($site['host'], '.' . $zoneName))) {
            return self::unknown('zone_unverified');
        }
        $shared = $zoneName !== $site['host'];
        [$limit, $phases] = self::FAMILIES[$family];
        $used = 0;
        foreach ($phases as $phase) {
            if (!self::connected($zone)) {
                return self::unknown('permission_required');
            }
            $set = self::read($base . '/rulesets/phases/' . $phase . '/entrypoint', $reason);
            if ($reason !== null) {
                return self::unknown($reason, $shared);
            }
            $rules = $set['rules'] ?? null;
            if (($set['phase'] ?? '') !== $phase || ($set['kind'] ?? '') !== 'zone'
                || !is_string($set['id'] ?? null) || $set['id'] === '' || !is_array($rules) || !array_is_list($rules)) {
                return self::unknown(is_array($set) && !array_key_exists('rules', $set) ? 'rules_omitted' : 'inventory_unavailable', $shared);
            }
            // Count disabled entries conservatively. Never infer spare slots from incomplete reads.
            $ids = [];
            foreach ($rules as $rule) {
                if (!is_array($rule) || !is_string($rule['id'] ?? null) || $rule['id'] === '' || isset($ids[$rule['id']])) {
                    return self::unknown('inventory_unavailable', $shared);
                }
                $ids[$rule['id']] = true;
            }
            $used += count($rules);
            unset($rules, $set, $ids);
        }
        $reserved = $family === 'custom' ? FreePlanOrchestrator::OWNER_RESERVED_SLOTS : 0;
        return [
            'success' => true, 'family' => $family, 'shared' => $shared,
            'checked_at' => time(), 'used' => $used,
            'available' => $family === 'rate' && $shared ? 0 : max(0, $limit - $reserved - $used),
        ];
    }

    private static function read(string $endpoint, ?string &$reason): ?array {
        $reason = null;
        try {
            $response = CloudflareService::request($endpoint, 'GET', null, null, 3);
            if (($response['success'] ?? false) !== true || ($response['http_code'] ?? 0) !== 200
                || !is_array($response['result'] ?? null)) {
                // Only expose fixed diagnostic codes. A missing ruleset never proves capacity.
                $reason = match ($response['http_code'] ?? 0) {
                    401, 403 => 'access_denied',
                    429 => 'rate_limited',
                    404 => str_ends_with($endpoint, '/entrypoint') && ($response['errors'][0]['code'] ?? null) === 10003
                        ? 'no_entrypoint' : 'resource_unavailable',
                    default => !empty($response['privacy_blocked']) ? 'permission_required' : 'read_failed',
                };
                return null;
            }
            return $response['result'];
        } catch (\Throwable) {
            $reason = 'read_failed';
            return null;
        }
    }

    private static function unknown(string $reason, ?bool $shared = null): array {
        return ['success' => false, 'reason' => $reason, 'shared' => $shared, 'used' => null, 'available' => null];
    }
}
