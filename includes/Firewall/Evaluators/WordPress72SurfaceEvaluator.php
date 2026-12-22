<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall\Evaluators;

use WebCareProScanner\Contracts\EvaluatorFailurePolicy;
use WebCareProScanner\Contracts\RequestContext;
use WebCareProScanner\Contracts\RouteClass;
use WebCareProScanner\Contracts\WafEvaluatorInterface;
use WebCareProScanner\Contracts\WafVerdict;
use WebCareProScanner\Firewall\Core\ClientIpResolver;
use WebCareProScanner\Firewall\VelocityLimiter;
use WebCareProScanner\System\SettingsManager;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * WordPress72SurfaceEvaluator
 *
 * Focused WordPress 7.2 "Vince" public surface evaluator:
 *  - Protects WordPress 7.2's new `/?random` and `/random/` random-content redirect endpoints
 *    against excessive random-content requests via the local velocity limiter.
 *  - Blocks guest author-enumeration pivots (`/?random&author=1`, `/random/?author_name=admin`)
 *    when user-enumeration defense is active.
 *  - Respects global `waf_mode === 'disabled'` and permits authenticated users & normal browsing.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final readonly class WordPress72SurfaceEvaluator implements WafEvaluatorInterface {

    public const int DEFAULT_RANDOM_LIMIT_PER_MIN = 15;

    #[\Override]
    public function get_module_id(): string {
        return 'wp72-surface-evaluator';
    }

    #[\Override]
    public function is_required(): bool {
        return false;
    }

    #[\Override]
    public function get_route_classes(): array {
        return [RouteClass::PublicGet];
    }

    #[\Override]
    public function get_required_capabilities(): array {
        return [];
    }

    #[\Override]
    public function get_failure_policy(): EvaluatorFailurePolicy {
        return EvaluatorFailurePolicy::DegradedLog;
    }

    #[\Override]
    public function compile_preload_ast(): array {
        return [
            'id'        => 'WAF-WP72-SURFACE',
            'category'  => 'WP 7.2 Surface Defense',
            'evaluator' => self::class,
        ];
    }

    #[\Override]
    public function evaluate_runtime_request(RequestContext $ctx): ?WafVerdict {
        $settings = class_exists(SettingsManager::class) ? SettingsManager::get_settings() : [];
        if (
            (array_key_exists('waf_enabled', $settings) && empty($settings['waf_enabled']))
            || strtolower(trim((string) ($settings['waf_mode'] ?? 'enabled'))) === 'disabled'
        ) {
            return null;
        }

        if (!self::isRandomRedirectRequest($ctx)) {
            return null;
        }

        if (function_exists('is_user_logged_in') && is_user_logged_in()) {
            return null;
        }

        // 1. Block guest author enumeration pivoted through WP 7.2 random-content endpoint
        $block_enum = array_key_exists('block_user_enumeration', $settings)
            ? !empty($settings['block_user_enumeration'])
            : true;
        if (
            $block_enum
            && (isset($ctx->queryParams['author']) || (isset($ctx->queryParams['author_name']) && $ctx->queryParams['author_name'] !== ''))
        ) {
            return WafVerdict::block(
                'WAF-WP72-RANDOM-AUTHOR-ENUM',
                __('Author enumeration via WordPress 7.2 random content endpoint is blocked.', 'webcare-pro-security'),
                [
                    'category'    => 'WP 7.2 Surface Defense',
                    'status_code' => 403,
                ],
                85
            );
        }

        // 2. Rate-limit guest `/?random` / `/random/` cache-bypassing DB floods (zero MySQL writes)
        if (ClientIpResolver::is_shared_proxy_peer($ctx->ip)) {
            return null;
        }
        $limit = function_exists('apply_filters')
            ? max(3, (int) apply_filters('webcareproscan_wp72_random_rate_limit', self::DEFAULT_RANDOM_LIMIT_PER_MIN, $ctx))
            : self::DEFAULT_RANDOM_LIMIT_PER_MIN;

        $win = VelocityLimiter::checkWindow('wp72_random', $ctx->ip, $limit, 60);
        if (!$win['allowed']) {
            return WafVerdict::block(
                'WAF-WP72-RANDOM-CACHE-BUST-FLOOD',
                __('Rate limit exceeded on WordPress 7.2 random content redirect endpoint.', 'webcare-pro-security'),
                [
                    'category'    => 'WP 7.2 Surface Defense',
                    'status_code' => 429,
                    'count'       => $win['count'],
                    'limit'       => $limit,
                    'retry_after' => $win['retry_after'],
                ],
                70
            );
        }

        return null;
    }

    /**
     * Identify WordPress 7.2 `/?random` or `/random/` content redirect requests.
     */
    public static function isRandomRedirectRequest(RequestContext $ctx): bool {
        // WordPress only selects random content on GET and HEAD, never on form submissions.
        if (!in_array($ctx->method, ['GET', 'HEAD'], true)) {
            return false;
        }
        if (array_key_exists('random', $ctx->queryParams)) {
            return true;
        }
        $rawQuery = (string) (wp_parse_url($ctx->uri, PHP_URL_QUERY) ?? $ctx->query);
        if ($rawQuery !== '' && preg_match('/(?:^|&)random(?:=|&|$)/i', $rawQuery) === 1) {
            return true;
        }
        return rtrim($ctx->cleanUri, '/') === '/random';
    }
}
