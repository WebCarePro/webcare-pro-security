<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall\NextGen;

use WebCareProScanner\Contracts\EvaluatorFailurePolicy;
use WebCareProScanner\Contracts\RequestContext;
use WebCareProScanner\Contracts\RouteClass;
use WebCareProScanner\Contracts\WafEvaluatorInterface;
use WebCareProScanner\Contracts\WafVerdict;
use WebCareProScanner\Firewall\Core\FastLocalStore;
use WebCareProScanner\Security\PromptInjectionGuard;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * AbilitiesApiShield
 *
 * WordPress 7.0 Abilities API (`/wp-json/wp-abilities/v1/*`) & AI-Agent Defense Evaluator.
 * Protects registered WordPress 7.0 Abilities against:
 *   - Unauthenticated write/execute ability invocations
 *   - Explicit per-ability deny policies
 *   - Automated AI-agent ability burst floods (via zero-DB FastLocalStore)
 *   - Prompt-injection & tool-poisoning payloads embedded in ability arguments
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final readonly class AbilitiesApiShield implements WafEvaluatorInterface {

    private const int GUEST_BURST_LIMIT_PER_MIN = 30;
    private const int AUTH_BURST_LIMIT_PER_MIN  = 120;

    #[\Override]
    public function get_module_id(): string {
        return 'wp-abilities-api-shield';
    }

    #[\Override]
    public function is_required(): bool {
        return false;
    }

    #[\Override]
    public function get_route_classes(): array {
        return [RouteClass::RestApi];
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
            'id'        => 'WAF-WP-ABILITIES-SHIELD',
            'category'  => 'AI & Abilities API Defense',
            'evaluator' => self::class,
        ];
    }

    #[\Override]
    public function evaluate_runtime_request(RequestContext $ctx): ?WafVerdict {
        if (class_exists('\\WebCareProScanner\\System\\SettingsManager')) {
            $global = \WebCareProScanner\System\SettingsManager::get_settings();
            if (
                (array_key_exists('waf_enabled', $global) && empty($global['waf_enabled']))
                || strtolower(trim((string) ($global['waf_mode'] ?? 'enabled'))) === 'disabled'
            ) {
                return null;
            }
        }
        $ability_path = self::extract_abilities_path($ctx);
        if ($ability_path === null) {
            return null;
        }

        $ability_name = self::extract_ability_name($ability_path);
        $method       = strtoupper($ctx->method);
        $is_mutating  = in_array($method, ['POST', 'PUT', 'PATCH', 'DELETE'], true);
        $is_logged_in = function_exists('is_user_logged_in') && is_user_logged_in();

        $policy = [
            'allow_public' => [],
            'deny'         => [],
        ];
        if (function_exists('apply_filters')) {
            $filtered = apply_filters('webcareproscan_abilities_policy', $policy, $ability_name, $ctx);
            if (is_array($filtered)) {
                $policy = array_merge($policy, $filtered);
            }
        }

        // 1. Explicit per-ability deny list
        $denied_list = array_map('strtolower', array_map('strval', (array) ($policy['deny'] ?? [])));
        if ($ability_name !== '' && in_array(strtolower($ability_name), $denied_list, true)) {
            return WafVerdict::block(
                'WAF-WP-ABILITIES-DENIED',
                __('Invocation of this WordPress Ability is blocked by security policy.', 'webcare-pro-security'),
                [
                    'category'     => 'WP 7.0 Abilities API Defense',
                    'ability'      => $ability_name,
                    'method'       => $method,
                    'status_code'  => 403,
                ],
                85
            );
        }

        // 2. Block unauthenticated write/execute ability requests by default
        $allow_public = array_map('strtolower', array_map('strval', (array) ($policy['allow_public'] ?? [])));
        if ($is_mutating && !$is_logged_in && !in_array(strtolower($ability_name), $allow_public, true)) {
            return WafVerdict::block(
                'WAF-WP-ABILITIES-UNAUTH-EXEC',
                __('Unauthenticated execution of WordPress 7.0 Abilities is blocked by default.', 'webcare-pro-security'),
                [
                    'category'    => 'WP 7.0 Abilities API Defense',
                    'ability'     => $ability_name ?: $ability_path,
                    'method'      => $method,
                    'status_code' => 403,
                ],
                90
            );
        }

        // 3. Zero-DB AI-agent burst rate limit via FastLocalStore
        $default_limit = $is_logged_in ? self::AUTH_BURST_LIMIT_PER_MIN : self::GUEST_BURST_LIMIT_PER_MIN;
        $limit         = function_exists('apply_filters')
            ? max(5, (int) apply_filters('webcareproscan_abilities_rate_limit', $default_limit, $ability_name, $is_logged_in, $ctx))
            : $default_limit;

        $burst = FastLocalStore::increment('abilities_burst', $ctx->ip . '|' . ($ability_name ?: 'list'), 60, 1);
        if ((int) $burst['count'] > $limit) {
            return WafVerdict::block(
                'WAF-WP-ABILITIES-BURST',
                __('WordPress 7.0 Abilities API burst rate limit exceeded.', 'webcare-pro-security'),
                [
                    'category'    => 'WP 7.0 Abilities API Defense',
                    'ability'     => $ability_name ?: 'list',
                    'count'       => $burst['count'],
                    'limit'       => $limit,
                    'status_code' => 429,
                ],
                75
            );
        }

        // 4. Prompt-injection & tool-poisoning inspection on ability input payloads
        if ($is_mutating && class_exists(PromptInjectionGuard::class)) {
            $payload_text = self::extract_inspectable_payload($ctx);
            if ($payload_text !== '') {
                $analysis = PromptInjectionGuard::inspect_prompt($payload_text, 'wp_abilities_api');
                if (empty($analysis['is_safe']) && (int) ($analysis['risk_score'] ?? 0) >= 60) {
                    return WafVerdict::block(
                        'WAF-WP-ABILITIES-PROMPT-INJECTION',
                        __('Prompt injection or tool-poisoning payload blocked on WordPress 7.0 Abilities API.', 'webcare-pro-security'),
                        [
                            'category'    => 'AI Threat Defense',
                            'ability'     => $ability_name ?: $ability_path,
                            'score'       => (int) ($analysis['risk_score'] ?? 0),
                            'matches'     => $analysis['findings'] ?? [],
                            'status_code' => 403,
                        ],
                        95
                    );
                }
            }
        }

        return null;
    }

    /**
     * Extract normalized `/wp-abilities/v1/...` path if this request targets the WP 7.0 Abilities API.
     */
    public static function extract_abilities_path(RequestContext $ctx): ?string {
        $uri_lower = strtolower($ctx->uri);

        if (preg_match('#/wp-json(/wp-abilities/v\d+/[^\s?]*)#i', $ctx->uri, $m)) {
            return strtolower($m[1]);
        }

        if (str_contains($uri_lower, 'rest_route=')) {
            $rest_route = (string) ($ctx->queryParams['rest_route'] ?? '');
            if ($rest_route === '' && preg_match('/[?&]rest_route=([^&]+)/i', $ctx->uri, $qm)) {
                $rest_route = rawurldecode($qm[1]);
            }
            if ($rest_route !== '' && preg_match('#^/?wp-abilities/v\d+/#i', $rest_route)) {
                return '/' . ltrim(strtolower($rest_route), '/');
            }
        }

        return null;
    }

    /**
     * Extract ability identifier from `/wp-abilities/v1/abilities/<namespace>/<name>/run`.
     */
    private static function extract_ability_name(string $ability_path): string {
        if (preg_match('#^/wp-abilities/v\d+/abilities/([a-z0-9._\-]+/[a-z0-9._\-]+)#i', $ability_path, $m)) {
            return $m[1];
        }
        return '';
    }

    /**
     * Extract bounded inspectable input text from JSON / form / merged request parameters.
     */
    private static function extract_inspectable_payload(RequestContext $ctx): string {
        $bag = !empty($ctx->jsonParams)
            ? $ctx->jsonParams
            : (!empty($ctx->formParams) ? $ctx->formParams : $ctx->params);

        if (!empty($bag)) {
            $encoded = json_encode($bag, JSON_UNESCAPED_SLASHES);
            return is_string($encoded) ? substr($encoded, 0, 65536) : '';
        }
        return '';
    }
}
