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
        $global = class_exists('\\WebCareProScanner\\System\\SettingsManager')
            ? \WebCareProScanner\System\SettingsManager::get_settings()
            : [];
        if (
            (array_key_exists('waf_enabled', $global) && empty($global['waf_enabled']))
            || strtolower(trim((string) ($global['waf_mode'] ?? 'enabled'))) === 'disabled'
        ) {
            return null;
        }
        $ability_path = self::extract_abilities_path($ctx);
        if ($ability_path === null) {
            return null;
        }

        $ability_name = self::extract_ability_name($ability_path);
        $ability_low  = strtolower($ability_name);
        $method       = strtoupper($ctx->method);
        $is_mutating  = in_array($method, ['POST', 'PUT', 'PATCH', 'DELETE'], true);
        $is_run_call  = str_ends_with(rtrim($ability_path, '/'), '/run');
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
        if ($ability_low !== '' && in_array($ability_low, $denied_list, true)) {
            return WafVerdict::block(
                'WAF-WP-ABILITIES-DENIED',
                __('Invocation of this WordPress Ability is blocked by security policy.', 'webcare-pro-security'),
                [
                    'category'     => 'WP 7.2 Abilities API Defense',
                    'ability'      => $ability_name,
                    'method'       => $method,
                    'status_code'  => 403,
                ],
                85
            );
        }

        // 2. Block unauthenticated write/execute ability requests by default
        $allow_public = array_map('strtolower', array_map('strval', (array) ($policy['allow_public'] ?? [])));
        if ($is_mutating && !$is_logged_in && !in_array($ability_low, $allow_public, true)) {
            return WafVerdict::block(
                'WAF-WP-ABILITIES-UNAUTH-EXEC',
                __('Unauthenticated execution of WordPress Abilities is blocked by default.', 'webcare-pro-security'),
                [
                    'category'    => 'WP 7.2 Abilities API Defense',
                    'ability'     => $ability_name ?: $ability_path,
                    'method'      => $method,
                    'status_code' => 403,
                ],
                90
            );
        }

        // 2b. WordPress 7.2 core/users-query user-enumeration lockdown (GET or POST /run)
        $block_user_enum = true;
        if (array_key_exists('waf_block_rest_user_enum', $global)) {
            $block_user_enum = !empty($global['waf_block_rest_user_enum']);
        }
        if (array_key_exists('block_user_enumeration', $global)) {
            $block_user_enum = $block_user_enum && !empty($global['block_user_enumeration']);
        }
        if (
            $ability_low === 'core/users-query'
            && $block_user_enum
            && !in_array('core/users-query', $allow_public, true)
        ) {
            $can_list_users = $is_logged_in
                && function_exists('current_user_can')
                && (current_user_can('edit_posts') || current_user_can('list_users') || current_user_can('manage_options'));
            if (!$can_list_users) {
                return WafVerdict::block(
                    'WAF-WP-ABILITIES-USER-ENUM',
                    __('Unauthenticated or unprivileged user enumeration via WordPress 7.2 core/users-query ability is blocked.', 'webcare-pro-security'),
                    [
                        'category'    => 'WP 7.2 Abilities API Defense',
                        'ability'     => $ability_name,
                        'method'      => $method,
                        'status_code' => 403,
                    ],
                    88
                );
            }
        }

        // 2c. WordPress 7.2 core/settings-get defense-in-depth administrator boundary
        if ($ability_low === 'core/settings-get' && !in_array('core/settings-get', $allow_public, true)) {
            $is_admin = $is_logged_in && function_exists('current_user_can') && current_user_can('manage_options');
            if (!$is_admin) {
                return WafVerdict::block(
                    'WAF-WP-ABILITIES-SETTINGS-FORBIDDEN',
                    __('Access to WordPress 7.2 core/settings-get ability requires administrator privileges.', 'webcare-pro-security'),
                    [
                        'category'    => 'WP 7.2 Abilities API Defense',
                        'ability'     => $ability_name,
                        'method'      => $method,
                        'status_code' => 403,
                    ],
                    92
                );
            }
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

        // 4. Prompt-injection & tool-poisoning inspection on ability input payloads (POST/PUT/PATCH/DELETE and WP 7.2 GET /run)
        if (($is_mutating || $is_run_call) && class_exists(PromptInjectionGuard::class)) {
            $payload_text = self::extract_inspectable_payload($ctx);
            if ($payload_text !== '') {
                $analysis = PromptInjectionGuard::inspect_prompt($payload_text, 'wp_abilities_api');
                if (empty($analysis['is_safe']) && (int) ($analysis['risk_score'] ?? 0) >= 60) {
                    return WafVerdict::block(
                        'WAF-WP-ABILITIES-PROMPT-INJECTION',
                        __('Prompt injection or tool-poisoning payload blocked on WordPress Abilities API.', 'webcare-pro-security'),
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
     * Register WordPress 7.2 runtime hooks protecting `register_setting()` secret exposure
     * and direct PHP / AI-Client `core/users-query` & `core/settings-get` permission checks.
     */
    public static function registerRuntimeHooks(): void {
        if (!function_exists('add_filter')) {
            return;
        }
        add_filter('register_setting_args', [self::class, 'filterRegisterSettingArgs'], 20, 4);
        add_filter('wp_ability_permission_result', [self::class, 'filterAbilityPermissionResult'], 20, 3);
    }

    /**
     * Identify setting/option names likely to hold credentials, API keys, or secrets.
     */
    public static function isSecretSettingName(string $optionName): bool {
        return preg_match(
            '/(?:secret|api[_-]?key|private[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|password|passwd|client[_-]?secret|webhook[_-]?secret|signing[_-]?key)/i',
            trim($optionName)
        ) === 1;
    }

    /**
     * Prevent third-party plugins from accidentally exposing secret/API-key settings to
     * WordPress 7.2's `core/settings-get` ability via `show_in_abilities => true`.
     *
     * Note: WordPress Core invokes `apply_filters('register_setting_args', $args, ...)` BEFORE
     * `wp_parse_args()`, so third-party plugins calling legacy 3-arg `register_setting($group, $name, 'callback')`
     * pass a string/callable `$args`. Parameters must accept `mixed` to avoid PHP 8.3+ TypeErrors.
     *
     * @param mixed $args
     * @param mixed $defaults
     * @param mixed $optionGroup
     * @param mixed $optionName
     * @return mixed
     */
    public static function filterRegisterSettingArgs(mixed $args, mixed $defaults = [], mixed $optionGroup = '', mixed $optionName = ''): mixed {
        if (!is_string($optionName) || $optionName === '' || !self::isSecretSettingName($optionName)) {
            return $args;
        }

        if (is_callable($args)) {
            return $args;
        }

        if (!is_array($args)) {
            if (is_string($args) && stripos($args, 'show_in_abilities') !== false) {
                if (function_exists('wp_parse_args')) {
                    $args = wp_parse_args($args, is_array($defaults) ? $defaults : []);
                } else {
                    $parsed = [];
                    parse_str($args, $parsed);
                    $args = array_merge(is_array($defaults) ? $defaults : [], $parsed);
                }
            } else {
                return $args;
            }
        }

        if (empty($args['show_in_abilities'])) {
            return $args;
        }

        $groupStr = is_string($optionGroup) ? $optionGroup : '';
        $allowed  = function_exists('apply_filters')
            ? (bool) apply_filters('webcareproscan_allow_secret_in_abilities', false, $optionName, $groupStr)
            : false;

        if (!$allowed) {
            $args['show_in_abilities'] = false;
        }

        return $args;
    }

    /**
     * Defense-in-depth enforcement on WordPress 7.2 `wp_ability_permission_result` covering
     * both REST and internal `WP_AI_Client_Ability_Function_Resolver` PHP calls.
     */
    public static function filterAbilityPermissionResult(mixed $result, mixed $ability, mixed $input = null): mixed {
        if ($result === false || is_wp_error($result)) {
            return $result;
        }

        $settings = class_exists('\\WebCareProScanner\\System\\SettingsManager')
            ? \WebCareProScanner\System\SettingsManager::get_settings()
            : [];
        if (
            (array_key_exists('waf_enabled', $settings) && empty($settings['waf_enabled']))
            || strtolower(trim((string) ($settings['waf_mode'] ?? 'enabled'))) === 'disabled'
        ) {
            return $result;
        }

        $name = '';
        if (is_string($ability)) {
            $name = strtolower(trim($ability));
        } elseif (is_object($ability) && method_exists($ability, 'get_name')) {
            $name = strtolower(trim((string) $ability->get_name()));
        }

        if ($name === 'core/users-query') {
            $block_enum = array_key_exists('block_user_enumeration', $settings)
                ? !empty($settings['block_user_enumeration'])
                : true;
            $can_list   = function_exists('is_user_logged_in') && is_user_logged_in()
                && function_exists('current_user_can')
                && (current_user_can('edit_posts') || current_user_can('list_users') || current_user_can('manage_options'));
            if ($block_enum && !$can_list) {
                return false;
            }
        }

        if ($name === 'core/settings-get') {
            $is_admin = function_exists('is_user_logged_in') && is_user_logged_in()
                && function_exists('current_user_can') && current_user_can('manage_options');
            if (!$is_admin) {
                return false;
            }
        }

        return $result;
    }

    /**
     * Audit registered WordPress settings for secret-like keys exposed to WordPress 7.2 Abilities.
     *
     * @return list<array{option: string, group: string}>
     */
    public static function auditExposedSecretSettings(): array {
        if (!function_exists('get_registered_settings')) {
            return [];
        }
        $exposed = [];
        foreach (get_registered_settings() as $optionName => $cfg) {
            if (!is_string($optionName) || !is_array($cfg)) {
                continue;
            }
            if (!empty($cfg['show_in_abilities']) && self::isSecretSettingName($optionName)) {
                $exposed[] = [
                    'option' => $optionName,
                    'group'  => (string) ($cfg['group'] ?? ''),
                ];
            }
        }
        return $exposed;
    }

    /**
     * Extract bounded inspectable input text from JSON / form / query / merged request parameters.
     */
    private static function extract_inspectable_payload(RequestContext $ctx): string {
        $bag = !empty($ctx->jsonParams)
            ? $ctx->jsonParams
            : (!empty($ctx->formParams) ? $ctx->formParams : (!empty($ctx->queryParams) ? $ctx->queryParams : $ctx->params));

        if (!empty($bag)) {
            $encoded = wp_json_encode($bag, JSON_UNESCAPED_SLASHES);
            return is_string($encoded) ? substr($encoded, 0, 65536) : '';
        }
        return '';
    }
}
