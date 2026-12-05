<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall\Core;

if (!defined('ABSPATH')) {
    exit;
}

use WebCareProScanner\Contracts\EvaluatorFailurePolicy;
use WebCareProScanner\Contracts\RequestContext;
use WebCareProScanner\Contracts\RouteClass;
use WebCareProScanner\Contracts\WafAction;
use WebCareProScanner\Contracts\WafEvaluatorInterface;
use WebCareProScanner\Contracts\WafVerdict;
use WebCareProScanner\Firewall\AdaptiveRateLimiter;
use WebCareProScanner\Firewall\BotReconDefense;
use WebCareProScanner\Firewall\FirewallEngine;
use WebCareProScanner\Firewall\CustomRules\ModularFirewallSynthesizer;
use WebCareProScanner\Firewall\RescueAssistantManager;
use WebCareProScanner\Firewall\ThreatIntelNetwork;
use WebCareProScanner\Firewall\ThreatIntelService;
use WebCareProScanner\Firewall\VirtualPatchManager;
use WebCareProScanner\Security\EmergencyContainmentManager;
use WebCareProScanner\SupplyChain\UpdateGatekeeperEngine;
use WebCareProScanner\System\SettingsManager;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * AlwaysOnCoreGuard
 *
 * Mandatory Always-On Perimeter Firewall Evaluator.
 * Encapsulates fail-safe checks, environment pre-flight, deduplicated IP blocklist/allowlist,
 * custom modular firewall rules, emergency containment/upgrade lock, protocol & buffer armor,
 * 404 lockouts, Threat Intel IP reputation, and verified virtual patches.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class AlwaysOnCoreGuard implements WafEvaluatorInterface {

    public function get_module_id(): string {
        return 'always-on-core-guard';
    }

    public function is_required(): bool {
        return true;
    }

    public function get_route_classes(): array {
        return RouteClass::cases();
    }

    public function get_required_capabilities(): array {
        return [];
    }

    public function get_failure_policy(): EvaluatorFailurePolicy {
        return EvaluatorFailurePolicy::FailClosedRoute;
    }

    public function compile_preload_ast(): array {
        return [
            'id'        => 'WAF-ALWAYS-ON-CORE-GUARD',
            'category'  => 'Core Perimeter Defense',
            'evaluator' => self::class,
        ];
    }

    public function evaluate_runtime_request(RequestContext $ctx): ?WafVerdict {
        // 1. Fail-Safe & Environment Pre-Check
        if ((defined('WEBCAREPROSCAN_DISABLE_WAF') && WEBCAREPROSCAN_DISABLE_WAF)
            || (defined('WEBCAREPROSCAN_DISABLE_FIREWALL') && WEBCAREPROSCAN_DISABLE_FIREWALL)
            || (defined('WEBCARE_CAF_DISABLE_PRELOAD') && WEBCARE_CAF_DISABLE_PRELOAD)
        ) {
            return WafVerdict::bypass('WAF-BYPASS-CONST', 'Firewall bypassed via disable constant.');
        }

        // CAF Killswitch check
        $upload_dir = function_exists('wp_upload_dir') ? wp_upload_dir() : [];
        if (!empty($upload_dir['basedir'])) {
            $uploads_base = rtrim($upload_dir['basedir'], '/\\');
            if (file_exists($uploads_base . '/webcare-pro-security/.killswitch') || file_exists($uploads_base . '/webcare-vault/.killswitch')) {
                return WafVerdict::bypass('WAF-BYPASS-KILLSWITCH', 'Firewall paused via emergency killswitch file.');
            }
        }

        // Skip CLI execution (unless running in synthetic test runner)
        if (php_sapi_name() === 'cli' || (defined('WP_CLI') && WP_CLI)) {
            if (!\WebCareProScanner\Firewall\DeclarativePatchVerifier::is_test_context()) {
                return WafVerdict::bypass('WAF-BYPASS-CLI', 'CLI execution exempted.');
            }
        }

        // Internal DOING_CRON pre-check: skip unless this is an external HTTP trigger to wp-cron.php
        if (defined('DOING_CRON') && DOING_CRON) {
            $clean_cron_check = strtolower(wp_parse_url($ctx->uri, PHP_URL_PATH) ?: $ctx->uri);
            if (!str_contains($clean_cron_check, 'wp-cron.php')) {
                return WafVerdict::bypass('WAF-BYPASS-CRON', 'Internal WordPress Cron execution exempted.');
            }
        }

        $settings = SettingsManager::get_settings();
        if (empty($settings['waf_enabled']) || ($settings['waf_mode'] ?? 'enabled') === 'disabled') {
            return WafVerdict::bypass('WAF-BYPASS-DISABLED', 'Firewall disabled by configuration.');
        }

        $client_ip = $ctx->ip;
        $request_uri = $ctx->uri;
        $method = $ctx->method;

        // 2. Single Deduplicated IP Blocklist + Allowlist Check
        // Tiered Context-Aware IP Whitelist Check:
        // Exempts AlwaysOnCoreGuard custom IP blocklist / virtual patch operational checks, while returning
        // non-terminal Allow so mandatory downstream evaluators and Rescue Boundaries still participate.
        $whitelist_ctx = AllowlistManager::check_ip_whitelist_context($client_ip, $settings);
        if ($whitelist_ctx['is_whitelisted'] && $whitelist_ctx['full_bypass']) {
            return WafVerdict::allow();
        }

        // Temporary 15-minute customer unblock pass (exempts IP blocklist & rate-limit blocks only)
        $is_temp_unblocked = (bool) get_transient('webcareproscan_temp_allow_' . md5($client_ip));

        // URL allowlists / support URL safe-pass / targeted allowlist rules
        $url_whitelisted = false;
        if (!empty($settings['waf_whitelisted_urls']) && AllowlistManager::is_url_whitelisted($request_uri, (string) $settings['waf_whitelisted_urls'])) {
            $url_whitelisted = true;
        }

        if (!$url_whitelisted && !empty($settings['waf_contact_support_url'])) {
            if (AllowlistManager::is_configured_support_path($request_uri, (string) $settings['waf_contact_support_url'])) {
                $url_whitelisted = true;
            }
        }

        $targeted_rules_raw = $settings['waf_targeted_allowlist_rules'] ?? '[]';
        $targeted_rules = is_array($targeted_rules_raw) ? $targeted_rules_raw : json_decode((string) $targeted_rules_raw, true);
        if (!$url_whitelisted && !empty($targeted_rules) && is_array($targeted_rules)) {
            $ua = $ctx->userAgent;
            $matched_rule = AllowlistManager::match_targeted_allowlist_rule($request_uri, $ua, $client_ip, $method, $targeted_rules);
            if ($matched_rule !== null) {
                if (class_exists(FirewallEngine::class)) {
                    FirewallEngine::log_targeted_allowlist_hit($matched_rule, $client_ip, $request_uri, $ua, $method);
                }
                $url_whitelisted = true;
            }
        }

        // Fast-path: Check custom user IP blocklist
        $automatic_block = BlocklistRepository::get_automatic_block($client_ip);
        if (!empty($settings['waf_blocked_ips']) || $automatic_block !== null) {
            $matching_entry = BlocklistRepository::get_matching_blocked_entry($client_ip, (string) ($settings['waf_blocked_ips'] ?? ''))
                ?? ($automatic_block !== null ? $client_ip : null);
            if ($matching_entry !== null) {
                // Immunity check: Ensure legitimate search engine crawlers are automatically pardoned
                $ua = $ctx->userAgent;
                $is_legit_crawler = class_exists(BotReconDefense::class) && BotReconDefense::is_genuine_search_engine($client_ip, $ua);

                if ($is_legit_crawler) {
                    BlocklistRepository::remove_blocked_ip($matching_entry);
                    BlocklistRepository::remove_blocked_ip($client_ip);
                } else {
                    $block_meta = FirewallEngine::get_ip_block_meta($matching_entry) ?: $automatic_block;
                    $expires_at = !empty($block_meta['expires_at']) ? (int) $block_meta['expires_at'] : 0;

                    // Expiry takes effect before the background sweep reconciles edge state.
                    if ($expires_at > 0 && time() >= $expires_at) {
                        $matching_entry = null;
                    }

                    if ($matching_entry !== null) {
                        $ban_reason = !empty($block_meta['reason']) ? trim((string) $block_meta['reason']) : '';
                        $ban_source = !empty($block_meta['source']) ? trim((string) $block_meta['source']) : 'custom_blocklist';
                        $ban_rule   = !empty($block_meta['rule_name']) ? trim((string) $block_meta['rule_name']) : '';

                        $is_manual_admin_ban = ($ban_source === 'manual_admin') || (!empty($block_meta['admin_user']));
                        $ban_rule_id = strtoupper((string) ($block_meta['rule_id'] ?? ''));
                        // Strictly operational/rate-limiting/crawler bans (Never includes exploits like XSS, AI killchains, or prompt injections)
                        $is_non_exploit_operational_ban = !$is_manual_admin_ban && empty($block_meta['is_confirmed_exploit']) && (
                            str_contains($ban_rule_id, '404')
                            || str_contains($ban_rule_id, 'RATE-LIMIT')
                            || str_contains($ban_rule_id, 'SCRAPING')
                            || str_contains($ban_rule_id, 'BURST')
                            || str_contains($ban_rule_id, 'THREAT-SCORE')
                            || str_contains($ban_rule_id, 'BOT-')
                            || str_contains($ban_rule_id, 'HONEYTOKEN')
                            || str_contains($ban_rule_id, 'FORBIDDEN-USERNAME')
                        );

                        $is_verified_human_session = CommerceSessionGuard::is_exempt_from_operational_ban();
                        $is_auth_admin = FirewallEngine::is_authenticated_administrator();

                        if ($is_auth_admin || ($ban_source === 'rule_auto_ban' && !$is_manual_admin_ban && (
                            $is_verified_human_session || AutomaticBanPolicy::uses_scoped_enforcement()
                        ))) {
                            $matching_entry = null;
                        } elseif ($is_temp_unblocked && $is_non_exploit_operational_ban) {
                            // Temporary 15-minute unblock pass: exempt strictly from operational bans (never manual admin or exploit bans)
                            $matching_entry = null;
                        } elseif ($is_non_exploit_operational_ban && $is_verified_human_session) {
                            $matching_entry = null;
                        }

                        if ($matching_entry !== null) {
                            $description = 'Connection blocked by administrator-defined custom IP rule.';
                            if (!empty($ban_reason)) {
                                $description = sprintf('Connection blocked: %s', $ban_reason);
                            } elseif (!empty($ban_rule)) {
                                $description = sprintf('Connection blocked by automated rule: %s', $ban_rule);
                            }

                            return new WafVerdict(
                                'block',
                                'USER-CUSTOM-IP-BLOCK',
                                $description,
                                [
                                    'category'       => 'Custom IP Blocklist',
                                    'status_code'    => 403,
                                    'matching_entry' => $matching_entry,
                                    'ban_reason'     => $ban_reason,
                                    'ban_source'     => $ban_source,
                                    'expires_at'     => $expires_at,
                                ]
                            );
                        }
                    }
                }
            }
        }

        // Two-Tier Privilege & Builder session inspection
        $is_admin_operation = false;
        $is_builder_operation = false;
        $is_drill_request = !empty($ctx->queryParams['webcare_drill_token'])
            || !empty($ctx->formParams['webcare_drill_token'])
            || !empty($ctx->headers['x-webcare-drill-token'])
            || !empty($ctx->server['HTTP_X_WEBCARE_DRILL_TOKEN']);

        if (!$is_drill_request) {
            if (FirewallEngine::is_authenticated_administrator()) {
                $is_admin_operation = (function_exists('is_admin') && is_admin())
                    || str_contains($request_uri, '/wp-admin/')
                    || str_contains($request_uri, '/wp-json/webcare-pro-security/');
            } elseif (FirewallEngine::is_verified_editor_builder_request($request_uri) || FirewallEngine::is_authenticated_editor_or_builder()) {
                $is_builder_operation = true;
            }
        }

        $custom_allow_matched = false;
        // 3. Custom / Visual Firewall Rules
        if (class_exists(ModularFirewallSynthesizer::class)) {
            try {
                $modular_violation = ModularFirewallSynthesizer::evaluate_runtime_modular_rules();
            } catch (\Throwable $synth_err) {
                $modular_violation = null;
                // If Custom Rules evaluator throws an exception while at least one active enforced blocking custom rule exists,
                // record an explicit operational degradation signal.
                if (ModularFirewallSynthesizer::has_active_blocking_rules()) {
                    try {
                        if (class_exists('\\WebCareProScanner\\System\\AuditLogger')) {
                            \WebCareProScanner\System\AuditLogger::log_operational('custom_rules_evaluator_degraded', [
                                'error' => $synth_err->getMessage(),
                                'file'  => $synth_err->getFile() . ':' . $synth_err->getLine(),
                            ]);
                        }
                    } catch (\Throwable $ignore) {
                    }
                    if (function_exists('set_transient')) {
                        set_transient('webcareproscan_custom_rules_degraded', [
                            'time'  => time(),
                            'error' => $synth_err->getMessage(),
                        ], 15 * 60);
                    }
                }
            }
            if ($modular_violation !== null) {
                $mod_action = (string) ($modular_violation['action_type'] ?? '');
                if ($mod_action === 'allow') {
                    $custom_allow_matched = true;
                } elseif ($mod_action === 'challenge_pow' && !empty($modular_violation['blocked']) && class_exists(BotReconDefense::class)) {
                    $ua_raw = $ctx->userAgent;
                    if (!BotReconDefense::has_valid_clearance_cookie($client_ip, $ua_raw)) {
                        return new WafVerdict(
                            'challenge_pow',
                            (string) ($modular_violation['rule_id'] ?? 'WAF-MODULAR-POW'),
                            (string) ($modular_violation['reason'] ?? 'Custom Firewall Rule PoW Challenge'),
                            [
                                'category' => 'Modular Behavioral WAF',
                            ]
                        );
                    }
                } elseif (!empty($modular_violation['blocked'])) {
                    $http_code = ($mod_action === 'rate_limit') ? 429 : 403;
                    return new WafVerdict(
                        $mod_action === 'rate_limit' ? 'rate_limit' : 'block',
                        (string) ($modular_violation['rule_id'] ?? 'WAF-MODULAR-BLOCK'),
                        (string) ($modular_violation['reason'] ?? 'Modular Intelligence Firewall Rule Violation'),
                        [
                            'category'        => !empty($modular_violation['category']) && $modular_violation['category'] === 'custom' ? 'Custom Modular Rule' : 'Modular Behavioral WAF',
                            'status_code'     => $http_code,
                            'sync_cloudflare' => !empty($modular_violation['sync_cloudflare']),
                            'ban_ttl'         => (int) ($modular_violation['ban_ttl'] ?? 0),
                        ]
                    );
                } else {
                    FirewallEngine::log_incident([
                        'id'          => $modular_violation['rule_id'],
                        'name'        => $modular_violation['title'] ?? 'Modular Intelligence Firewall Rule',
                        'category'    => 'Modular Behavioral WAF',
                        'description' => $modular_violation['reason'],
                        'match_type'  => $modular_violation['category'] ?? 'custom',
                        'match_value' => $modular_violation['rule_id'],
                        'payload'     => "Client IP: {$client_ip} URI: {$request_uri}",
                    ], 'detected');
                }
            }
            if (ModularFirewallSynthesizer::did_custom_allow_match()) {
                $custom_allow_matched = true;
            }
        }

        $skip_operational_heuristics = ($url_whitelisted || $custom_allow_matched || $is_admin_operation || $is_builder_operation || $is_temp_unblocked);

        // 4. Emergency Containment Mode & Atomic Upgrade Lock
        if (class_exists(EmergencyContainmentManager::class) && EmergencyContainmentManager::is_active()) {
            if (!FirewallEngine::is_authenticated_administrator()) {
                if (EmergencyContainmentManager::is_maintenance_enabled()) {
                    EmergencyContainmentManager::render_containment_screen();
                    exit;
                }

                $req_method = strtoupper($method);
                if (in_array($req_method, ['POST', 'PUT', 'DELETE', 'PATCH'], true)) {
                    return new WafVerdict(
                        'block',
                        'WAF-CONTAINMENT-LOCKDOWN',
                        'Write operations are strictly prohibited while site is in Emergency Containment Mode.',
                        [
                            'category'    => 'Incident Containment',
                            'status_code' => 403,
                        ]
                    );
                }

                if (str_contains($request_uri, 'xmlrpc.php') || str_contains($request_uri, '/wp/v2/users')) {
                    return new WafVerdict(
                        'block',
                        'WAF-CONTAINMENT-SURFACE-LOCK',
                        'Endpoint locked down by Emergency Containment Mode.',
                        [
                            'category'    => 'Incident Containment',
                            'status_code' => 403,
                        ]
                    );
                }
            }
        }

        if (class_exists(UpdateGatekeeperEngine::class)) {
            $active_lock = UpdateGatekeeperEngine::get_active_lock();
            if ($active_lock !== null) {
                $is_admin = FirewallEngine::is_authenticated_administrator();
                $lock_ip = (string) ($active_lock['ip'] ?? '');
                if (!$is_admin && !hash_equals($lock_ip, $client_ip)) {
                    $decoded_uri = rawurldecode($request_uri);
                    if (preg_match('#(?:/wp-admin/(?:upgrade|maint/repair)\.php|/wp-content/(?:plugins|themes|upgrade)/)#i', $decoded_uri)) {
                        return new WafVerdict(
                            'block',
                            'WAF-ATOMIC-UPGRADE-LOCK',
                            'Target resource is locked against unauthenticated access during an active software update.',
                            [
                                'category'    => 'Supply Chain Defense',
                                'status_code' => 423,
                            ]
                        );
                    }
                }
            }
        }

        // 5. Protocol & Request Surface Armor
        $is_builder_session = FirewallEngine::is_authenticated_editor_or_builder();

        // Rule #34: Oversized Request Buffer & DoS Guard
        if (!empty($settings['waf_block_oversized_requests'])) {
            $is_upload_endpoint = (
                str_contains($request_uri, 'async-upload.php') ||
                str_contains($request_uri, 'update.php') ||
                str_contains($request_uri, 'plugin-install.php') ||
                str_contains($request_uri, 'theme-install.php') ||
                str_contains($request_uri, '/wp-json/wp/v2/media')
            );
            $is_admin_area = (function_exists('is_admin') && is_admin()) || str_contains($request_uri, '/wp-admin/');
            $is_commerce_safe = !empty($settings['waf_ecommerce_safe_mode']) && CommerceSessionGuard::is_commerce_or_membership_request($request_uri);
            $is_exempt_endpoint = $is_upload_endpoint || $is_admin_area || $is_builder_session;

            $uri_length = strlen($request_uri);
            $raw_query = (string) ($ctx->server['QUERY_STRING'] ?? '');
            $query_length = strlen($raw_query);
            $post_count = !empty($ctx->formParams) ? count($ctx->formParams, COUNT_RECURSIVE) : 0;

            $max_uri_limit = ($is_commerce_safe || $is_admin_area) ? 8192 : 4096;
            if ($uri_length > $max_uri_limit && !$is_exempt_endpoint) {
                return new WafVerdict(
                    'block',
                    'WAF-OVERSIZED-URI',
                    sprintf('Request URI length of %d bytes exceeded security threshold (%d bytes).', $uri_length, $max_uri_limit),
                    [
                        'category'    => 'DoS & Resource Shield',
                        'status_code' => 414,
                    ]
                );
            }

            $max_query_limit = ($is_commerce_safe || $is_admin_area) ? 4096 : 2048;
            if ($query_length > $max_query_limit && !$is_exempt_endpoint) {
                return new WafVerdict(
                    'block',
                    'WAF-OVERSIZED-QUERY',
                    sprintf('Query string length of %d bytes exceeded security threshold (%d bytes).', $query_length, $max_query_limit),
                    [
                        'category'    => 'DoS & Resource Shield',
                        'status_code' => 403,
                    ]
                );
            }

            $is_param_exempt = $is_upload_endpoint || $is_builder_session;
            if ($post_count > 1000 && !$is_param_exempt) {
                return new WafVerdict(
                    'block',
                    'WAF-OVERSIZED-POST-VARS',
                    sprintf('POST payload contains %d recursive variables, exceeding security threshold (1000).', $post_count),
                    [
                        'category'    => 'DoS & Resource Shield',
                        'status_code' => 400,
                    ]
                );
            }
        }

        // Rule #32: Strict Host Header Allowlist Guard
        if (!empty($settings['waf_enforce_host_allowlist'])) {
            $is_valid_host = self::validate_host_headers_from_context($ctx, $settings);
            if (!$is_valid_host) {
                $presented_host = $ctx->headers['host'] ?? ($ctx->server['HTTP_HOST'] ?? 'unknown');
                $forwarded_host = $ctx->headers['x-forwarded-host'] ?? ($ctx->server['HTTP_X_FORWARDED_HOST'] ?? '');
                $msg = self::translatable_string(
                    sprintf('HTTP Host ("%s") or X-Forwarded-Host ("%s") does not match configured site domain allowlist.', esc_html($presented_host), esc_html($forwarded_host))
                );
                return new WafVerdict(
                    'block',
                    'WAF-HOST-HEADER-POISON',
                    $msg,
                    [
                        'category'    => 'Protocol Defense',
                        'status_code' => 403,
                    ]
                );
            }
        }

        // Check HTTP Request Method Whitelist / Block Unsafe Methods (TRACE, TRACK, CONNECT, DEBUG)
        if (!empty($settings['waf_block_unsafe_http_methods'])) {
            $http_method = strtoupper($method);
            $unsafe_methods = ['TRACE', 'TRACK', 'CONNECT', 'DEBUG'];
            if (in_array($http_method, $unsafe_methods, true)) {
                return new WafVerdict(
                    'block',
                    'WAF-UNSAFE-HTTP-METHOD',
                    sprintf('HTTP %s request blocked by administrator firewall policy.', $http_method),
                    [
                        'category'    => 'Protocol Defense',
                        'status_code' => 405,
                    ]
                );
            }
        }

        // HTTP PUT / Arbitrary Webshell Upload Hardening
        $raw_method = strtoupper($method);
        if ($raw_method === 'PUT') {
            $is_rest_put = (defined('REST_REQUEST') && REST_REQUEST) || str_contains($request_uri, '/wp-json/') || str_contains($request_uri, 'rest_route=');
            if (!$is_rest_put && !FirewallEngine::is_authenticated_administrator() && !FirewallEngine::is_authenticated_editor_or_builder()) {
                $desc = self::translatable_string(
                    sprintf('Unauthenticated HTTP PUT request rejected on non-REST endpoint "%s" to prevent arbitrary webshell upload.', esc_html($request_uri))
                );
                return new WafVerdict(
                    'block',
                    'WAF-UNAUTHORIZED-PUT-UPLOAD',
                    $desc,
                    [
                        'category'    => 'Protocol Defense',
                        'status_code' => 405,
                    ]
                );
            }
        }

        // Smart Rule #48: HTTP Method Override & REST Route Smuggling Guard
        $override_method = $ctx->formParams['_method']
            ?? $ctx->queryParams['_method']
            ?? $ctx->params['_method']
            ?? $ctx->headers['x-http-method-override']
            ?? $ctx->headers['x-method-override']
            ?? $ctx->headers['x-http-method']
            ?? ($ctx->server['HTTP_X_HTTP_METHOD_OVERRIDE'] ?? ($ctx->server['HTTP_X_METHOD_OVERRIDE'] ?? ($ctx->server['HTTP_X_HTTP_METHOD'] ?? '')));

        if (!empty($override_method)) {
            $override_clean = strtoupper(is_string($override_method) ? sanitize_text_field(wp_unslash($override_method)) : 'ARRAY');
            if (in_array($override_clean, ['PUT', 'DELETE', 'PATCH', 'TRACE', 'CONNECT', 'ARRAY'], true)) {
                // Never allow TRACE, CONNECT, or non-scalar ARRAY overrides regardless of role or session
                $always_disallowed = in_array($override_clean, ['TRACE', 'CONNECT', 'ARRAY'], true);

                $is_privileged_override_user = FirewallEngine::is_authenticated_administrator()
                    || FirewallEngine::is_authenticated_editor_or_builder()
                    || (function_exists('current_user_can') && (current_user_can('edit_posts') || current_user_can('manage_woocommerce')));

                $is_header_only_override = empty($ctx->formParams['_method'])
                    && empty($ctx->queryParams['_method'])
                    && empty($ctx->params['_method']);
                $resolved_rest = class_exists('\\WebCareProScanner\\Core\\CanonicalRouteParser')
                    ? strtolower(\WebCareProScanner\Core\CanonicalRouteParser::resolve_rest_route([
                        'REQUEST_URI' => $request_uri,
                    ]))
                    : '';
                $is_wc_store_route = ($resolved_rest !== '' && str_starts_with($resolved_rest, '/wc/store/'));

                $has_wc_shopper = class_exists(CommerceSessionGuard::class)
                    && CommerceSessionGuard::has_active_shopper_session();
                $header_nonce = sanitize_text_field(wp_unslash((string) ($ctx->headers['x-wp-nonce'] ?? ($ctx->server['HTTP_X_WP_NONCE'] ?? ''))));
                $has_valid_rest_nonce = ($header_nonce !== ''
                    && function_exists('wp_verify_nonce')
                    && function_exists('wp_get_current_user')
                    && wp_verify_nonce($header_nonce, 'wp_rest') !== false);

                $is_legit_wc_store_override = !$always_disallowed
                    && $is_header_only_override
                    && $is_wc_store_route
                    && ($has_wc_shopper || $has_valid_rest_nonce);

                if ($always_disallowed || (!$is_privileged_override_user && !$is_legit_wc_store_override)) {
                    $desc = self::translatable_string(
                        sprintf('Client attempted to smuggle privileged HTTP method (%s) via override parameter/header.', esc_html($override_clean))
                    );
                    return new WafVerdict(
                        'block',
                        'WAF-REST-METHOD-SMUGGLE',
                        $desc,
                        [
                            'category'    => 'Execution Armor',
                            'status_code' => 403,
                        ]
                    );
                }
            }
        }

        // Rule 18 / Smart Rule #53: Sensitive Log, .env.* & Byte-Range Exfiltration Instant Ban
        if (!empty($settings['waf_block_sensitive_file_probes'])) {
            $sensitive_violation = ExploitSignatureEngine::check_sensitive_file_probe($request_uri, $settings, $skip_operational_heuristics);
            if ($sensitive_violation !== null) {
                $camp_meta = [];
                if (class_exists(BehavioralCampaignEngine::class) && $client_ip !== '') {
                    $camp_res = BehavioralCampaignEngine::record_probe($client_ip, 'sensitive_file', $request_uri);
                    if (!empty($camp_res['escalate_ban'])) {
                        $camp_meta['cf_sync_state']   = $camp_res['cf_sync_state'] ?? null;
                        $camp_meta['cf_operation_id'] = $camp_res['cf_operation_id'] ?? null;
                    }
                }
                return new WafVerdict(
                    'block',
                    (string) ($sensitive_violation['id'] ?? 'WAF-SENSITIVE-FILE-PROBE'),
                    (string) ($sensitive_violation['description'] ?? 'Sensitive file access probe blocked.'),
                    array_merge([
                        'category'    => (string) ($sensitive_violation['category'] ?? 'Information Disclosure'),
                        'status_code' => 403,
                    ], $camp_meta)
                );
            }
        }

        // Rule: Early Perimeter XML-RPC Disabled Guard & Subdirectory XML-RPC Recon Escalation
        if (!empty($settings['waf_disable_xmlrpc']) && !$skip_operational_heuristics) {
            $clean_xmlrpc_path = strtolower((string) (wp_parse_url($request_uri, PHP_URL_PATH) ?: $request_uri));
            if (preg_match('#(?:^|/)xmlrpc\.php(?:/|$)#i', $clean_xmlrpc_path) === 1) {
                $is_jetpack_exempt = FirewallEngine::is_verified_jetpack_request($client_ip, $request_uri, $settings, $ctx);
                if (!$is_jetpack_exempt) {
                    if (($settings['waf_mode'] ?? 'enabled') === 'learning') {
                        FirewallEngine::log_incident([
                            'id'          => 'WAF-XMLRPC-DISABLED',
                            'name'        => 'XML-RPC Access Prohibited',
                            'category'    => 'XML-RPC Disabled',
                            'description' => 'XML-RPC request detected in Learning Mode.',
                            'match_type'  => 'Endpoint Block',
                            'match_value' => 'xmlrpc.php',
                            'payload'     => "Client IP: {$client_ip} URI: {$request_uri}",
                        ], 'detected');
                    } else {
                        $camp_meta = [];
                        if (class_exists(BehavioralCampaignEngine::class) && $client_ip !== '') {
                            $camp_res = BehavioralCampaignEngine::record_probe($client_ip, 'xmlrpc_probe', $clean_xmlrpc_path);
                            if (!empty($camp_res['escalate_ban'])) {
                                $camp_meta['cf_sync_state']   = $camp_res['cf_sync_state'] ?? null;
                                $camp_meta['cf_operation_id'] = $camp_res['cf_operation_id'] ?? null;
                            }
                        }
                        return new WafVerdict(
                            'block',
                            'WAF-XMLRPC-DISABLED',
                            'XML-RPC services are disabled on this WordPress installation by WebCare Pro Security.',
                            array_merge([
                                'category'    => 'XML-RPC Disabled',
                                'status_code' => 403,
                            ], $camp_meta)
                        );
                    }
                }
            }
        }

        // Rule 19: Direct Execution Deny for wp-content/uploads/ PHP Scripts
        if (!empty($settings['waf_block_uploads_php_exec'])) {
            $clean_path = strtolower(wp_parse_url($request_uri, PHP_URL_PATH) ?: $request_uri);
            if (preg_match('/\/wp-content\/uploads\/.*\.php([0-9]|s|tml)?(\/|\?|$)/i', $clean_path) || preg_match('/\/wp-content\/uploads\/.*\.php([0-9]|s|tml)?/i', $request_uri)) {
                if (class_exists('\\WebCareProScanner\\Firewall\\Core\\BehavioralCampaignEngine') && $client_ip !== '') {
                    \WebCareProScanner\Firewall\Core\BehavioralCampaignEngine::record_probe($client_ip, 'uploads_php', $clean_path);
                }
                return new WafVerdict(
                    'block',
                    'WAF-UPLOADS-PHP-DENY',
                    'Direct execution request to PHP script inside media uploads folder was blocked.',
                    [
                        'category'    => 'Execution Armor',
                        'status_code' => 403,
                    ]
                );
            }
        }

        // Rule 20: External wp-cron.php Abuse & Flooding Blocker
        if (!empty($settings['waf_block_external_cron'])) {
            $clean_path = strtolower(wp_parse_url($request_uri, PHP_URL_PATH) ?: $request_uri);
            if (str_contains($clean_path, 'wp-cron.php')) {
                $is_loopback = FirewallEngine::is_server_origin_or_loopback($client_ip);
                $is_admin = FirewallEngine::is_authenticated_administrator();
                $is_whitelisted = AllowlistManager::is_ip_whitelisted($client_ip, $settings['waf_whitelisted_ips'] ?? '');
                $has_valid_doing_cron = false;
                // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Comparing WordPress core microsecond doing_cron transient token
                $req_cron_token = isset($_GET['doing_wp_cron']) ? sanitize_text_field(wp_unslash((string) $_GET['doing_wp_cron'])) : '';
                if ($req_cron_token !== '' && function_exists('get_transient')) {
                    $active_cron_token = (string) get_transient('doing_cron');
                    if ($active_cron_token !== '' && hash_equals($active_cron_token, $req_cron_token)) {
                        $has_valid_doing_cron = true;
                    }
                }

                if (!$is_loopback && !$is_admin && !$is_whitelisted && !$has_valid_doing_cron) {
                    return new WafVerdict(
                        'block',
                        'WAF-EXTERNAL-CRON-BLOCK',
                        'Direct external HTTP trigger to wp-cron.php rejected to prevent resource starvation.',
                        [
                            'category'    => 'DoS & Resource Shield',
                            'status_code' => 403,
                        ]
                    );
                }
            }
        }

        // Rule 23b (Phase 4): Always-On Upgrade-Window RCE & Race-Condition Shield (CVE-2026-119977 class)
        // Always blocks unauthenticated access to upgrade.php and setup-config.php (which bypass auth_redirect()
        // during install/upgrade windows). For update-core.php, block unauthenticated non-GET/HEAD requests or
        // action-bearing requests, while letting plain GET/HEAD visits from expired admin tabs reach WP's auth_redirect().
        $decoded_upgrade_path  = strtolower(rawurldecode((string) (wp_parse_url($request_uri, PHP_URL_PATH) ?: $request_uri)));
        $decoded_upgrade_query = strtolower(rawurldecode((string) (wp_parse_url($request_uri, PHP_URL_QUERY) ?: '')));
        $is_upgrade_setup_path = str_contains($decoded_upgrade_path, 'wp-admin/upgrade.php')
            || str_contains($decoded_upgrade_path, 'wp-admin/setup-config.php');
        $is_mutating_update_core = str_contains($decoded_upgrade_path, 'wp-admin/update-core.php')
            && (!in_array($raw_method, ['GET', 'HEAD'], true) || preg_match('/(?:^|&)action=/', $decoded_upgrade_query) === 1);

        if ($is_upgrade_setup_path || $is_mutating_update_core) {
            if (!FirewallEngine::is_authenticated_administrator()) {
                return WafVerdict::block(
                    'WAF-UPGRADE-WINDOW-RCE-LOCK',
                    __('Unauthenticated access to WordPress upgrade/setup endpoints is blocked (CVE-2026-119977 upgrade-window RCE defense).', 'webcare-pro-security'),
                    [
                        'category'    => 'Upgrade-Window RCE Defense',
                        'path'        => $decoded_upgrade_path,
                        'status_code' => 403,
                    ],
                    95
                );
            }
        }

        // Rule 23: Lockdown install.php & upgrade.php on Already Installed Sites
        if (!empty($settings['waf_block_install_php'])) {
            $clean_path = strtolower(wp_parse_url($request_uri, PHP_URL_PATH) ?: $request_uri);
            if (str_contains($clean_path, 'wp-admin/install.php') || str_contains($clean_path, 'wp-admin/upgrade.php')) {
                if (function_exists('is_blog_installed') && is_blog_installed()) {
                    $is_admin = FirewallEngine::is_authenticated_administrator();
                    if (!$is_admin) {
                        return new WafVerdict(
                            'block',
                            'WAF-INSTALL-LOCKDOWN',
                            'Public access to WordPress install.php/upgrade.php blocked on already established site.',
                            [
                                'category'    => 'Hardening Defense',
                                'status_code' => 403,
                            ]
                        );
                    }
                }
            }
        }

        // 6. 404 Lockout, Threat Intel Blacklist & Verified Virtual Patches
        $is_unverified_cf = class_exists(ClientIpResolver::class) && ClientIpResolver::is_unverified_cloudflare_peer($client_ip);
        $lockout_data     = false;
        if (!$is_unverified_cf) {
            if (class_exists(AdaptiveRateLimiter::class)) {
                $atomic_404_lock = AdaptiveRateLimiter::peek_atomic_ticket('rl_404_lock', $client_ip);
                if (is_array($atomic_404_lock)) {
                    $lockout_data = $atomic_404_lock;
                }
            }
            if ($lockout_data === false) {
                $lockout_transient = 'webcareproscan_404_lock_' . md5($client_ip);
                $lockout_data      = get_transient($lockout_transient);
            }
        }
        if (!$skip_operational_heuristics && !$is_temp_unblocked && $lockout_data !== false) {
            return new WafVerdict(
                'block',
                'RATE-LIMIT-404-LOCKOUT',
                sprintf(
                    'Temporary lockout enforced: IP generated excessive 404 errors (%d probes in %ds). Locked out for %d minutes.',
                    (int) ($lockout_data['count'] ?? 10),
                    (int) ($lockout_data['window'] ?? 60),
                    (int) ($lockout_data['duration'] ?? 30)
                ),
                [
                    'category'    => '404 Scanner Rate Limit',
                    'status_code' => 403,
                ]
            );
        }

        // Check Cloud Threat Intelligence Botnet / Malicious IP Blacklist (Degrades safely on external network/API failure)
        if (!empty($settings['threat_intel_enabled']) && !empty($settings['threat_intel_block_blacklisted_ips'])) {
            try {
                if (class_exists(ThreatIntelService::class) && ThreatIntelService::is_ip_blacklisted($client_ip)) {
                    return new WafVerdict(
                        'block',
                        'THREAT-INTEL-BOTNET',
                        'Connection blocked by Global Botnet / Malicious IP Blacklist reputation.',
                        [
                            'category'    => 'Threat Intelligence',
                            'status_code' => 403,
                        ]
                    );
                }
            } catch (\Throwable $ti_err) {
                if (class_exists(FirewallEngine::class)) {
                    FirewallEngine::log_incident([
                        'id'          => 'WAF-THREAT-INTEL-DEGRADED',
                        'name'        => 'Threat Intel Lookup Degraded',
                        'category'    => 'System Integrity',
                        'description' => 'Optional Threat Intelligence lookup failed; degraded safely without aborting request: ' . $ti_err->getMessage(),
                        'match_type'  => 'Degraded Log',
                        'match_value' => $client_ip,
                        'payload'     => $ti_err->getFile() . ':' . $ti_err->getLine(),
                    ], 'detected');
                }
            }
        }

        // Check Active Virtual Patches (Tier 1: In-Memory WAF Lite Shield)
        if (class_exists(VirtualPatchManager::class)) {
            $vpatch_rule = VirtualPatchManager::evaluate_request($client_ip, $request_uri);
            if ($vpatch_rule !== null) {
                if (class_exists(ThreatIntelNetwork::class)) {
                    ThreatIntelNetwork::record_consensus_beacon($client_ip, $vpatch_rule['name'] ?? 'Virtual Patch Violation', ['category' => 'Virtual Patch']);
                }

                $action_raw = (string) ($vpatch_rule['action'] ?? 'block');
                $status_code = (int) ($vpatch_rule['status_code'] ?? ($action_raw === 'rate_limit' ? 429 : 403));
                $waf_action = match ($action_raw) {
                    'challenge_pow', 'challenge' => WafAction::Challenge,
                    'rate_limit'                 => WafAction::RateLimit,
                    'log_only', 'log'            => WafAction::LogOnly,
                    default                      => WafAction::Block,
                };

                return new WafVerdict(
                    $waf_action,
                    (string) ($vpatch_rule['id'] ?? 'VPATCH-VIOLATION'),
                    (string) ($vpatch_rule['description'] ?? 'Virtual patch violation detected.'),
                    [
                        'category'    => (string) ($vpatch_rule['category'] ?? 'Virtual Patch (CVE Shield)'),
                        'status_code' => $status_code,
                    ]
                );
            }
        }

        return null;
    }

    /**
     * Helper to safely format translatable strings without warnings prior to init.
     */
    private static function translatable_string(string $fallback_str): string {
        return $fallback_str;
    }

    /**
     * Strict Host & Forwarded Host Header Allowlist Validator from RequestContext.
     */
    private static function validate_host_headers_from_context(RequestContext $ctx, array $settings): bool {
        $raw_host = $ctx->headers['host'] ?? ($ctx->server['HTTP_HOST'] ?? '');
        if (empty($raw_host)) {
            return false;
        }

        $clean_host = strtolower(trim(preg_replace('/:\d+$/', '', $raw_host)));

        $allowed = [];
        if (function_exists('site_url')) {
            $site_host = wp_parse_url(site_url(), PHP_URL_HOST);
            if ($site_host) {
                $allowed[] = strtolower($site_host);
            }
        }
        if (function_exists('home_url')) {
            $home_host = wp_parse_url(home_url(), PHP_URL_HOST);
            if ($home_host) {
                $allowed[] = strtolower($home_host);
            }
        }

        foreach ($allowed as $h) {
            if ($h) {
                if (str_starts_with($h, 'www.')) {
                    $allowed[] = substr($h, 4);
                } else {
                    $allowed[] = 'www.' . $h;
                }
            }
        }

        $custom_aliases = $settings['waf_allowed_host_aliases'] ?? '';
        if (!empty($custom_aliases)) {
            $lines = preg_split('/[\r\n,]+/', $custom_aliases);
            if (is_array($lines)) {
                foreach ($lines as $line) {
                    $alias = strtolower(trim($line));
                    if ($alias !== '') {
                        $alias = preg_replace('/:\d+$/', '', $alias);
                        $allowed[] = $alias;
                    }
                }
            }
        }

        $allowed = array_unique(array_filter($allowed));
        if (!in_array($clean_host, $allowed, true)) {
            return false;
        }

        $fwd_host_raw = $ctx->headers['x-forwarded-host'] ?? ($ctx->server['HTTP_X_FORWARDED_HOST'] ?? '');
        if (!empty($fwd_host_raw)) {
            $fwd_raw = explode(',', sanitize_text_field(wp_unslash($fwd_host_raw)));
            foreach ($fwd_raw as $raw_seg) {
                $fwd_host = strtolower(trim(preg_replace('/:\d+$/', '', $raw_seg)));
                if ($fwd_host === '' || str_contains($fwd_host, '@') || !in_array($fwd_host, $allowed, true)) {
                    return false;
                }
            }
        }

        return true;
    }
}
