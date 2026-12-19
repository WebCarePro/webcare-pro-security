<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall\Core;

use WebCareProScanner\Contracts\RequestContext;
use WebCareProScanner\Contracts\RouteClass;
use WebCareProScanner\Contracts\WafAction;
use WebCareProScanner\Contracts\WafEvaluatorInterface;
use WebCareProScanner\Contracts\WafVerdict;
use WebCareProScanner\Core\CompiledStackManifest;
use WebCareProScanner\Core\RouteClassifier;
use WebCareProScanner\Firewall\FirewallEngine;
use WebCareProScanner\Firewall\RescueAssistantManager;
use WebCareProScanner\System\SettingsManager;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * RequestPipeline
 *
 * Lightweight request pipeline orchestrator.
 * Evaluates the Always-On Mandatory Core first, followed by conditional evaluators
 * from the CompiledStackManifest. Short-circuits on the first terminal WafVerdict.
 *
 * Fail-closed design: Exceptions caught within pipeline log the anomaly and terminate
 * with safe error status rather than allowing uninspected request execution.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class RequestPipeline {

    /**
     * Static re-entrancy guard to prevent recursive pipeline evaluation.
     */
    private static bool $is_processing = false;

    /**
     * Optional test hook: captures terminal HTTP status code and throws RuntimeException instead of exit().
     */
    public static bool $throw_on_exit_in_tests = false;
    public static ?int $last_terminated_status = null;

    private const ALLOWED_RESCUE_PAGES = [
        'webcare-pro-security',
        'webcare-pro-firewall',
        'webcare-pro-settings',
    ];

    private const ALLOWED_RESCUE_QUERY_KEYS = [
        'page',
        'tab',
        'subtab',
        'view',
        'section',
    ];

    /**
     * Inspect incoming request through the firewall pipeline.
     * Evaluates Always-On Mandatory Core, conditional manifest evaluators,
     * and pluggable module SDK. Short-circuits on terminal verdicts and profiles
     * benign traffic.
     */
    public static function process_incoming_request(): void {
        if (self::$is_processing) {
            return;
        }

        // Global disable / killswitch pre-checks: return immediately before pipeline evaluation
        if ((defined('WEBCAREPROSCAN_DISABLE_WAF') && WEBCAREPROSCAN_DISABLE_WAF)
            || (defined('WEBCAREPROSCAN_DISABLE_FIREWALL') && WEBCAREPROSCAN_DISABLE_FIREWALL)
            || (defined('WEBCARE_CAF_DISABLE_PRELOAD') && WEBCARE_CAF_DISABLE_PRELOAD)
        ) {
            return;
        }

        // Killswitch file presence in upload directory
        $upload_dir = function_exists('wp_upload_dir') ? wp_upload_dir() : [];
        if (!empty($upload_dir['basedir'])) {
            $uploads_base = rtrim($upload_dir['basedir'], '/\\');
            if (file_exists($uploads_base . '/webcare-pro-security/.killswitch') || file_exists($uploads_base . '/webcare-vault/.killswitch')) {
                return;
            }
        }

        // Skip CLI execution (unless running in synthetic test runner)
        if (php_sapi_name() === 'cli' || (defined('WP_CLI') && WP_CLI)) {
            $in_synthetic_test = self::$throw_on_exit_in_tests
                || (class_exists('\\WebCareProScanner\\Firewall\\DeclarativePatchVerifier')
                    && \WebCareProScanner\Firewall\DeclarativePatchVerifier::is_test_context());
            if (!$in_synthetic_test) {
                return;
            }
        }

        // Internal DOING_CRON pre-check: skip unless this is an external HTTP trigger to wp-cron.php
        if (defined('DOING_CRON') && DOING_CRON) {
            $raw_cron_uri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash((string) $_SERVER['REQUEST_URI'])) : '';
            $clean_cron_check = strtolower(wp_parse_url($raw_cron_uri, PHP_URL_PATH) ?: $raw_cron_uri);
            if (!str_contains($clean_cron_check, 'wp-cron.php')) {
                return;
            }
        }

        // Settings check: global WAF enabled / disabled mode
        if (class_exists(SettingsManager::class)) {
            $early_settings = SettingsManager::get_settings();
            if (empty($early_settings['waf_enabled']) || ($early_settings['waf_mode'] ?? 'enabled') === 'disabled') {
                return;
            }
        }

        self::$is_processing = true;

        try {
            // 0. Safe Mode check: if active, switch heuristic evaluators to observe-only
            $is_safe_mode = false;
            if (class_exists(RescueAssistantManager::class)) {
                $pause_status = RescueAssistantManager::get_pause_status();
                $is_safe_mode = !empty($pause_status['paused']);
            }

            // 1. Evaluate Always-On Core & Conditional Pipeline via RequestContext
            if (class_exists(RequestContext::class) && class_exists(SettingsManager::class)) {
                $ctx = RequestContext::from_globals();
                \WebCareProScanner\Core\RuntimeConfigCache::prime_firewall_options($ctx->effectiveMethod, $ctx->ip);
                $settings = SettingsManager::get_settings();

                $verdict = self::evaluate_pipeline($ctx, $settings);

                // 2. Pluggable Module SDK: If pipeline returned null, evaluate registered module extensions
                if ($verdict === null && class_exists('\\WebCareProScanner\\Core\\ModuleRegistry')) {
                    $verdict = \WebCareProScanner\Core\ModuleRegistry::evaluate_runtime_waf($ctx, $settings);
                }

                $action_val = $verdict !== null ? $verdict->get_action_value() : '';

                if ($verdict !== null && $action_val === 'bypass') {
                    // Authoritative pipeline bypass (killswitch, disabled mode, CLI, internal cron, admin allowlist)
                } elseif ($verdict !== null && $action_val !== 'allow') {
                    // If Safe Mode is active, downgrade heuristic/conditional blocks to observe-only ('detected')
                    // while retaining zero-tolerance exploit blocks (RCE/SQLi/LFI/XXE/SSRF/Object Injection)
                    $is_critical_exploit = in_array($verdict->ruleId, [
                        'WAF-RCE-PHP-INJECTION',
                        'WAF-SQLI-INJECTION',
                        'WAF-LFI-TRAVERSAL',
                        'WAF-OBJECT-STREAM-INJECTION',
                        'WAF-XXE-INJECTION',
                        'WAF-SSRF-METADATA',
                        'WAF-AJAX-SHORTCODE-GADGET',
                        'WAF-ARBITRARY-FILE-WRITE',
                    ], true)
                        || str_contains($verdict->category, 'SQL Injection')
                        || str_contains($verdict->category, 'Command Injection')
                        || str_contains($verdict->category, 'PHP Code Injection');

                    if ($is_safe_mode && !$is_critical_exploit) {
                        FirewallEngine::log_incident([
                            'id'              => $verdict->ruleId,
                            'name'            => $verdict->category . ' [Safe Mode Observed]',
                            'category'        => $verdict->category,
                            'description'     => $verdict->reason,
                            'match_type'      => 'Safe Mode Observe',
                            'match_value'     => $verdict->ruleId,
                            'payload'         => "Client IP: {$ctx->ip} URI: {$ctx->uri}",
                            'sync_cloudflare' => false,
                            'ban_ttl'         => 0,
                        ], 'detected');
                    } else {
                        // Terminal or challenging action triggered
                        $meta = is_array($verdict->context) ? $verdict->context : [];
                        $nested_rule = is_array($meta['rule'] ?? null) ? $meta['rule'] : [];
                        $rule = array_merge($nested_rule, [
                            'id'              => $verdict->ruleId,
                            'name'            => $nested_rule['name'] ?? $verdict->category,
                            'category'        => $verdict->category,
                            'description'     => $verdict->reason,
                            'match_type'      => $nested_rule['match_type'] ?? $action_val,
                            'match_value'     => $nested_rule['match_value'] ?? $verdict->ruleId,
                            'payload'         => $nested_rule['payload'] ?? "Client IP: {$ctx->ip} URI: {$ctx->uri}",
                            'sync_cloudflare' => $verdict->syncCloudflare,
                            'ban_ttl'         => $action_val === 'block_and_ban' ? max(60, $verdict->banTtl) : $verdict->banTtl,
                            'status_code'     => $verdict->statusCode,
                        ]);
                        foreach (['is_hard_block', 'cf_sync_state', 'cf_operation_id', 'ban_reason', 'ban_source', 'matching_entry', 'param_key', 'target_param', 'retry_after', 'bucket'] as $m_key) {
                            if (array_key_exists($m_key, $meta) && $meta[$m_key] !== null) {
                                $rule[$m_key] = $meta[$m_key];
                            }
                        }

                        if ($action_val === 'challenge_pow' && class_exists('\\WebCareProScanner\\Firewall\\BotReconDefense')) {
                            self::handle_pow_challenge_verdict($ctx, $rule, $verdict->reason, $settings);
                            return;
                        } elseif (in_array($action_val, ['block', 'block_and_ban', 'rate_limit'], true) || $verdict->is_terminal()) {
                            ViolationResponder::handle_rule_violation($rule, $settings, $ctx->ip, $verdict->statusCode);
                            return;
                        } else {
                            FirewallEngine::log_incident($rule, 'detected');
                        }
                    }
                } else {
                    // Clean request passed all firewall filters: profile route parameters
                    if (class_exists('\\WebCareProScanner\\Firewall\\LearningModeEngine')) {
                        \WebCareProScanner\Firewall\LearningModeEngine::profile_benign_request();
                    }
                }
            }
        } catch (\Throwable $e) {
            // Fail-closed invariant with 4-tier exception classification:
            $is_rescue = false;
            try {
                $ctx_for_rescue = isset($ctx) && $ctx instanceof RequestContext ? $ctx : RequestContext::from_globals();
                $is_rescue = self::is_read_only_rescue_request($ctx_for_rescue);
            } catch (\Throwable) {
                $ctx_for_rescue = null;
                $is_rescue = false;
            }

            // Log critical failure
            try {
                if (class_exists(FirewallEngine::class)) {
                    FirewallEngine::log_incident([
                        'id'          => 'WAF-PIPELINE-EXCEPTION',
                        'name'        => 'Pipeline Exception Fail-Closed',
                        'category'    => 'System Integrity',
                        'description' => 'Firewall pipeline caught unhandled exception: ' . $e->getMessage(),
                        'match_type'  => 'Exception Guard',
                        'match_value' => $e->getCode(),
                        'payload'     => $e->getFile() . ':' . $e->getLine(),
                        'status_code' => $is_rescue ? 200 : 503,
                    ], 'blocked');
                }
            } catch (\Throwable) {
                // Tier 3: Telemetry/logging failures must never abort request execution
            }

            // Tier 4: Outer exception boundary - strictly permit read-only admin console rescue to prevent permanent admin lockout
            if ($is_rescue && $ctx_for_rescue instanceof RequestContext) {
                self::$last_terminated_status = 200;
                try {
                    if (class_exists(\WebCareProScanner\System\AuditLogger::class)) {
                        $rescue_path = (string) (wp_parse_url($ctx_for_rescue->uri, PHP_URL_PATH) ?? '/wp-admin/admin.php');
                        \WebCareProScanner\System\AuditLogger::log_operational('waf_pipeline_rescue_boundary_invoked', [
                            'exception_class' => sanitize_text_field(get_class($e)),
                            'exception_code'  => (int) $e->getCode(),
                            'rescue_method'   => sanitize_key($ctx_for_rescue->method),
                            'rescue_path'     => sanitize_text_field($rescue_path),
                            'timestamp_utc'   => gmdate('Y-m-d H:i:s'),
                        ]);
                    }
                } catch (\Throwable) {
                    // Rescue access and fail-safe diagnostics must never abort admin recovery
                }
                return;
            }

            self::$last_terminated_status = 503;
            if (function_exists('status_header')) {
                status_header(503);
            } elseif (!headers_sent()) {
                header('HTTP/1.1 503 Service Unavailable');
            }
            if (self::$throw_on_exit_in_tests && defined('WEBCAREPROSCAN_TESTING') && WEBCAREPROSCAN_TESTING) {
                // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Previous Throwable passed internally to RuntimeException
                throw new \RuntimeException('RequestPipeline terminated fail-closed with HTTP 503.', 503, $e);
            }
            exit;
        } finally {
            self::$is_processing = false;
        }
    }

    /**
     * Strict read-only rescue validation.
     * Never permits POST, PUT, PATCH, DELETE, mutating/login endpoints (admin-ajax.php,
     * admin-post.php, options.php, wp-login.php), or unapproved query parameters on admin.php.
     *
     * @param RequestContext $ctx
     * @return bool
     */
    public static function is_read_only_rescue_request(RequestContext $ctx): bool {
        // 1. Strict HTTP method: GET or HEAD only
        $method = strtoupper($ctx->method);
        if ($method !== 'GET' && $method !== 'HEAD') {
            return false;
        }

        $uri = $ctx->uri;
        $path = (string) (wp_parse_url($uri, PHP_URL_PATH) ?? $uri);

        // 2. Explicitly reject mutating scripts and login endpoints
        $forbidden_endpoints = [
            'admin-ajax.php',
            'admin-post.php',
            'options.php',
            'wp-login.php',
            'async-upload.php',
            'plugins.php',
            'plugin-install.php',
            'update.php',
            'update-core.php',
        ];
        foreach ($forbidden_endpoints as $forbidden) {
            if (str_contains($path, $forbidden)) {
                return false;
            }
        }

        // 3. Must be an authenticated administrator
        $is_admin = class_exists(FirewallEngine::class)
            ? FirewallEngine::is_authenticated_administrator()
            : (function_exists('current_user_can') && current_user_can('manage_options'));

        if (!$is_admin) {
            return false;
        }

        // 4. Allowed rescue endpoints:
        // A. Canonical admin console: /wp-admin/admin.php with strict query-parameter allowlist
        if (str_ends_with($path, '/wp-admin/admin.php')) {
            $raw_query = (string) (wp_parse_url($uri, PHP_URL_QUERY) ?? '');
            if (
                str_contains($raw_query, ';')
                || str_contains($raw_query, "\0")
                || stripos($raw_query, '%00') !== false
                || str_contains($raw_query, '[')
                || str_contains($raw_query, ']')
                || stripos($raw_query, '%5b') !== false
                || stripos($raw_query, '%5d') !== false
            ) {
                return false;
            }

            $uri_params = [];
            if ($raw_query !== '') {
                foreach (explode('&', $raw_query) as $pair) {
                    if ($pair === '') {
                        continue;
                    }
                    $parts = explode('=', $pair, 2);
                    $raw_key = rawurldecode($parts[0]);
                    if (!in_array($raw_key, self::ALLOWED_RESCUE_QUERY_KEYS, true)) {
                        return false;
                    }
                }
                parse_str($raw_query, $uri_params);
            }

            // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Strict read-only rescue boundary parameter inspection
            $get_superglobal = is_array($_GET) ? $_GET : [];
            $combined_params = [];
            foreach ([$uri_params, $get_superglobal] as $source) {
                foreach ($source as $q_key => $q_val) {
                    if (!is_string($q_key) || !in_array($q_key, self::ALLOWED_RESCUE_QUERY_KEYS, true)) {
                        return false;
                    }
                    if (!is_string($q_val) || preg_match('/^[a-zA-Z0-9_-]{1,64}$/', $q_val) !== 1) {
                        return false;
                    }
                    if (isset($combined_params[$q_key]) && $combined_params[$q_key] !== $q_val) {
                        return false;
                    }
                    $combined_params[$q_key] = $q_val;
                }
            }

            $page = $combined_params['page'] ?? '';
            return in_array($page, self::ALLOWED_RESCUE_PAGES, true);
        }

        // B. Canonical read-only REST rescue routes
        if (str_ends_with($path, '/wp-json/webcare-pro-security/v1/rescue/status')
            || str_ends_with($path, '/wp-json/webcare-pro-security/v1/system/doctor')
        ) {
            $raw_query = (string) (wp_parse_url($uri, PHP_URL_QUERY) ?? '');
            if ($raw_query !== '') {
                parse_str($raw_query, $rest_params);
                foreach ($rest_params as $rk => $rv) {
                    if (!is_string($rk) || !in_array($rk, ['_locale'], true) || !is_string($rv)) {
                        return false;
                    }
                }
            }
            return true;
        }

        return false;
    }

    /**
     * Mandatory evaluators that must always be present in the runtime.
     */
    private const MANDATORY_EVALUATORS = [
        'WebCareProScanner\\Firewall\\Core\\AlwaysOnCoreGuard',
        'WebCareProScanner\\Firewall\\Core\\ExploitSignatureEngine',
    ];

    /**
     * Evaluate pipeline across active route class and compiled evaluators.
     *
     * @param RequestContext $ctx
     * @param array<string, mixed> $settings
     * @return WafVerdict|null First terminal verdict or null if passed.
     */
    public static function evaluate_pipeline(RequestContext $ctx, array $settings): ?WafVerdict {
        $route_class = RouteClassifier::classify([
            'REQUEST_URI'    => $ctx->uri,
            'REQUEST_METHOD' => $ctx->method,
        ]);
        $manifest = CompiledStackManifest::load_for_request();
        $route_evaluators = $manifest['routes'][$route_class->value] ?? self::MANDATORY_EVALUATORS;
        if (function_exists('apply_filters')) {
            $filtered_evals = apply_filters('webcareproscan_register_evaluators', $route_evaluators, $route_class, $ctx);
            if (is_array($filtered_evals)) {
                $route_evaluators = $filtered_evals;
            }
        }
        if (function_exists('do_action')) {
            do_action('webcareproscan_waf_before_evaluate', $ctx, $route_class);
        }

        // Verify mandatory evaluators are present in runtime and in the active route stack
        $is_admin_session = function_exists('current_user_can') && current_user_can('manage_options');
        foreach (self::MANDATORY_EVALUATORS as $mand_class) {
            if (!class_exists($mand_class)) {
                if ($is_admin_session) {
                    continue; // Never lock out authenticated administrators when a file is missing/quarantined
                }
                if (class_exists(FirewallEngine::class)) {
                    FirewallEngine::log_incident([
                        'id'          => 'WAF-REQUIRED-EVALUATOR-MISSING',
                        'name'        => 'Required Evaluator Missing Fail-Closed',
                        'category'    => 'System Integrity',
                        'description' => sprintf('Mandatory firewall evaluator "%s" is unavailable in runtime; route failed closed.', $mand_class),
                        'match_type'  => 'Missing Evaluator Guard',
                        'match_value' => $mand_class,
                        'payload'     => 'Route: ' . $route_class->value,
                    ], 'blocked');
                }
                return new WafVerdict(
                    'block',
                    'WAF-REQUIRED-EVALUATOR-MISSING',
                    sprintf('Mandatory firewall evaluator "%s" is unavailable in runtime.', $mand_class),
                    [
                        'category'    => 'System Integrity',
                        'status_code' => 503,
                    ]
                );
            }
            if (!is_array($route_evaluators) || !in_array($mand_class, $route_evaluators, true)) {
                if (class_exists(FirewallEngine::class)) {
                    FirewallEngine::log_incident([
                        'id'          => 'WAF-REQUIRED-EVALUATOR-MISSING',
                        'name'        => 'Required Evaluator Missing Fail-Closed',
                        'category'    => 'System Integrity',
                        'description' => sprintf('Mandatory firewall evaluator "%s" missing from route stack; route failed closed.', $mand_class),
                        'match_type'  => 'Missing Evaluator Guard',
                        'match_value' => $mand_class,
                        'payload'     => 'Route: ' . $route_class->value,
                    ], 'blocked');
                }
                return new WafVerdict(
                    'block',
                    'WAF-REQUIRED-EVALUATOR-MISSING',
                    sprintf('Mandatory firewall evaluator "%s" missing from route stack; route failed closed.', $mand_class),
                    [
                        'category'    => 'System Integrity',
                        'status_code' => 503,
                    ]
                );
            }
        }

        if (empty($route_evaluators) || !is_array($route_evaluators)) {
            return null;
        }

        $ecosystems = is_array($manifest['ecosystems'] ?? null) ? $manifest['ecosystems'] : [];

        foreach ($route_evaluators as $evaluator_class) {
            $meta = $manifest['evaluators'][$evaluator_class] ?? null;
            $failure_policy = $meta['failure_policy'] ?? \WebCareProScanner\Contracts\EvaluatorFailurePolicy::DegradedLog->value;
            $is_req = !empty($meta['required']) || in_array($evaluator_class, self::MANDATORY_EVALUATORS, true);

            // Dual-Axis Evaluator Selection:
            // Optional evaluators run ONLY when:
            // 1. Stack capability matches (if declared in capabilities)
            // 2. Canonical route class matches (if declared in route_classes)
            if (!$is_req && is_array($meta)) {
                $required_caps = $meta['capabilities'] ?? [];
                if (!empty($required_caps) && is_array($required_caps)) {
                    $has_all_caps = true;
                    foreach ($required_caps as $cap) {
                        if (empty($ecosystems[$cap])) {
                            $has_all_caps = false;
                            break;
                        }
                    }
                    if (!$has_all_caps) {
                        // Ecosystem capability missing on this site; skip without error
                        continue;
                    }
                }

                $target_routes = $meta['route_classes'] ?? [];
                if (!empty($target_routes) && is_array($target_routes)) {
                    if (!in_array($route_class->value, $target_routes, true)) {
                        // Current route class does not match evaluator scope; skip
                        continue;
                    }
                }
            }

            if (!class_exists($evaluator_class) || !empty($meta['missing'])) {
                if ($is_req || $failure_policy === \WebCareProScanner\Contracts\EvaluatorFailurePolicy::FailClosedRoute->value) {
                    if (class_exists(FirewallEngine::class)) {
                        FirewallEngine::log_incident([
                            'id'          => 'WAF-REQUIRED-EVALUATOR-MISSING',
                            'name'        => 'Required Evaluator Missing Fail-Closed',
                            'category'    => 'System Integrity',
                            'description' => sprintf('Required firewall evaluator "%s" is missing from runtime; route failed closed.', $evaluator_class),
                            'match_type'  => 'Missing Evaluator Guard',
                            'match_value' => $evaluator_class,
                            'payload'     => 'Route: ' . $route_class->value,
                        ], 'blocked');
                    }
                    return new WafVerdict(
                        'block',
                        'WAF-REQUIRED-EVALUATOR-MISSING',
                        sprintf('Required firewall evaluator "%s" is missing from runtime.', $evaluator_class),
                        [
                            'category'    => 'System Integrity',
                            'status_code' => 503,
                        ]
                    );
                }
                // Optional heuristic evaluator missing: record degraded log and continue safely
                if (class_exists(FirewallEngine::class)) {
                    FirewallEngine::log_incident([
                        'id'          => 'WAF-EVALUATOR-DEGRADED',
                        'name'        => 'Optional Evaluator Degraded',
                        'category'    => 'System Integrity',
                        'description' => sprintf('Optional evaluator class "%s" unavailable; degraded gracefully.', $evaluator_class),
                        'match_type'  => 'Degraded Log',
                        'match_value' => $evaluator_class,
                        'payload'     => 'Route: ' . $route_class->value,
                    ], 'detected');
                }
                continue;
            }

            // ExploitSignatureEngine evaluation branch
            if ($evaluator_class === ExploitSignatureEngine::class) {
                $match = ExploitSignatureEngine::evaluate_rules($settings, false, $ctx);
                if (is_array($match)) {
                    return new WafVerdict(
                        'block',
                        (string) ($match['id'] ?? 'WAF-EXPLOIT-SIG'),
                        (string) ($match['description'] ?? 'Exploit signature matched.'),
                        [
                            'category'    => (string) ($match['category'] ?? 'Exploit Signature'),
                            'status_code' => 403,
                        ]
                    );
                }
                continue;
            }

            // Instantiate or call evaluator if it implements WafEvaluatorInterface
            if (is_subclass_of($evaluator_class, WafEvaluatorInterface::class)) {
                try {
                    $evaluator = is_object($evaluator_class) ? $evaluator_class : new $evaluator_class();
                    $verdict = $evaluator->evaluate_runtime_request($ctx);
                    if ($verdict instanceof WafVerdict && function_exists('apply_filters')) {
                        $filtered_verdict = apply_filters('webcareproscan_waf_verdict', $verdict, $ctx, $evaluator);
                        $verdict          = ($filtered_verdict instanceof WafVerdict || $filtered_verdict === null) ? $filtered_verdict : $verdict;
                    }
                    if ($verdict instanceof WafVerdict) {
                        $action_val = $verdict->get_action_value();
                        if ($action_val === 'allow') {
                            // Non-terminal allow: this evaluator has no objection; continue evaluating remaining pipeline rules
                            continue;
                        }
                        if ($action_val === 'log_only') {
                            if (class_exists(FirewallEngine::class)) {
                                FirewallEngine::log_incident([
                                    'id'          => $verdict->ruleId,
                                    'name'        => $verdict->category . ' [Log Only]',
                                    'category'    => $verdict->category,
                                    'description' => $verdict->reason,
                                    'match_type'  => 'Virtual Patch Log Only',
                                    'match_value' => $verdict->ruleId,
                                    'payload'     => "Client IP: {$ctx->ip} URI: {$ctx->uri}",
                                    'sync_cloudflare' => false,
                                    'ban_ttl'         => 0,
                                ], 'detected');
                            }
                        } elseif (self::is_terminal_verdict($verdict)) {
                            $act_val = is_object($verdict->action) && property_exists($verdict->action, 'value')
                                ? (string) $verdict->action->value
                                : (string) $verdict->action;
                            if ($act_val === 'challenge_pow' && class_exists('\\WebCareProScanner\\Firewall\\BotReconDefense')) {
                                $pow_rule = [
                                    'id'          => $verdict->ruleId,
                                    'category'    => $verdict->category,
                                    'description' => $verdict->reason,
                                    'match_type'  => 'challenge_pow',
                                    'match_value' => $verdict->ruleId,
                                    'payload'     => "Client IP: {$ctx->ip} URI: {$ctx->uri}",
                                ];
                                $pow_disp = self::resolve_pow_challenge_disposition($ctx, $pow_rule, $settings);
                                if ($pow_disp !== 'challenge' && $pow_disp !== 'drill') {
                                    // Non-blocking PoW disposition: log telemetry and keep running downstream exploit evaluators.
                                    if ($pow_disp === 'observe_protected') {
                                        FirewallEngine::log_incident($pow_rule, 'monitored');
                                    } elseif ($pow_disp === 'bypass_learning') {
                                        if (class_exists('\\WebCareProScanner\\Firewall\\LearningModeEngine')) {
                                            \WebCareProScanner\Firewall\LearningModeEngine::record_threat_encountered(
                                                \WebCareProScanner\Firewall\LearningModeEngine::get_current_route_key()
                                            );
                                        }
                                        FirewallEngine::log_incident($pow_rule, 'detected');
                                    } elseif ($pow_disp === 'bypass_trust' || $pow_disp === 'bypass_allowlist') {
                                        FirewallEngine::log_incident($pow_rule, 'bypassed');
                                    }
                                    continue;
                                }
                            }
                            return $verdict;
                        }
                    }
                } catch (\Throwable $eval_err) {
                    // Check if evaluator failure occurred with active enforced custom rules
                    if (str_contains($evaluator_class, 'CustomRules') || str_contains($evaluator_class, 'AlwaysOnCoreGuard') || str_contains($evaluator_class, 'ModularFirewall')) {
                        if (class_exists('\\WebCareProScanner\\Firewall\\CustomRules\\ModularFirewallSynthesizer')
                            && \WebCareProScanner\Firewall\CustomRules\ModularFirewallSynthesizer::has_active_blocking_rules()
                        ) {
                            try {
                                if (class_exists('\\WebCareProScanner\\System\\AuditLogger')) {
                                    \WebCareProScanner\System\AuditLogger::log_operational('custom_rules_evaluator_degraded', [
                                        'evaluator' => $evaluator_class,
                                        'error'     => $eval_err->getMessage(),
                                        'file'      => $eval_err->getFile() . ':' . $eval_err->getLine(),
                                    ]);
                                }
                            } catch (\Throwable $ignore) {}
                            if (function_exists('set_transient')) {
                                set_transient('webcareproscan_custom_rules_degraded', [
                                    'time'      => time(),
                                    'evaluator' => $evaluator_class,
                                    'error'     => $eval_err->getMessage(),
                                ], 15 * 60);
                            }
                        }
                    }

                    if ($is_req || $failure_policy === \WebCareProScanner\Contracts\EvaluatorFailurePolicy::FailClosedRoute->value) {
                        throw $eval_err;
                    }
                    if (class_exists(FirewallEngine::class)) {
                        FirewallEngine::log_incident([
                            'id'          => 'WAF-EVALUATOR-ERROR',
                            'name'        => 'Evaluator Runtime Degradation',
                            'category'    => 'System Integrity',
                            'description' => sprintf('Evaluator "%s" threw error: %s', $evaluator_class, $eval_err->getMessage()),
                            'match_type'  => 'Degraded Log',
                            'match_value' => $evaluator_class,
                            'payload'     => $eval_err->getFile() . ':' . $eval_err->getLine(),
                        ], 'detected');
                    }
                }
            }
        }

        return null;
    }

    /**
     * Check if a WafVerdict represents a terminal action.
     */
    private static function is_terminal_verdict(WafVerdict $verdict): bool {
        return $verdict->is_terminal();
    }

    /**
     * Determine how a Proof-of-Work challenge verdict must be enforced after applying
     * Red Team drill tokens, scoped customer trust, IP/URL/admin allowlists, Learning Mode,
     * and already-cleared PoW cookies or active submissions.
     *
     * @param RequestContext       $ctx
     * @param array<string, mixed> $rule
     * @param array<string, mixed> $settings
     */
    public static function resolve_pow_challenge_disposition(RequestContext $ctx, array $rule, array $settings): string {
        $raw_drill = $ctx->queryParams['webcare_drill_token']
            ?? ($ctx->formParams['webcare_drill_token']
            ?? ($ctx->headers['x-webcare-drill-token']
            ?? ($ctx->server['HTTP_X_WEBCARE_DRILL_TOKEN'] ?? '')));
        $drill_token = is_scalar($raw_drill) ? sanitize_text_field((string) $raw_drill) : '';
        if ($drill_token !== ''
            && class_exists('\\WebCareProScanner\\Security\\AttackSimulationEngine')
            && \WebCareProScanner\Security\AttackSimulationEngine::verify_drill_token($drill_token)
        ) {
            return 'drill';
        }

        $rule_id_str = strtoupper(is_scalar($rule['id'] ?? '') ? (string) ($rule['id'] ?? '') : '');
        $clean_uri   = str_replace(["\0", "\r", "\n"], '', $ctx->uri);
        $clean_path  = (string) wp_parse_url($clean_uri, PHP_URL_PATH);
        $user_role   = '';
        if (function_exists('wp_get_current_user')) {
            $u = wp_get_current_user();
            if ($u && !empty($u->roles)) {
                $user_role = (string) reset($u->roles);
            }
        }

        // Scoped Customer Trust Suppression (PoW verdicts are non-exploit operational checks)
        if (class_exists(RescueAssistantManager::class)) {
            $raw_ajax_act   = $ctx->ajaxAction !== '' ? $ctx->ajaxAction : ($ctx->formParams['action'] ?? ($ctx->queryParams['action'] ?? ''));
            $ajax_act       = is_scalar($raw_ajax_act) ? sanitize_key((string) $raw_ajax_act) : '';
            $raw_rest_route = $ctx->queryParams['rest_route'] ?? '';
            $rest_route     = is_scalar($raw_rest_route) ? sanitize_text_field((string) $raw_rest_route) : '';
            $raw_param_key  = $rule['param_key'] ?? ($rule['target_param'] ?? '');
            $param_key      = is_scalar($raw_param_key) ? (string) $raw_param_key : '';
            if (RescueAssistantManager::is_rule_or_request_trusted(
                $rule_id_str,
                $clean_path ?: $clean_uri,
                $ajax_act,
                $rest_route,
                $ctx->method,
                $user_role,
                $param_key
            )) {
                return 'bypass_trust';
            }
        }

        // Authenticated Administrator & IP/URL/Targeted Allowlists
        if (FirewallEngine::is_authenticated_administrator()) {
            return 'bypass_allowlist';
        }

        $whitelist_ctx = AllowlistManager::check_ip_whitelist_context($ctx->ip, $settings, $rule);
        if (!empty($whitelist_ctx['is_whitelisted'])) {
            if (AllowlistManager::can_ip_whitelist_bypass_rule(
                !empty($whitelist_ctx['is_admin']),
                !empty($whitelist_ctx['full_bypass']),
                !empty($whitelist_ctx['rule_bypass']),
                false
            )) {
                return 'bypass_allowlist';
            }
        }

        if (!empty($settings['waf_whitelisted_urls']) && AllowlistManager::is_url_whitelisted($ctx->uri, (string) $settings['waf_whitelisted_urls'])) {
            return 'bypass_allowlist';
        }
        if (!empty($settings['waf_contact_support_url']) && AllowlistManager::is_configured_support_path($ctx->uri, (string) $settings['waf_contact_support_url'])) {
            return 'bypass_allowlist';
        }
        $targeted_raw = $settings['waf_targeted_allowlist_rules'] ?? '[]';
        $targeted     = is_array($targeted_raw) ? $targeted_raw : json_decode((string) $targeted_raw, true);
        if (!empty($targeted) && is_array($targeted)
            && AllowlistManager::match_targeted_allowlist_rule($ctx->uri, $ctx->userAgent, $ctx->ip, $ctx->method, $targeted) !== null
        ) {
            return 'bypass_allowlist';
        }

        if (class_exists('\\WebCareProScanner\\Firewall\\LearningModeEngine')
            && \WebCareProScanner\Firewall\LearningModeEngine::is_request_exempted($ctx->uri, (string) ($rule['id'] ?? ''))
        ) {
            return 'bypass_allowlist';
        }

        // Global & Per-Route Learning Mode
        $mode = (string) ($settings['waf_mode'] ?? 'enabled');
        if (class_exists('\\WebCareProScanner\\Firewall\\LearningModeEngine')
            && ($mode === 'learning' || !empty($settings['caf_adaptive_learning_mode']))
        ) {
            \WebCareProScanner\Firewall\LearningModeEngine::record_observation(
                $rule,
                $ctx->ip,
                $ctx->uri,
                array_merge($ctx->queryParams, $ctx->formParams)
            );
        }

        if ($mode === 'learning') {
            $graduated = class_exists('\\WebCareProScanner\\Firewall\\LearningModeEngine')
                && \WebCareProScanner\Firewall\LearningModeEngine::is_route_graduated();
            if (!$graduated) {
                return 'bypass_learning';
            }
        } elseif ($mode === 'enabled' && class_exists('\\WebCareProScanner\\Firewall\\LearningModeEngine')) {
            $route_key = \WebCareProScanner\Firewall\LearningModeEngine::get_current_route_key();
            $profiles  = get_option(\WebCareProScanner\Firewall\LearningModeEngine::OPTION_PROFILES, []);
            if (is_array($profiles) && \WebCareProScanner\Firewall\LearningModeEngine::is_forced_learning_active($profiles[$route_key] ?? [])) {
                return 'bypass_learning';
            }
        }

        // Clearance cookie or valid active PoW submission (header or POST form) must clear before logging a challenge
        if (class_exists('\\WebCareProScanner\\Firewall\\BotReconDefense')
            && (\WebCareProScanner\Firewall\BotReconDefense::has_valid_clearance_cookie($ctx->ip, $ctx->userAgent)
                || \WebCareProScanner\Firewall\BotReconDefense::verify_and_clear_pow_submission($ctx->ip, $ctx->userAgent))
        ) {
            return 'cleared_pow';
        }

        return \WebCareProScanner\Firewall\Evaluators\ProtocolAndBotEvaluator::is_interactive_challenge_excluded($ctx)
            ? 'observe_protected'
            : 'challenge';
    }

    /**
     * Enforce a Proof-of-Work challenge verdict through safety, Learning Mode, allowlist,
     * and PoW-clearance gates before logging or rendering an interstitial challenge.
     *
     * @param RequestContext       $ctx
     * @param array<string, mixed> $rule
     * @param string               $reason
     * @param array<string, mixed> $settings
     */
    private static function handle_pow_challenge_verdict(RequestContext $ctx, array $rule, string $reason, array $settings): void {
        $disposition = self::resolve_pow_challenge_disposition($ctx, $rule, $settings);

        if ($disposition === 'drill') {
            $raw_drill = $ctx->queryParams['webcare_drill_token']
                ?? ($ctx->formParams['webcare_drill_token']
                ?? ($ctx->headers['x-webcare-drill-token']
                ?? ($ctx->server['HTTP_X_WEBCARE_DRILL_TOKEN'] ?? '')));
            $drill_token = is_scalar($raw_drill) ? sanitize_text_field((string) $raw_drill) : '';
            \WebCareProScanner\Security\AttackSimulationEngine::record_intercept($drill_token, $rule, 429);
            header('X-WebCare-Drill-Intercepted: 1');
            header('X-WebCare-Drill-Rule-ID: ' . rawurlencode((string) ($rule['id'] ?? 'WAF-POW-CHALLENGE')));
            header('X-WebCare-Drill-Category: ' . rawurlencode((string) ($rule['category'] ?? 'WAF')));
            status_header(429);
            echo wp_json_encode([
                'success'     => false,
                'drill'       => true,
                'intercepted' => true,
                'rule_id'     => $rule['id'] ?? 'WAF-POW-CHALLENGE',
                'category'    => $rule['category'] ?? 'WAF',
                'status_code' => 429,
            ]);
            exit;
        }

        if ($disposition === 'bypass_trust' || $disposition === 'bypass_allowlist') {
            $log_telemetry = !array_key_exists('waf_whitelist_log_telemetry', $settings) || !empty($settings['waf_whitelist_log_telemetry']);
            if ($log_telemetry || $disposition === 'bypass_trust') {
                $bypass_rule = $rule;
                $suffix = $disposition === 'bypass_trust'
                    ? ' [Suppressed via Scoped Customer Trust Exemption]'
                    : ' [Bypassed via Allowlist Policy]';
                $bypass_rule['description'] = (string) ($rule['description'] ?? 'PoW challenge') . $suffix;
                FirewallEngine::log_incident($bypass_rule, 'bypassed');
            }
            return;
        }

        if ($disposition === 'bypass_learning') {
            if (class_exists('\\WebCareProScanner\\Firewall\\LearningModeEngine')) {
                \WebCareProScanner\Firewall\LearningModeEngine::record_threat_encountered(
                    \WebCareProScanner\Firewall\LearningModeEngine::get_current_route_key()
                );
            }
            FirewallEngine::log_incident($rule, 'detected');
            return;
        }

        if ($disposition === 'observe_protected') {
            FirewallEngine::log_incident($rule, 'monitored');
            return;
        }

        if ($disposition === 'cleared_pow') {
            return;
        }

        FirewallEngine::log_incident($rule, 'challenged');
        \WebCareProScanner\Firewall\BotReconDefense::render_pow_challenge($ctx->ip, $reason);
    }

    /**
     * Evaluate rules against active settings.
     *
     * @param array<string, mixed> $settings
     * @return array<string, mixed>|null
     */
    public static function evaluate_rules(array $settings, bool $is_complementary = false): ?array {
        return FirewallEngine::evaluate_rules($settings, $is_complementary);
    }
}
