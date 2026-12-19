<?php
declare(strict_types=1);

namespace WebCareProScanner\Core;

use WebCareProScanner\Contracts\EvaluatorFailurePolicy;
use WebCareProScanner\Contracts\RouteClass;
use WebCareProScanner\Contracts\SiteArchetype;
use WebCareProScanner\Firewall\CAF\BehaviorPackReader;
use WebCareProScanner\Firewall\FirewallEngine;
use WebCareProScanner\Firewall\MicroWafCompiler;
use WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine;
use WebCareProScanner\Scanner\SelectiveIntelSync;
use WebCareProScanner\Security\SecretVault;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * CompiledStackManifest
 *
 * Compiles site tech-stack profile and route-to-evaluator mappings into an
 * OPcache-resident PHP array at WP_CONTENT_DIR . '/webcare-waf/site-manifest.php'.
 *
 * Executes strictly on lifecycle hooks (activated_plugin, deactivated_plugin, switch_theme,
 * upgrader_process_complete, wp webcare waf compile). Never executes on live visitor requests.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class CompiledStackManifest {

    public const MANIFEST_FILENAME        = 'compiled-stack-manifest.json';
    public const OPTION_MANIFEST_HMAC     = 'webcareproscan_manifest_hmac';
    public const OPTION_MANIFEST_DEGRADED = 'webcareproscan_manifest_degraded';

    /**
     * Authoritative static registry of required evaluators.
     * Evaluators declared here MUST be present in the runtime. If any required evaluator
     * class is missing during compilation or execution, the pipeline fails closed.
     *
     * @var array<string, array{module_id: string, required: bool, failure_policy: string}>
     */
    public const EXPECTED_REQUIRED_EVALUATORS = [
        'WebCareProScanner\\Firewall\\Core\\AlwaysOnCoreGuard' => [
            'module_id'      => 'always-on-core-guard',
            'required'       => true,
            'failure_policy' => 'fail_closed_route',
        ],
        'WebCareProScanner\\Firewall\\Core\\ExploitSignatureEngine' => [
            'module_id'      => 'exploit-signature-engine',
            'required'       => true,
            'failure_policy' => 'fail_closed_route',
        ],
    ];

    /**
     * In-memory request cache to avoid duplicate file I/O and HMAC checks within the same request.
     *
     * @var array<string, mixed>|null
     */
    private static ?array $request_cache = null;

    /** @var array<string, mixed>|null */
    private static ?array $contracts_cache = null;

    /**
     * Tracks whether auto-heal recompile has already been attempted in the current request.
     */
    private static bool $recompiled_this_request = false;

    /**
     * Get the absolute path to the compiled site manifest.
     */
    public static function get_manifest_path(): string {
        $storage_dir = PrivacyGate::resolve_storage_root(false);
        if ($storage_dir === '') {
            return '';
        }

        return wp_normalize_path(trailingslashit($storage_dir) . self::MANIFEST_FILENAME);
    }

    /**
     * Compile and write the OPcache-resident site manifest.
     *
     * @return array{success: bool, path: string, message: string}
     */
    public static function compile(): array {
        $result = self::compile_internal();
        if (!empty($result['success'])) {
            RuntimeSqlRaspEngine::delete_internal_option(self::OPTION_MANIFEST_DEGRADED);
            if (
                class_exists(\WebCareProScanner\Advisor\SiteSurfaceGraphBuilder::class)
                && !(function_exists('doing_action') && doing_action('upgrader_process_complete'))
            ) {
                $build_surface_graph = static function (): void {
                    try {
                        \WebCareProScanner\Advisor\SiteSurfaceGraphBuilder::build(true);
                    } catch (\Throwable $error) {
                        // Third-party registry hooks must not abort manifest compilation.
                    }
                };
                if (did_action('wp_loaded')) {
                    $build_surface_graph();
                } else {
                    add_action('wp_loaded', $build_surface_graph);
                }
            }
        } else {
            self::record_degraded((string) ($result['message'] ?? 'Stack manifest compilation failed.'), true);
        }
        return $result;
    }

    /**
     * Persist a manifest degradation alert and emit an operational audit log entry when warranted.
     */
    private static function record_degraded(string $reason, bool $emit_audit = false): void {
        if (!function_exists('update_option')) {
            return;
        }
        $clean_reason = function_exists('sanitize_text_field') ? sanitize_text_field($reason) : $reason;
        $existing     = function_exists('get_option') ? get_option(self::OPTION_MANIFEST_DEGRADED, null) : null;
        $recent_same  = is_array($existing)
            && ($existing['reason'] ?? '') === $clean_reason
            && (time() - (int) ($existing['time'] ?? 0)) < 60;

        if (!$recent_same) {
            RuntimeSqlRaspEngine::update_internal_option(self::OPTION_MANIFEST_DEGRADED, [
                'time'   => time(),
                'reason' => $clean_reason,
            ], false);
        }

        if ($emit_audit && class_exists('\\WebCareProScanner\\System\\AuditLogger')) {
            \WebCareProScanner\System\AuditLogger::log_operational('manifest_compile_failed', [
                'reason' => $clean_reason,
                'path'   => self::get_manifest_path(),
            ]);
        }
    }

    /**
     * Internal manifest compiler implementation.
     *
     * @return array{success: bool, path: string, message: string}
     */
    private static function compile_internal(): array {
        self::$request_cache   = null;
        self::$contracts_cache = null;
        $storage_dir = PrivacyGate::resolve_storage_root(true);
        if ($storage_dir === '') {
            return ['success' => false, 'message' => __('Private storage is unavailable. Check the WordPress uploads directory.', 'webcare-pro-security')];
        }

        if (method_exists(PrivacyGate::class, 'ensure_protected_dir')) {
            PrivacyGate::ensure_protected_dir($storage_dir);
        } elseif (class_exists(\WebCareProScanner\Firewall\Core\WafVaultManager::class) && method_exists(\WebCareProScanner\Firewall\Core\WafVaultManager::class, 'ensure_subdir_secured')) {
            \WebCareProScanner\Firewall\Core\WafVaultManager::ensure_subdir_secured($storage_dir);
        } elseif (!is_dir($storage_dir)) {
            wp_mkdir_p($storage_dir);
        }
        self::align_web_ownership($storage_dir);

        $active_plugins = (array) get_option('active_plugins', []);
        if (function_exists('is_multisite') && is_multisite()) {
            $sitewide_plugins = array_keys((array) get_site_option('active_sitewide_plugins', []));
            $active_plugins = array_values(array_unique(array_merge($active_plugins, $sitewide_plugins)));
        }

        // Invalidate transient cache cleanly on manifest compile without unconditionally loading affiliate runtime
        delete_transient('webcareproscan_affiliate_detected_stack');

        // Detect ecosystems using strict directory-segment plugin matching (never bare substring checks)
        $has_woo = self::plugins_match_any($active_plugins, [
            'woocommerce/',
            'woocommerce-subscriptions/',
            'woocommerce-memberships/',
            'woo-gutenberg-products-block/',
        ]) || class_exists('WooCommerce', false);
        $has_edd = self::plugins_match_any($active_plugins, [
            'easy-digital-downloads/',
            'easy-digital-downloads-pro/',
            'surecart/',
            'fluent-cart/',
            'wp-easycart/',
        ]);
        $has_commerce = $has_woo || $has_edd;
        $has_lms = self::plugins_match_any($active_plugins, [
            'sfwd-lms/',
            'learndash/',
            'memberpress/',
            'lifterlms/',
            'simple-membership/',
            'ultimate-member/',
            'paid-memberships-pro/',
            'paid-member-subscriptions/',
            'restrict-content-pro/',
            'armember/',
            'tutor/',
            'tutor-pro/',
            'woocommerce-memberships/',
        ]);
        $has_graphql = self::plugins_match_any($active_plugins, [
            'wp-graphql/',
            'wp-graphql-woocommerce/',
            'wpgraphql-acf/',
        ]) || function_exists('graphql');

        $has_affiliate = defined('AFFILIATEWP_VERSION') || defined('SLICEWP_VERSION') || defined('SOLID_AFFILIATE_VERSION') || defined('EASY_AFFILIATE_VERSION') || defined('UAP_PATH') || defined('YITH_WCAF_VERSION');
        if (!$has_affiliate) {
            foreach ($active_plugins as $plugin_file) {
                if (is_string($plugin_file) && self::matches_affiliate_plugin_slug($plugin_file)) {
                    $has_affiliate = true;
                    break;
                }
            }
        }
        if (!$has_affiliate && function_exists('wp_get_theme')) {
            $theme = wp_get_theme();
            if ($theme->exists()) {
                $theme_blob = strtolower((string) $theme->get_template() . ' ' . (string) $theme->get_stylesheet() . ' ' . (string) $theme->get('Name'));
                if (preg_match('/(?:affiliate|rehub|couponxl|kupon|affiliatetheme|bluchic|price-comparison)/i', $theme_blob)) {
                    $has_affiliate = true;
                }
            }
        }

        // Determine Site Archetype
        $archetype = SiteArchetype::Editorial;
        if ($has_commerce && $has_lms) {
            $archetype = SiteArchetype::Hybrid;
        } elseif ($has_commerce) {
            $archetype = SiteArchetype::Commerce;
        } elseif ($has_lms) {
            $archetype = SiteArchetype::Membership;
        } elseif ($has_graphql) {
            $archetype = SiteArchetype::HeadlessApi;
        }

        // Dynamic localized commerce paths detection
        $commerce_slugs = ['checkout', 'cart'];
        $membership_slugs = ['my-account', 'account', 'portal', 'membership'];
        if ($has_woo && function_exists('wc_get_page_id')) {
            $checkout_id = wc_get_page_id('checkout');
            if ($checkout_id > 0 && function_exists('get_post_field')) {
                $checkout_slug = (string) get_post_field('post_name', $checkout_id);
                if ($checkout_slug !== '') {
                    $commerce_slugs[] = $checkout_slug;
                }
            }
            $cart_id = wc_get_page_id('cart');
            if ($cart_id > 0 && function_exists('get_post_field')) {
                $cart_slug = (string) get_post_field('post_name', $cart_id);
                if ($cart_slug !== '') {
                    $commerce_slugs[] = $cart_slug;
                }
            }
            $myaccount_id = wc_get_page_id('myaccount');
            if ($myaccount_id > 0 && function_exists('get_post_field')) {
                $myaccount_slug = (string) get_post_field('post_name', $myaccount_id);
                if ($myaccount_slug !== '') {
                    $membership_slugs[] = $myaccount_slug;
                }
            }
        }
        $commerce_slugs = array_values(array_unique($commerce_slugs));
        $membership_slugs = array_values(array_unique($membership_slugs));

        // Build route-to-evaluator mappings
        $routes = [
            RouteClass::PublicGet->value => [
                'WebCareProScanner\\Firewall\\Core\\AlwaysOnCoreGuard',
                'WebCareProScanner\\Firewall\\Core\\ExploitSignatureEngine',
                'WebCareProScanner\\Firewall\\Evaluators\\ProtocolAndBotEvaluator',
                'WebCareProScanner\\Firewall\\BotReconDefense',
                'WebCareProScanner\\Firewall\\Evaluators\\AiAgentBehaviorEvaluator',
                'WebCareProScanner\\Firewall\\Evaluators\\WordPress72SurfaceEvaluator',
            ],
            RouteClass::PublicMutation->value => [
                'WebCareProScanner\\Firewall\\Core\\AlwaysOnCoreGuard',
                'WebCareProScanner\\Firewall\\Core\\ExploitSignatureEngine',
                'WebCareProScanner\\Firewall\\Evaluators\\ProtocolAndBotEvaluator',
                'WebCareProScanner\\Firewall\\Evaluators\\CommerceAndUploadEvaluator',
                'WebCareProScanner\\Firewall\\BotReconDefense',
                'WebCareProScanner\\Firewall\\Evaluators\\AiAgentBehaviorEvaluator',
                'WebCareProScanner\\Firewall\\NextGen\\RuntimeSqlRaspEngine',
            ],
            RouteClass::Commerce->value => [
                'WebCareProScanner\\Firewall\\Core\\AlwaysOnCoreGuard',
                'WebCareProScanner\\Firewall\\Core\\ExploitSignatureEngine',
                'WebCareProScanner\\Firewall\\Evaluators\\ProtocolAndBotEvaluator',
                'WebCareProScanner\\Firewall\\Evaluators\\CommerceAndUploadEvaluator',
                'WebCareProScanner\\Firewall\\Evaluators\\AiAgentBehaviorEvaluator',
                'WebCareProScanner\\Firewall\\Core\\CommerceSessionGuard',
                'WebCareProScanner\\Firewall\\Core\\CommerceVelocityGuard',
            ],
            RouteClass::Membership->value => [
                'WebCareProScanner\\Firewall\\Core\\AlwaysOnCoreGuard',
                'WebCareProScanner\\Firewall\\Core\\ExploitSignatureEngine',
                'WebCareProScanner\\Firewall\\Evaluators\\ProtocolAndBotEvaluator',
                'WebCareProScanner\\Auth\\SessionSentinel',
                'WebCareProScanner\\Firewall\\NextGen\\RuntimeSqlRaspEngine',
            ],
            RouteClass::AuthLogin->value => [
                'WebCareProScanner\\Firewall\\Core\\AlwaysOnCoreGuard',
                'WebCareProScanner\\Firewall\\Core\\ExploitSignatureEngine',
                'WebCareProScanner\\Firewall\\Evaluators\\ProtocolAndBotEvaluator',
                'WebCareProScanner\\Firewall\\Evaluators\\AuthAndAjaxSurfaceEvaluator',
                'WebCareProScanner\\Auth\\WebAuthnManager',
            ],
            RouteClass::RestApi->value => [
                'WebCareProScanner\\Firewall\\Core\\AlwaysOnCoreGuard',
                'WebCareProScanner\\Firewall\\Core\\ExploitSignatureEngine',
                'WebCareProScanner\\Firewall\\Evaluators\\ProtocolAndBotEvaluator',
                'WebCareProScanner\\Firewall\\Evaluators\\CommerceAndUploadEvaluator',
                'WebCareProScanner\\Firewall\\NextGen\\RuntimeSqlRaspEngine',
                'WebCareProScanner\\Firewall\\NextGen\\ResponseDlpSentinel',
                'WebCareProScanner\\Firewall\\NextGen\\AbilitiesApiShield',
            ],
            RouteClass::GraphQL->value => [
                'WebCareProScanner\\Firewall\\Core\\AlwaysOnCoreGuard',
                'WebCareProScanner\\Firewall\\Core\\ExploitSignatureEngine',
                'WebCareProScanner\\Firewall\\Evaluators\\ProtocolAndBotEvaluator',
                'WebCareProScanner\\Firewall\\NextGen\\ModernApiShield',
                'WebCareProScanner\\Firewall\\NextGen\\AbilitiesApiShield',
            ],
            RouteClass::AdminAjax->value => [
                'WebCareProScanner\\Firewall\\Core\\AlwaysOnCoreGuard',
                'WebCareProScanner\\Firewall\\Core\\ExploitSignatureEngine',
                'WebCareProScanner\\Firewall\\Evaluators\\ProtocolAndBotEvaluator',
                'WebCareProScanner\\Firewall\\Evaluators\\CommerceAndUploadEvaluator',
                'WebCareProScanner\\Firewall\\Evaluators\\AuthAndAjaxSurfaceEvaluator',
                'WebCareProScanner\\Firewall\\NextGen\\RuntimeSqlRaspEngine',
            ],
            RouteClass::AdminUi->value => [
                'WebCareProScanner\\Firewall\\Core\\AlwaysOnCoreGuard',
                'WebCareProScanner\\Firewall\\Core\\ExploitSignatureEngine',
                'WebCareProScanner\\Firewall\\Evaluators\\ProtocolAndBotEvaluator',
                'WebCareProScanner\\Firewall\\Evaluators\\CommerceAndUploadEvaluator',
                'WebCareProScanner\\Firewall\\Evaluators\\AuthAndAjaxSurfaceEvaluator',
            ],
        ];

        // Zero-waste conditional capability registration: attach AffiliateShieldEvaluator ONLY when affiliate stack is active
        if ($has_affiliate) {
            foreach ([
                RouteClass::PublicGet->value,
                RouteClass::PublicMutation->value,
                RouteClass::Commerce->value,
                RouteClass::RestApi->value,
                RouteClass::AdminAjax->value,
            ] as $aff_route) {
                $routes[$aff_route][] = 'WebCareProScanner\\Firewall\\Evaluators\\AffiliateShieldEvaluator';
            }
        }

        // Custom evaluator registration hook for developers via policy
        if (function_exists('apply_filters')) {
            $filtered_routes = apply_filters('webcareproscan_waf_manifest_routes', $routes, $archetype);
            if (is_array($filtered_routes)) {
                // Sanitize route mappings: ensure only valid class names are accepted
                foreach ($filtered_routes as $r_key => $evaluators) {
                    if (is_array($evaluators)) {
                        $sanitized_evals = [];
                        foreach ($evaluators as $eval_cls) {
                            if (is_string($eval_cls) && preg_match('/^[a-zA-Z0-9_\\\\]+$/', $eval_cls)) {
                                $sanitized_evals[] = $eval_cls;
                            }
                        }
                        // Non-negotiable invariant: Always preserve AlwaysOnCoreGuard & ExploitSignatureEngine in every route stack
                        $core_exploit_engine = 'WebCareProScanner\\Firewall\\Core\\ExploitSignatureEngine';
                        $always_on_guard     = 'WebCareProScanner\\Firewall\\Core\\AlwaysOnCoreGuard';
                        if (!in_array($core_exploit_engine, $sanitized_evals, true)) {
                            array_unshift($sanitized_evals, $core_exploit_engine);
                        }
                        if (!in_array($always_on_guard, $sanitized_evals, true)) {
                            array_unshift($sanitized_evals, $always_on_guard);
                        }
                        $routes[$r_key] = $sanitized_evals;
                    }
                }
            }
        }

        $caf_contracts = self::compile_caf_contracts($active_plugins);

        $manifest_data = [
            'plugin_version'           => defined('WEBCAREPROSCAN_VERSION') ? WEBCAREPROSCAN_VERSION : '0.0.0',
            'required_evaluators_hash' => hash('sha256', implode('|', array_keys(self::EXPECTED_REQUIRED_EVALUATORS))),
            'compiled_at'              => time(),
            'compiled_at_gmt'          => gmdate('Y-m-d H:i:s'),
            'archetype'                => $archetype->value,
            'ecosystems'               => [
                'woocommerce' => $has_woo,
                'commerce'    => $has_commerce,
                'lms'         => $has_lms,
                'graphql'     => $has_graphql,
                'affiliate'   => $has_affiliate,
            ],
            'commerce_slugs'   => $commerce_slugs,
            'membership_slugs' => $membership_slugs,
            'routes'           => $routes,
            'evaluators'       => self::compile_evaluator_metadata($routes),
            'caf_contracts'    => $caf_contracts,
        ];

        // Serialize strictly as data-only JSON (never write executable PHP files into storage)
        $json_content = wp_json_encode($manifest_data, JSON_UNESCAPED_SLASHES);
        if (!is_string($json_content) || $json_content === '') {
            return [
                'success' => false,
                'path'    => self::get_manifest_path(),
                'message' => 'Failed to JSON-encode site manifest data.',
            ];
        }

        $target_file = self::get_manifest_path();
        $temp_file = $target_file . '.tmp.' . bin2hex(random_bytes(8));

        if (file_put_contents($temp_file, $json_content, LOCK_EX) === false) {
            return [
                'success' => false,
                'path'    => $target_file,
                'message' => 'Failed to write temporary site manifest file.',
            ];
        }

        // phpcs:disable WordPress.WP.AlternativeFunctions.rename_rename, WordPress.WP.AlternativeFunctions.unlink_unlink, WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        if (!@chmod($temp_file, 0600)) {
            if (function_exists('wp_delete_file')) {
                wp_delete_file($temp_file);
            } else {
                @unlink($temp_file);
            }
            return [
                'success' => false,
                'path'    => $target_file,
                'message' => 'Failed to restrict temporary site manifest permissions.',
            ];
        }
        if (!rename($temp_file, $target_file)) {
            if (function_exists('wp_delete_file')) {
                wp_delete_file($temp_file);
            } else {
                @unlink($temp_file);
            }
            return [
                'success' => false,
                'path'    => $target_file,
                'message' => 'Failed to atomically deploy site manifest file.',
            ];
        }

        self::align_web_ownership($target_file);
        // phpcs:enable

        // Store HMAC signature with fail-closed key derivation
        $secret_key = class_exists(\WebCareProScanner\Vault\SecretVault::class)
            ? \WebCareProScanner\Vault\SecretVault::deriveSubkey('compiled_stack_manifest_hmac_v1')
            : (class_exists(SecretVault::class) ? hash_hkdf('sha256', SecretVault::get_key(), 32, 'webcare-pro-security:compiled_stack_manifest_hmac_v1') : (defined('AUTH_KEY') && AUTH_KEY !== '' ? hash_hkdf('sha256', AUTH_KEY, 32, 'webcare-pro-security:compiled_stack_manifest_hmac_v1') : ''));
        if ($secret_key === '') {
            return [
                'success' => false,
                'path'    => $target_file,
                'message' => 'Cryptographic secret key unavailable for manifest signing.',
            ];
        }

        $hmac = hash_hmac('sha256', $json_content, $secret_key);
        if (!RuntimeSqlRaspEngine::update_internal_option(self::OPTION_MANIFEST_HMAC, $hmac, false)) {
            // Check if option was already set to this exact value
            if (get_option(self::OPTION_MANIFEST_HMAC) !== $hmac) {
                return [
                    'success' => false,
                    'path'    => $target_file,
                    'message' => 'Failed to persist cryptographic HMAC option.',
                ];
            }
        }

        // Verification check: confirm readable data-only JSON
        $test_raw = (string) @file_get_contents($target_file);
        $test_load = ($test_raw !== '' && json_validate($test_raw)) ? json_decode($test_raw, true) : null;
        if (!is_array($test_load) || empty($test_load['archetype'])) {
            return [
                'success' => false,
                'path'    => $target_file,
                'message' => 'Compiled manifest self-verification test read failed.',
            ];
        }

        self::$request_cache   = null;
        self::$contracts_cache = null;

        return [
            'success' => true,
            'path'    => $target_file,
            'message' => 'WebCare Compiled Stack Manifest successfully compiled.',
        ];
    }

    /**
     * Compile evaluator metadata for all registered evaluator classes in routes.
     *
     * @param array<string, array<int, string>> $routes
     * @return array<string, array{module_id: string, required: bool, failure_policy: string, capabilities: array<string>}>
     */
    public static function compile_evaluator_metadata(array $routes): array {
        $metadata = [];
        $all_classes = [];
        foreach ($routes as $route_evals) {
            foreach ($route_evals as $cls) {
                $all_classes[$cls] = true;
            }
        }

        // Ensure all authoritative expected required evaluators are accounted for
        foreach (self::EXPECTED_REQUIRED_EVALUATORS as $req_class => $req_meta) {
            $all_classes[$req_class] = true;
        }

        foreach (array_keys($all_classes) as $class_name) {
            $expected_req = self::EXPECTED_REQUIRED_EVALUATORS[$class_name] ?? null;

            if (!class_exists($class_name)) {
                // If this is a declared required evaluator, never skip! Record as missing and fail closed.
                if ($expected_req !== null || (isset($metadata[$class_name]) && !empty($metadata[$class_name]['required']))) {
                    $metadata[$class_name] = [
                        'module_id'      => $expected_req['module_id'] ?? sanitize_key(basename(str_replace('\\', '/', $class_name))),
                        'required'       => true,
                        'failure_policy' => $expected_req['failure_policy'] ?? \WebCareProScanner\Contracts\EvaluatorFailurePolicy::FailClosedRoute->value,
                        'capabilities'   => [],
                        'route_classes'  => [],
                        'missing'        => true,
                    ];
                }
                continue;
            }

            if (is_subclass_of($class_name, \WebCareProScanner\Contracts\WafEvaluatorInterface::class)) {
                try {
                    $ref = new \ReflectionClass($class_name);
                    if (!$ref->isAbstract()) {
                        $instance = new $class_name();
                        $target_routes = [];
                        foreach ($instance->get_route_classes() as $rc) {
                            $target_routes[] = $rc instanceof RouteClass ? $rc->value : (string) $rc;
                        }
                        $metadata[$class_name] = [
                            'module_id'      => $instance->get_module_id(),
                            'required'       => $instance->is_required(),
                            'failure_policy' => $instance->get_failure_policy()->value,
                            'capabilities'   => $instance->get_required_capabilities(),
                            'route_classes'  => $target_routes,
                        ];
                    }
                } catch (\Throwable $e) {
                    $is_expected_req = isset(self::EXPECTED_REQUIRED_EVALUATORS[$class_name]);
                    $metadata[$class_name] = [
                        'module_id'      => sanitize_key(basename(str_replace('\\', '/', $class_name))),
                        'required'       => $is_expected_req,
                        'failure_policy' => $is_expected_req
                            ? \WebCareProScanner\Contracts\EvaluatorFailurePolicy::FailClosedRoute->value
                            : \WebCareProScanner\Contracts\EvaluatorFailurePolicy::DegradedLog->value,
                        'capabilities'   => [],
                        'route_classes'  => [],
                    ];
                }
            } else {
                // Non-WafEvaluatorInterface legacy / specialized class
                $metadata[$class_name] = [
                    'module_id'      => sanitize_key(basename(str_replace('\\', '/', $class_name))),
                    'required'       => false,
                    'failure_policy' => \WebCareProScanner\Contracts\EvaluatorFailurePolicy::DegradedLog->value,
                    'capabilities'   => [],
                    'route_classes'  => [],
                ];
            }
        }

        return $metadata;
    }

    /**
     * Load the compiled manifest array with OPcache and HMAC verification.
     * Enforces strict fail-closed security: requires non-empty HMAC and rejects tampered files.
     *
     * @param bool $auto_compile Whether missing/corrupted manifests should auto-compile on read.
     *                           Read-only diagnostics should pass false to avoid masking degraded flags.
     * @return array<string, mixed>
     */
    public static function load(bool $auto_compile = true, bool $diagnostic_read = true): array {
        $cached_needs_caf_upgrade = self::$request_cache !== null
            && !self::$recompiled_this_request
            && !array_key_exists('caf_contracts', self::$request_cache);
        if ($auto_compile && self::$request_cache !== null && !$cached_needs_caf_upgrade) {
            return self::$request_cache;
        }

        $path = self::get_manifest_path();
        if (!file_exists($path)) {
            if (!$auto_compile) {
                return [];
            }
            // Lazy compile once if missing
            $compile_res = self::compile();
            if (empty($compile_res['success'])) {
                self::$request_cache = [];
                return [];
            }
        }

        if (!file_exists($path)) {
            if ($auto_compile) {
                self::$request_cache = [];
            }
            return [];
        }

        $content = (string) @file_get_contents($path);
        if ($content === '') {
            if ($auto_compile) {
                self::record_degraded('Compiled stack manifest file is unreadable or empty.');
                self::$request_cache = [];
            }
            return [];
        }

        $stored_hmac = (string) get_option(self::OPTION_MANIFEST_HMAC, '');
        $secret_key = class_exists(\WebCareProScanner\Vault\SecretVault::class)
            ? \WebCareProScanner\Vault\SecretVault::deriveSubkey('compiled_stack_manifest_hmac_v1')
            : (class_exists(SecretVault::class) ? hash_hkdf('sha256', SecretVault::get_key(), 32, 'webcare-pro-security:compiled_stack_manifest_hmac_v1') : (defined('AUTH_KEY') && AUTH_KEY !== '' ? hash_hkdf('sha256', AUTH_KEY, 32, 'webcare-pro-security:compiled_stack_manifest_hmac_v1') : ''));
        if ($secret_key === '') {
            if ($auto_compile) {
                self::record_degraded('Secret key unavailable for verifying compiled stack manifest HMAC.');
                self::$request_cache = [];
            }
            return [];
        }

        // Fail-closed 1: Missing stored HMAC indicates corruption or tampering
        if ($stored_hmac === '') {
            if (class_exists('\\WebCareProScanner\\System\\AuditLogger')) {
                \WebCareProScanner\System\AuditLogger::log_operational('stack_manifest_hmac_missing', ['path' => basename($path)]);
            }
            if (!$auto_compile) {
                return [];
            }
            $compile_res = self::compile();
            if (empty($compile_res['success'])) {
                self::$request_cache = [];
                return [];
            }
            $stored_hmac = (string) get_option(self::OPTION_MANIFEST_HMAC, '');
            $content = (string) @file_get_contents($path);
        }

        $expected = hash_hmac('sha256', $content, $secret_key);
        if (!hash_equals($expected, $stored_hmac)) {
            if (class_exists('\\WebCareProScanner\\System\\AuditLogger')) {
                \WebCareProScanner\System\AuditLogger::log_operational('stack_manifest_tamper_detected', ['path' => basename($path)]);
            }
            if (!$auto_compile) {
                return [];
            }
            // Tampering detected: record alert before attempting clean recompilation
            $compile_res = self::compile();
            if (empty($compile_res['success'])) {
                // Fail closed immediately; never execute tampered PHP artifact
                self::$request_cache = [];
                return [];
            }
            $content = (string) @file_get_contents($path);
            $stored_hmac = (string) get_option(self::OPTION_MANIFEST_HMAC, '');
            if (!hash_equals(hash_hmac('sha256', $content, $secret_key), $stored_hmac)) {
                self::$request_cache = [];
                return [];
            }
        }

        $data = json_validate($content) ? json_decode($content, true) : null;
        $result = is_array($data) ? $data : [];

        // Upgrade-Safe Stale-Manifest Auto-Heal:
        // If manifest version or required evaluators registry does not match current code, auto-recompile once.
        if ($auto_compile && !self::$recompiled_this_request && !empty($result)) {
            $current_version = defined('WEBCAREPROSCAN_VERSION') ? WEBCAREPROSCAN_VERSION : '0.0.0';
            $current_hash    = hash('sha256', implode('|', array_keys(self::EXPECTED_REQUIRED_EVALUATORS)));

            $manifest_version = (string) ($result['plugin_version'] ?? '');
            $manifest_hash    = (string) ($result['required_evaluators_hash'] ?? '');

            if ($manifest_version !== $current_version || $manifest_hash !== $current_hash || !array_key_exists('caf_contracts', $result)) {
                self::$recompiled_this_request = true;
                $compile_res = self::compile();
                if (!empty($compile_res['success'])) {
                    $fresh_raw = (string) @file_get_contents(self::get_manifest_path());
                    $fresh_data = ($fresh_raw !== '' && json_validate($fresh_raw)) ? json_decode($fresh_raw, true) : null;
                    if (is_array($fresh_data)) {
                        $result = $fresh_data;
                        self::$contracts_cache = null;
                    }
                }
            }
        }

        if ($auto_compile) {
            self::$request_cache = $result;
        }
        return $result;
    }

    public static function load_for_request(): array {
        return self::$request_cache ??= self::load(false, false);
    }

    /**
     * Reset in-memory request cache (primarily for deterministic unit test isolation).
     */
    public static function reset_request_cache(): void {
        self::$request_cache           = null;
        self::$recompiled_this_request = false;
    }

    /**
     * Align directory/artifact ownership to the site's PHP execution owner via MicroWafCompiler when running as root.
     */
    private static function align_web_ownership(string $path): void {
        if (class_exists(MicroWafCompiler::class)) {
            MicroWafCompiler::align_web_ownership($path);
        }
    }

    /**
     * Check whether a plugin basename refers to WebCare Pro Security itself.
     */
    private static function is_self_plugin(string $plugin_file): bool {
        if ($plugin_file === '') {
            return false;
        }
        if (defined('WEBCAREPROSCAN_FILE') && function_exists('plugin_basename')) {
            return $plugin_file === plugin_basename(WEBCAREPROSCAN_FILE);
        }
        return $plugin_file === 'webcare-pro-security/webcare-pro-security.php'
            || str_ends_with($plugin_file, '/webcare-pro-security.php');
    }

    /**
     * Recompile manifest on plugin lifecycle transitions except self-deactivation/deletion.
     */
    public static function handle_plugin_lifecycle(mixed $plugin_file = ''): void {
        $hook = function_exists('current_filter') ? (string) current_filter() : '';
        if (
            in_array($hook, ['deactivated_plugin', 'deleted_plugin'], true)
            && is_string($plugin_file)
            && self::is_self_plugin($plugin_file)
        ) {
            return;
        }

        self::compile();
    }

    /**
     * Strictly match a WordPress plugin basename against a directory-prefix or exact file pattern
     * using first directory-segment boundaries (never raw substring matches like str_contains).
     */
    public static function plugin_matches_pattern(string $plugin_file, string $pattern): bool {
        $norm_plugin  = ltrim(strtolower(str_replace('\\', '/', trim($plugin_file))), '/');
        $norm_pattern = ltrim(strtolower(str_replace('\\', '/', trim($pattern))), '/');
        if ($norm_plugin === '' || $norm_pattern === '') {
            return false;
        }

        $segments   = explode('/', $norm_plugin);
        $plugin_dir = count($segments) > 1 ? $segments[0] : '';

        if (str_ends_with($norm_pattern, '/')) {
            $target_dir = rtrim($norm_pattern, '/');
            if ($target_dir === '') {
                return false;
            }
            return $plugin_dir === $target_dir || $norm_plugin === $target_dir;
        }

        if (str_contains($norm_pattern, '/') || str_ends_with($norm_pattern, '.php')) {
            return $norm_plugin === $norm_pattern;
        }

        if ($plugin_dir !== '') {
            return $plugin_dir === $norm_pattern;
        }

        return pathinfo($norm_plugin, PATHINFO_FILENAME) === $norm_pattern;
    }

    /**
     * Check whether any active plugin matches at least one strict directory/file pattern.
     *
     * @param array<int, mixed> $active_plugins
     * @param array<int, string> $patterns
     */
    public static function plugins_match_any(array $active_plugins, array $patterns): bool {
        foreach ($active_plugins as $plugin_file) {
            if (!is_string($plugin_file) || $plugin_file === '') {
                continue;
            }
            foreach ($patterns as $pattern) {
                if (is_string($pattern) && self::plugin_matches_pattern($plugin_file, $pattern)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Match known or cleanly named affiliate plugins strictly by directory slug/filename
     * while rejecting negated slugs such as "not-affiliate/plugin.php".
     */
    public static function matches_affiliate_plugin_slug(string $plugin_file): bool {
        $known_patterns = [
            'affiliate-wp/',
            'slicewp/',
            'solid-affiliate/',
            'easy-affiliate/',
            'indeed-affiliate-pro/',
            'yith-woocommerce-affiliates/',
            'coupon-affiliates/',
            'post-affiliate-pro/',
            'thirstyaffiliates/',
            'pretty-link/',
        ];
        foreach ($known_patterns as $pattern) {
            if (self::plugin_matches_pattern($plugin_file, $pattern)) {
                return true;
            }
        }

        $norm     = ltrim(strtolower(str_replace('\\', '/', trim($plugin_file))), '/');
        $segments = explode('/', $norm);
        $slug     = count($segments) > 1 ? $segments[0] : pathinfo($norm, PATHINFO_FILENAME);
        if ($slug === '' || preg_match('/^(?:not|no|anti|fake|dummy|mock)[-_]/', $slug) === 1) {
            return false;
        }

        return str_starts_with($slug, 'affiliatewp-')
            || str_starts_with($slug, 'affiliate-wp-')
            || preg_match('/(?:^|[-_])affiliates?(?:$|[-_])/', $slug) === 1;
    }

    /**
     * Compile O(1) Context-Adaptive Firewall (CAF) behavioral contracts for active plugins and themes.
     * Merges offline signed WCPCAF1 pack (`BehaviorPackReader`), synced WCPPKG1 TLV 0x03 contracts
     * (`SelectiveIntelSync`), and developer policy overrides (`webcareproscan_caf_behavior_overrides`).
     *
     * @param array<int, mixed> $active_plugins
     * @return array<string, mixed>
     */
    public static function compile_caf_contracts(array $active_plugins): array {
        $canonical_ids = [];
        foreach ($active_plugins as $plugin_file) {
            if (!is_string($plugin_file) || $plugin_file === '') {
                continue;
            }
            $norm = ltrim(strtolower(str_replace('\\', '/', trim($plugin_file))), '/');
            $slug = str_contains($norm, '/')
                ? explode('/', $norm, 2)[0]
                : (string) pathinfo($norm, PATHINFO_FILENAME);
            if ($slug !== '' && $slug !== 'webcare-pro-security') {
                $canonical_ids[] = 'plugin:' . $slug;
            }
        }

        if (function_exists('wp_get_theme')) {
            $theme = wp_get_theme();
            if ($theme->exists()) {
                $stylesheet = strtolower(trim((string) $theme->get_stylesheet()));
                $template   = strtolower(trim((string) $theme->get_template()));
                if ($stylesheet !== '') {
                    $canonical_ids[] = 'theme:' . $stylesheet;
                }
                if ($template !== '' && $template !== $stylesheet) {
                    $canonical_ids[] = 'theme:' . $template;
                }
            }
        }
        $canonical_ids = array_values(array_unique($canonical_ids));

        $merged = (
            class_exists(BehaviorPackReader::class)
            && method_exists(BehaviorPackReader::class, 'lookupMany')
        )
            ? BehaviorPackReader::lookupMany($canonical_ids)
            : [];

        if (
            class_exists(SelectiveIntelSync::class)
            && method_exists(SelectiveIntelSync::class, 'loadVerifiedRouteProfiles')
        ) {
            $synced = SelectiveIntelSync::loadVerifiedRouteProfiles();
            if (is_array($synced) && is_array($synced['caf_behaviors'] ?? null)) {
                foreach ($synced['caf_behaviors'] as $canon => $beh) {
                    if (is_string($canon) && is_array($beh)) {
                        $merged[strtolower($canon)] = $beh;
                    }
                }
            }
        }

        $builder_ajax      = [];
        $builder_rest      = [];
        $wc_ajax           = [];
        $webhook_routes    = [];
        $known_nonces      = [];
        $safe_crons        = [];
        $safe_classes      = [];
        $learned_eco       = [];
        $package_summaries = [];

        foreach ($canonical_ids as $canon) {
            if (empty($merged[$canon]) || !is_array($merged[$canon])) {
                continue;
            }
            $c        = $merged[$canon];
            $eco_mask = (int) ($c['e'] ?? 0);
            if (
                $eco_mask > 0
                && class_exists(BehaviorPackReader::class)
                && method_exists(BehaviorPackReader::class, 'decodeEcosystemMask')
            ) {
                foreach (BehaviorPackReader::decodeEcosystemMask($eco_mask) as $eco_tag) {
                    $learned_eco[$eco_tag] = true;
                }
            }
            foreach ((array) ($c['n'] ?? []) as $nonce_action) {
                $nl = strtolower(trim((string) $nonce_action));
                if ($nl !== '') {
                    $known_nonces[$nl] = true;
                }
            }
            foreach ((array) ($c['c'] ?? []) as $hook_name) {
                $hl = strtolower(trim((string) $hook_name));
                if ($hl !== '') {
                    $safe_crons[$hl] = true;
                }
            }
            foreach ((array) ($c['x'] ?? []) as $cls_name) {
                $cn = ltrim(trim((string) $cls_name), '\\');
                if ($cn !== '') {
                    $safe_classes[$cn] = true;
                }
            }

            $route_count = 0;
            foreach ((array) ($c['r'] ?? []) as $r) {
                if (!is_array($r) || empty($r['r'])) {
                    continue;
                }
                $kind   = (string) ($r['k'] ?? 'ajax_priv');
                $rkey   = strtolower(trim((string) $r['r']));
                $flags  = (int) ($r['f'] ?? 0);
                $caps   = array_values(array_map('strval', (array) ($r['c'] ?? [])));
                $nonce  = !empty($r['n']);
                $int_p  = array_values(array_map('strval', (array) ($r['i'] ?? [])));
                $slug_p = array_values(array_map('strval', (array) ($r['s'] ?? [])));
                $wh     = array_values(array_map('strval', (array) ($r['w'] ?? [])));

                $spec = [
                    'pkg'         => $canon,
                    'caps'        => $caps,
                    'nonce'       => $nonce,
                    'flags'       => $flags,
                    'int_params'  => $int_p,
                    'slug_params' => $slug_p,
                ];

                if ($kind === 'wc_ajax') {
                    $wc_ajax[$rkey] = $spec;
                    $route_count++;
                } elseif (!empty($wh) || ($flags & 0x100) !== 0 || $kind === 'wc_api') {
                    $webhook_routes[$rkey] = [
                        'pkg'     => $canon,
                        'kind'    => $kind,
                        'headers' => $wh,
                        'flags'   => $flags,
                    ];
                    $route_count++;
                } elseif ($kind === 'rest_route' && ($flags & 0x03F) !== 0) {
                    $builder_rest[$rkey] = $spec;
                    $route_count++;
                } elseif (in_array($kind, ['ajax_priv', 'admin_post_priv'], true) && ($flags & 0x03F) !== 0) {
                    $builder_ajax[$rkey] = $spec;
                    $route_count++;
                }
            }

            $package_summaries[$canon] = [
                'flags'  => (int) ($c['f'] ?? 0),
                'routes' => $route_count,
                'nonces' => count((array) ($c['n'] ?? [])),
            ];
        }

        $contracts = [
            'builder_ajax'            => $builder_ajax,
            'builder_rest'            => $builder_rest,
            'wc_ajax'                 => $wc_ajax,
            'webhook_routes'          => $webhook_routes,
            'known_nonces'            => $known_nonces,
            'safe_cron_hooks'         => $safe_crons,
            'safe_serialized_classes' => $safe_classes,
            'learned_ecosystems'      => $learned_eco,
            'package_summaries'       => $package_summaries,
        ];

        if (function_exists('apply_filters')) {
            $filtered = apply_filters('webcareproscan_caf_behavior_overrides', $contracts, $canonical_ids);
            if (is_array($filtered)) {
                $contracts = $filtered;
            }
        }

        return $contracts;
    }

    /**
     * Retrieve O(1) OPcache-cached CAF behavioral contracts for the active site stack.
     *
     * @return array<string, mixed>
     */
    public static function get_caf_contracts(): array {
        if (self::$contracts_cache !== null) {
            return self::$contracts_cache;
        }
        $manifest = self::$request_cache ?? self::load(false, false);
        if (is_array($manifest) && is_array($manifest['caf_contracts'] ?? null)) {
            return self::$contracts_cache = $manifest['caf_contracts'];
        }
        return self::$contracts_cache = [];
    }

    /**
     * Register lifecycle hooks to trigger re-compilation strictly on plugin/theme modifications.
     */
    public static function register_lifecycle_hooks(): void {
        add_action('activated_plugin', [__CLASS__, 'handle_plugin_lifecycle']);
        add_action('deactivated_plugin', [__CLASS__, 'handle_plugin_lifecycle']);
        add_action('switch_theme', [__CLASS__, 'compile']);
        add_action('upgrader_process_complete', [__CLASS__, 'compile']);
        add_action('deleted_plugin', [__CLASS__, 'handle_plugin_lifecycle']);
        add_action('delete_theme', [__CLASS__, 'compile']);
    }
}
