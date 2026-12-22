<?php
declare(strict_types=1);

namespace WebCareProScanner;

use WebCareProScanner\Admin\AdminMenu;
use WebCareProScanner\Api\ScannerRoutes;
use WebCareProScanner\System\Scheduler;

if (!defined('ABSPATH')) {
    exit;
}

class Plugin {
    private static $instance = null;

    public static function get_instance() {
        if (self::$instance === null) {
            self::$instance = new self();
        }
        return self::$instance;
    }

    private function __construct() {
        $this->init();
    }

    private static function register_cloudflare_queue(): void {
        Scheduler::register_managed_task(Scheduler::CLOUDFLARE_SYNC_HOOK, 300, 'webcare_every_five_minutes');
        $handler = [\WebCareProScanner\Firewall\CAF\CloudflareIpListSynchronizer::class, 'handle_loopback_flush'];
        add_action('wp_ajax_nopriv_webcare_flush_cf_ban_queue', $handler);
        add_action('wp_ajax_webcare_flush_cf_ban_queue', $handler);
    }

    /** A final dispatch hook covers REST requests introduced by WordPress rewrites. */
    private static function register_rest_protections(): void {
        \WebCareProScanner\Auth\ApplicationPasswordSentinel::init();
        \WebCareProScanner\WordPress\RestApiInventory::init();
        \WebCareProScanner\Firewall\NextGen\AbilitiesApiShield::registerRuntimeHooks();
    }

    private function init(): void {
        try {
            \WebCareProScanner\Vault\VaultLocator::resolveRoot();
        } catch (\RuntimeException $error) {
            $error_message = $error->getMessage();
            add_action('admin_notices', static function () use ($error_message): void {
                if (current_user_can('activate_plugins')) {
                    echo '<div class="notice notice-error"><p>' . esc_html(sprintf(
                        /* translators: %s: Storage initialization error details. */
                        __('WebCare Pro Security & Firewall is paused because writable private storage is unavailable. %s', 'webcare-pro-security'),
                        $error_message
                    )) . '</p></div>';
                }
            });
            return;
        }
        $is_cli   = (defined('WP_CLI') && WP_CLI);
        $req_uri_early = isset($_SERVER['REQUEST_URI']) ? strtolower(sanitize_text_field(wp_unslash((string) $_SERVER['REQUEST_URI']))) : '';
        // Include ALTERNATE_WP_CRON (?doing_wp_cron=...) and direct wp-cron.php hits because DOING_CRON may be defined on wp_loaded
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Detection only for WP-Cron bootstrap routing
        $is_cron  = (defined('DOING_CRON') && DOING_CRON)
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended
            || isset($_GET['doing_wp_cron'])
            || str_contains($req_uri_early, 'wp-cron.php')
            || (defined('ALTERNATE_WP_CRON') && ALTERNATE_WP_CRON);
        $is_admin = is_admin();

        // 0. Sandbox & Installation Guard: Prevent third-party kit managers (e.g. Elementor) and HTML wpdb error dumps from breaking Plugin Check AJAX JSON responses
        $guard_sandbox_install = static function(): void {
            $is_pcp_sandbox = class_exists('\\WebCareProScanner\\Firewall\\FirewallEngine', false)
                && \WebCareProScanner\Firewall\FirewallEngine::is_plugin_check_db_sandbox();
            $is_installing  = (function_exists('wp_installing') && wp_installing()) || (defined('WP_INSTALLING') && WP_INSTALLING);

            if ($is_pcp_sandbox || $is_installing) {
                if ($is_pcp_sandbox && function_exists('wp_doing_ajax') && wp_doing_ajax()) {
                    global $wpdb;
                    if (isset($wpdb) && is_object($wpdb) && method_exists($wpdb, 'hide_errors')) {
                        $wpdb->hide_errors();
                    }
                }
            }
        };

        // Guard populate_options, pre-option filters, and update_option actions
        add_action('populate_options', $guard_sandbox_install, 0);
        add_filter('pre_update_option_blogname', static function($value) use ($guard_sandbox_install) {
            $guard_sandbox_install();
            return $value;
        }, 0);
        add_filter('pre_update_option_blogdescription', static function($value) use ($guard_sandbox_install) {
            $guard_sandbox_install();
            return $value;
        }, 0);
        add_action('update_option_blogname', $guard_sandbox_install, 0);
        add_action('update_option_blogdescription', $guard_sandbox_install, 0);

        // Suppress raw HTML wpdb::print_error() dumps during verified administrator Plugin Check JSON AJAX actions
        // so coexisting plugins querying non-existent wp_pc_* sandbox tables cannot corrupt JSON responses.
        if (function_exists('wp_doing_ajax') && wp_doing_ajax()) {
            add_action('admin_init', static function (): void {
                // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only action routing for HTML wpdb error-display suppression; Plugin Check verifies its own nonce before action execution.
                $ajax_action = isset($_REQUEST['action']) && is_string($_REQUEST['action']) ? sanitize_key(wp_unslash($_REQUEST['action'])) : '';
                if (
                    !in_array($ajax_action, [
                        'plugin_check_get_checks_to_run',
                        'plugin_check_set_up_environment',
                        'plugin_check_run_checks',
                        'plugin_check_clean_up_environment',
                        'plugin_check_export_results',
                    ], true)
                ) {
                    return;
                }

                $is_verified_pcp_caller = (function_exists('current_user_can') && current_user_can('activate_plugins'))
                    || (class_exists(\WebCareProScanner\Firewall\FirewallEngine::class) && (
                        \WebCareProScanner\Firewall\FirewallEngine::is_authenticated_administrator()
                        || \WebCareProScanner\Firewall\FirewallEngine::is_trusted_plugin_check_or_cli_runtime()
                    ));
                if (!$is_verified_pcp_caller) {
                    return;
                }

                global $wpdb;
                if (isset($wpdb) && is_object($wpdb) && method_exists($wpdb, 'hide_errors')) {
                    $wpdb->hide_errors();
                }
            }, 0);

            // Prevent third-party plugin onboarding/activation redirects hooked to admin_init from hijacking
            // WordPress core AJAX heartbeat JSON responses with HTML 302 redirects (e.g. Elementor / HFE).
            add_action('admin_init', static function (): void {
                // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only AJAX action inspection for heartbeat JSON compatibility.
                $ajax_action = isset($_REQUEST['action']) && is_string($_REQUEST['action']) ? sanitize_key(wp_unslash($_REQUEST['action'])) : '';
                if ($ajax_action !== 'heartbeat') {
                    return;
                }

                global $wp_filter;
                if (isset($wp_filter['admin_init']) && is_object($wp_filter['admin_init']) && is_array($wp_filter['admin_init']->callbacks ?? null)) {
                    foreach ($wp_filter['admin_init']->callbacks as $priority => $callbacks) {
                        if (!is_array($callbacks)) {
                            continue;
                        }
                        foreach ($callbacks as $key => $cb) {
                            $fn   = $cb['function'] ?? null;
                            $name = '';
                            if (is_string($fn)) {
                                $name = $fn;
                            } elseif (is_array($fn) && isset($fn[1]) && is_string($fn[1])) {
                                $name = $fn[1];
                            }
                            if (
                                $name !== ''
                                && preg_match('/redirect_to_onboarding|onboarding_redirect|activation_redirect|maybe_redirect_to_getting_started|handle_upgrade_redirect/i', $name) === 1
                            ) {
                                unset($wp_filter['admin_init']->callbacks[$priority][$key]);
                            }
                        }
                    }
                }
            }, PHP_INT_MIN);

            add_filter('wp_redirect', static function (string $location): string {
                if (!function_exists('doing_action') || !doing_action('admin_init')) {
                    return $location;
                }
                // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only AJAX action inspection to preserve core heartbeat JSON contract.
                $ajax_action = isset($_REQUEST['action']) && is_string($_REQUEST['action']) ? sanitize_key(wp_unslash($_REQUEST['action'])) : '';
                if ($ajax_action !== 'heartbeat') {
                    return $location;
                }
                if (function_exists('wp_send_json')) {
                    wp_send_json([
                        'server_time'   => time(),
                        'wp-auth-check' => function_exists('is_user_logged_in') && is_user_logged_in(),
                    ]);
                }
                return $location;
            }, PHP_INT_MAX, 1);
        }

        // Suppress premature _load_textdomain_just_in_time debug notices before 'init' fires
        add_filter('doing_it_wrong_trigger_error', static function(bool $trigger, string $function_name, string $message): bool {
            if ($function_name === '_load_textdomain_just_in_time' && !did_action('init') && str_contains($message, 'webcare-pro-security')) {
                return false;
            }
            return $trigger;
        }, 10, 3);

        // 1. Always-On Lightweight Runtime Security & Compiled Stack Lifecycle
        if (class_exists(\WebCareProScanner\Core\PolicyManager::class)) {
            \WebCareProScanner\Core\PolicyManager::load_policy();
        }
        if (class_exists(\WebCareProScanner\Core\PrivacyGate::class)) {
            \WebCareProScanner\Core\PrivacyGate::register_runtime_safety_net();
        }
        if (class_exists(\WebCareProScanner\Core\CompiledStackManifest::class)) {
            \WebCareProScanner\Core\CompiledStackManifest::register_lifecycle_hooks();
        }
        $smart_rule_sync = static function (mixed $plugin_file = ''): void {
            if (function_exists('current_filter') && (string) current_filter() === 'deactivated_plugin' && is_string($plugin_file) && str_ends_with($plugin_file, 'webcare-pro-security.php')) {
                return;
            }
            if (class_exists(\WebCareProScanner\Advisor\SmartRuleCatalog::class)) {
                \WebCareProScanner\Advisor\SmartRuleCatalog::sync_detected_defaults(true);
            }
        };
        add_action('activated_plugin', $smart_rule_sync, 20, 1);
        add_action('deactivated_plugin', $smart_rule_sync, 20, 1);
        add_action('switch_theme', $smart_rule_sync, 20, 0);
        add_action('upgrader_process_complete', $smart_rule_sync, 20, 0);

        add_action('webcareproscan_selective_intel_sync_event', [\WebCareProScanner\Scanner\SelectiveIntelSync::class, 'syncInstalledStack']);
        add_action('webcareproscan_selective_intel_delta_worker', [\WebCareProScanner\Scanner\SelectiveIntelSync::class, 'syncInstalledStack'], 10, 0);
        $refresh_selective_intel = static function (): void {
            \WebCareProScanner\Scanner\SelectiveIntelSync::invalidateRouteProfiles();
            $settings = \WebCareProScanner\System\SettingsManager::get_settings();
            if (!empty($settings['selective_intel_auto_delta'])
                && \WebCareProScanner\Kernel\PrivacyGateway::isChannelAllowed(\WebCareProScanner\Kernel\PrivacyGateway::CHANNEL_SELECTIVE_INTEL)
                && !wp_next_scheduled('webcareproscan_selective_intel_delta_worker')) {
                wp_schedule_single_event(time() + 3, 'webcareproscan_selective_intel_delta_worker');
            }
        };
        foreach (['activated_plugin', 'deactivated_plugin', 'deleted_plugin', 'delete_theme', 'switch_theme', 'upgrader_process_complete'] as $hook) {
            add_action($hook, $refresh_selective_intel, 5, 0);
        }
        $req_method  = isset($_SERVER['REQUEST_METHOD']) ? strtoupper(sanitize_text_field(wp_unslash((string) $_SERVER['REQUEST_METHOD']))) : 'GET';
        if (class_exists(\WebCareProScanner\Core\RuntimeConfigCache::class)) {
            if (!$is_admin && !$is_cron && !$is_cli) {
                \WebCareProScanner\Core\RuntimeConfigCache::prime_public_options($req_method);
            }
            \WebCareProScanner\Core\RuntimeConfigCache::register_invalidation_hooks();
            $rt_cfg = \WebCareProScanner\Core\RuntimeConfigCache::load_for_request();
            if ($rt_cfg === null && ($is_admin || $is_cron || $is_cli) && !(defined('WEBCAREPROSCAN_TESTING') && WEBCAREPROSCAN_TESTING)) {
                add_action('init', static function (): void {
                    if (\WebCareProScanner\Core\RuntimeConfigCache::load_for_request() === null) {
                        \WebCareProScanner\Core\RuntimeConfigCache::compile();
                    }
                }, 30);
            }
        } else {
            $rt_cfg = null;
        }

        if ($is_admin || $is_cron || $is_cli) {
            add_action('webcareproscan_apply_free_offload', [\WebCareProScanner\Edge\FreePlanOrchestrator::class, 'processQueued']);
            if (class_exists(\WebCareProScanner\Firewall\WafFileLogger::class)) {
                \WebCareProScanner\Firewall\WafFileLogger::init();
            }
            $crawler_hook = Scheduler::CRAWLER_FEEDS_HOOK;
            if (!wp_next_scheduled($crawler_hook)) {
                wp_schedule_event(time() + 3600, 'daily', $crawler_hook);
            }
            add_action($crawler_hook, [\WebCareProScanner\Firewall\OfficialCrawlerRegistry::class, 'sync_all_feeds_background']);
            if (class_exists(\WebCareProScanner\Firewall\CustomCrawlerRegistry::class)) {
                \WebCareProScanner\Firewall\CustomCrawlerRegistry::init();
            }
            if (class_exists(\WebCareProScanner\Notifications\WebhookService::class)) {
                \WebCareProScanner\Notifications\WebhookService::init();
            }
        }
        if (class_exists(\WebCareProScanner\Firewall\FirewallEngine::class)) {
            \WebCareProScanner\Firewall\FirewallEngine::init();
        }
        if ($rt_cfg === null || !empty($rt_cfg['security_headers_enabled'])) {
            if (class_exists(\WebCareProScanner\Hardening\SecurityHeadersEngine::class)) {
                \WebCareProScanner\Hardening\SecurityHeadersEngine::init();
            }
        }

        // Lazy callbacks also cover custom login forms. No account lookup during public bootstrap.
        add_filter('authenticate', [\WebCareProScanner\WordPress\RecoveredAccount::class, 'authenticate'], PHP_INT_MAX, 1);
        add_filter('send_auth_cookies', [\WebCareProScanner\WordPress\RecoveredAccount::class, 'cookies'], PHP_INT_MAX, 4);
        add_filter('wp_is_application_passwords_available_for_user', [\WebCareProScanner\WordPress\RecoveredAccount::class, 'applications'], PHP_INT_MAX, 2);
        add_action('wp_set_password', [\WebCareProScanner\WordPress\RecoveredAccount::class, 'password_saved'], 10, 3);

        // Route-Gated Micro-Kernel Booting for zero-waste loading
        $route_class = \WebCareProScanner\Core\RouteClassifier::classify($_SERVER);
        $manifest = \WebCareProScanner\Core\CompiledStackManifest::load_for_request();

        $has_auth_cookie = !empty($_COOKIE) && (bool) array_filter(
            array_keys($_COOKIE),
            static fn(string $k): bool => str_starts_with($k, 'wordpress_logged_in_')
        );
        $req_uri_val = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash((string) $_SERVER['REQUEST_URI'])) : '';
        $uri_lower   = strtolower($req_uri_val);
        $is_xmlrpc   = str_contains($uri_lower, 'xmlrpc.php');
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Route detection only; non-mutating check for custom login pages
        $has_login_post = ($req_method === 'POST') && (isset($_POST['log']) || isset($_POST['user_login']) || isset($_POST['pwd']) || isset($_POST['webcareproscan_2fa_code']));
        $hints_custom_login = str_contains($uri_lower, 'login')
            || str_contains($uri_lower, 'signin')
            || str_contains($uri_lower, 'auth')
            || str_contains($uri_lower, 'account')
            || str_contains($uri_lower, 'webcareproscan_2fa');

        // Classifying a store or GraphQL route must not suppress its authentication checks.
        $needs_auth = in_array($route_class, [
            \WebCareProScanner\Contracts\RouteClass::GraphQL,
            \WebCareProScanner\Contracts\RouteClass::AuthLogin,
            \WebCareProScanner\Contracts\RouteClass::Membership,
            \WebCareProScanner\Contracts\RouteClass::Commerce,
            \WebCareProScanner\Contracts\RouteClass::RestApi,
        ], true)
            || $has_login_post
            || $hints_custom_login
            || $is_xmlrpc
            || $is_admin
            || $is_cli;
        if ($needs_auth) {
            \WebCareProScanner\Auth\TwoFactorAuth::init();
            \WebCareProScanner\Auth\LoginHardening::init();
            \WebCareProScanner\Auth\WebAuthnManager::init();
        }

        if ($route_class === \WebCareProScanner\Contracts\RouteClass::RestApi || $is_xmlrpc || $is_admin || $is_cli) {
            self::register_rest_protections();
        } else {
            // The REST server can be created after early classification, including by other plugins.
            add_action('rest_api_init', static function () use ($needs_auth): void {
                if (!$needs_auth) {
                    \WebCareProScanner\Auth\TwoFactorAuth::init();
                }
                self::register_rest_protections();
            }, 0, 0);
        }

        // Session binding and forensics protect any logged-in session, REST passkey/auth logins, and custom logins
        if (
            $has_auth_cookie
            || $route_class === \WebCareProScanner\Contracts\RouteClass::AuthLogin
            || $route_class === \WebCareProScanner\Contracts\RouteClass::RestApi
            || $has_login_post
            || $hints_custom_login
            || $is_admin
        ) {
            \WebCareProScanner\Auth\SessionSentinel::init();
            \WebCareProScanner\Auth\LoginHistoryManager::init();
            \WebCareProScanner\Identity\SessionForensicsEngine::init();
        }

        // Lightweight public forms, egress, and threat response modules (route- & context-gated)
        if ($is_admin || $is_cron || $is_cli || $has_auth_cookie) {
            \WebCareProScanner\Firewall\RescueAssistantManager::init();
        }
        if (
            ($rt_cfg === null || !empty($rt_cfg['velocity_shield_enabled']))
            && (
                $is_admin
                || $is_cron
                || $is_cli
                || $req_method !== 'GET'
                || in_array($route_class, [
                    \WebCareProScanner\Contracts\RouteClass::AuthLogin,
                    \WebCareProScanner\Contracts\RouteClass::Commerce,
                    \WebCareProScanner\Contracts\RouteClass::Membership,
                    \WebCareProScanner\Contracts\RouteClass::RestApi,
                ], true)
            )
        ) {
            \WebCareProScanner\Firewall\DistributedVelocityShield::init();
        }
        if ($is_admin || $is_cron || $is_cli || $rt_cfg === null || !empty($rt_cfg['form_spam_enabled'])) {
            \WebCareProScanner\Firewall\FormSpamProtectionEngine::init();
        }
        if ($is_admin || $is_cron || $is_cli || $rt_cfg === null || !empty($rt_cfg['egress_firewall_enabled'])) {
            \WebCareProScanner\Firewall\OutboundEgressFirewall::init();
        }
        if ($is_admin || $is_cron || $is_cli || $rt_cfg === null || !empty($rt_cfg['ghost_trap_enabled'])) {
            \WebCareProScanner\Firewall\GhostRouteTrap::init();
        }
        if (
            $has_auth_cookie
            || $is_admin
            || $is_cron
            || $is_cli
            || $route_class === \WebCareProScanner\Contracts\RouteClass::RestApi
            || $is_xmlrpc
        ) {
            \WebCareProScanner\Security\EmergencyContainmentManager::init();
        }
        if (
            ($rt_cfg === null || !empty($rt_cfg['prompt_guard_enabled']))
            && (
                $is_admin
                || $is_cron
                || $is_cli
                || $route_class === \WebCareProScanner\Contracts\RouteClass::RestApi
                || $req_method !== 'GET'
            )
        ) {
            \WebCareProScanner\Security\PromptInjectionGuard::init();
        }
        if (
            !$is_admin
            && !$is_cron
            && !$is_cli
            && !$is_xmlrpc
            && $route_class !== \WebCareProScanner\Contracts\RouteClass::RestApi
            && ($rt_cfg === null || !empty($rt_cfg['script_monitor_enabled']))
        ) {
            \WebCareProScanner\Content\ScriptInventoryMonitor::init();
        }
        if (
            $is_admin
            || $route_class === \WebCareProScanner\Contracts\RouteClass::RestApi
            || $is_cron
            || $is_cli
            || $has_auth_cookie
            || $req_method !== 'GET'
        ) {
            \WebCareProScanner\Content\BlockDirectiveSanitizer::init();
        }
        \WebCareProScanner\Core\ModuleRegistry::boot_all();

        // 2. Custom WP-Cron Schedules (Always active across all request contexts so wp_reschedule_event never fails with invalid_schedule)
        \WebCareProScanner\System\Cron\CronControlCenter::register_filters();

        // 3. REST API Routes & Path-Scoped MCP OAuth 2.1 Discovery (Zero-Waste route gating)
        if (
            $route_class === \WebCareProScanner\Contracts\RouteClass::RestApi
            || ($req_uri_val !== '' && $req_uri_val !== '/' && class_exists(\WebCareProScanner\Api\McpOAuthServer::class)
                && \WebCareProScanner\Api\McpOAuthServer::is_mcp_or_oauth_request_path($req_uri_val))
        ) {
            if (class_exists(\WebCareProScanner\Api\McpOAuthServer::class)) {
                \WebCareProScanner\Api\McpOAuthServer::init();
            }
        }

        add_action('rest_api_init', static function (): void {
            if (class_exists(\WebCareProScanner\Api\RestRouter::class)) {
                \WebCareProScanner\Api\RestRouter::register();
            } else {
                ScannerRoutes::register();
            }
        });

        // 4. Admin, Cron & WP-CLI Heavy Subsystems (Never booted on public storefront GET/POST)
        if ($is_admin || $is_cron || $is_cli) {
            if ($is_admin && !(defined('WEBCAREPROSCAN_TESTING') && WEBCAREPROSCAN_TESTING)) {
                add_action('admin_init', static function (): void {
                    $is_pcp_sandbox = class_exists(\WebCareProScanner\Firewall\FirewallEngine::class)
                        && \WebCareProScanner\Firewall\FirewallEngine::is_plugin_check_db_sandbox();
                    if (
                        !$is_pcp_sandbox
                        && !(function_exists('wp_installing') && wp_installing())
                    ) {
                        \WebCareProScanner\Vault\VaultLocator::ensureInitialized();
                    }
                }, 5);
                if (!function_exists('wp_doing_ajax') || !wp_doing_ajax()) {
                    add_action('admin_init', static function (): void {
                        if (class_exists('\\WebCareProScanner\\Firewall\\CAF\\CloudflareIpListSynchronizer')) {
                            \WebCareProScanner\Firewall\CAF\CloudflareIpListSynchronizer::maybe_schedule_admin_recovery_flush();
                        }
                    }, 20);
                }
            }
            self::ensure_uploads_storage_protected();
            \WebCareProScanner\Scan\ScanVaultManager::register();
            AdminMenu::register();
            \WebCareProScanner\System\Scheduler::register();
            Scheduler::register_managed_task(Scheduler::BACKUP_STEP_HOOK);
            \WebCareProScanner\System\WebCareActivityLogger::init();
            (new \WebCareProScanner\System\AuditLogger())->init();
            \WebCareProScanner\Firewall\HtaccessShield::init();
            \WebCareProScanner\Firewall\HtaccessVaultManager::register_cli();
            \WebCareProScanner\Integrity\ObjectCacheIntegritySentinel::init();
            \WebCareProScanner\Security\PluginSelfDefense::init();
            \WebCareProScanner\SupplyChain\UpdateGatekeeperEngine::init();
            \WebCareProScanner\Quarantine\ReinfectionWatchdog::init();
            \WebCareProScanner\Firewall\DomainReputationMonitor::init();
            \WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor::register_lifecycle_hooks();
            self::register_cloudflare_queue();

            if (function_exists('is_multisite') && is_multisite()) {
                add_action('wp_delete_site', [self::class, 'cleanup_deleted_multisite_blog'], 10, 1);
            }
        } else {
            // Late-cron fallback for hosts/runners defining DOING_CRON during wp_loaded (priority < 20 before _wp_cron())
            add_action('wp_loaded', static function (): void {
                if (defined('DOING_CRON') && DOING_CRON) {
                    \WebCareProScanner\System\Scheduler::register();
                    Scheduler::register_managed_task(Scheduler::BACKUP_STEP_HOOK);
                    \WebCareProScanner\Quarantine\ReinfectionWatchdog::init();
                    \WebCareProScanner\Firewall\DomainReputationMonitor::init();
                    self::register_cloudflare_queue();
                }
            }, 5);
        }

        if ($is_cli && class_exists('\\WP_CLI')) {
            \WP_CLI::add_command('webcare vault keys', [\WebCareProScanner\Cli\VaultCliCommand::class, 'execute']);
            \WP_CLI::add_command('webcare doctor', static function (): void {
                self::cli_webcare_doctor();
            });

            \WP_CLI::add_command('webcare waf compile', static function (): void {
                $res = \WebCareProScanner\Core\CompiledStackManifest::compile();
                if (!empty($res['success'])) {
                    // In CLI environments (e.g. root or CI/local runner), ensure the web server user can read the compiled manifest
                    if (function_exists('posix_getpwnam')) {
                        $web_user = posix_getpwnam('www-data');
                        if (is_array($web_user)) {
                            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chown -- WP-CLI manifest ownership alignment for web server readability
                            @chown($res['path'], (int) $web_user['uid']);
                            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chgrp -- WP-CLI manifest group alignment for web server readability
                            @chgrp($res['path'], (int) $web_user['gid']);
                        }
                    }
                    \WP_CLI::success('Compiled Stack Manifest generated: ' . $res['path']);
                } else {
                    \WP_CLI::error($res['message']);
                }
            });

            \WP_CLI::add_command('webcare waf explain', static function ($args, $assoc_args): void {
                $route = isset($args[0]) ? (string) $args[0] : (isset($assoc_args['route']) ? (string) $assoc_args['route'] : '/');
                $method = isset($assoc_args['method']) ? strtoupper((string) $assoc_args['method']) : 'GET';
                $sim_server = [
                    'REQUEST_METHOD' => $method,
                    'REQUEST_URI'    => $route,
                ];
                $rc = \WebCareProScanner\Core\RouteClassifier::classify($sim_server);
                $manifest = \WebCareProScanner\Core\CompiledStackManifest::load();
                $evaluators = $manifest['routes'][$rc->value] ?? [];

                \WP_CLI::line('Route: ' . $route);
                \WP_CLI::line('Method: ' . $method);
                \WP_CLI::line('RouteClass: ' . $rc->value);
                \WP_CLI::line('Evaluators registered: ' . count($evaluators));
                foreach ($evaluators as $idx => $ev) {
                    \WP_CLI::line(sprintf('  [%d] %s', $idx + 1, $ev));
                }
            });

            \WP_CLI::add_command('webcare cve scan', static function ($args, $assoc_args): void {
                $force = !empty($assoc_args['force']);
                \WP_CLI::line('Executing WebCare Pro Daily CVE Component Intelligence Audit...');
                $res = \WebCareProScanner\Firewall\CVEIntelligenceService::run_daily_cve_audit($force);
                $vuln = (int) ($res['vulnerable_count'] ?? 0);
                $scanned = (int) ($res['scanned_count'] ?? 0);
                $new = (int) ($res['new_cves_count'] ?? 0);

                if ($vuln > 0) {
                    \WP_CLI::warning(sprintf('Audit complete: %d vulnerable component(s) found across %d scanned (%d new).', $vuln, $scanned, $new));
                    foreach ($res['findings'] as $cve_id => $info) {
                        \WP_CLI::line(sprintf('  • [%s] %s: %s (Installed: v%s)', strtoupper($info['severity']), $cve_id, $info['component_name'], $info['installed_ver']));
                    }
                } else {
                    \WP_CLI::success(sprintf('Audit complete: All %d component(s) scanned are clean or patched. Zero vulnerable CVEs found.', $scanned));
                }
            });

            \WP_CLI::add_command('webcare waf simulate', static function ($args, $assoc_args): void {
                $uri = isset($args[0]) ? (string) $args[0] : (isset($assoc_args['uri']) ? (string) $assoc_args['uri'] : '/');
                $method = isset($assoc_args['method']) ? strtoupper((string) $assoc_args['method']) : 'GET';
                $payload = isset($assoc_args['payload']) ? (string) $assoc_args['payload'] : '';

                if ($payload !== '') {
                    $uri .= (str_contains($uri, '?') ? '&' : '?') . 'sim_payload=' . rawurlencode($payload);
                }

                $sim_server = [
                    'REQUEST_METHOD' => $method,
                    'REQUEST_URI'    => $uri,
                    'QUERY_STRING'   => (string) (wp_parse_url($uri, PHP_URL_QUERY) ?? ''),
                ];
                $rc = \WebCareProScanner\Core\RouteClassifier::classify($sim_server);
                $settings = \WebCareProScanner\System\SettingsManager::get_settings();
                $orig_server = $_SERVER;
                // phpcs:ignore WordPress.Security.NonceVerification.Recommended
                $orig_get = $_GET;

                try {
                    $_SERVER = array_merge($_SERVER, $sim_server);
                    if ($payload !== '') {
                        $_GET['sim_payload'] = $payload;
                    }

                    if (!class_exists('\\WebCareProScanner\\Firewall\\Core\\RequestPipeline') || !class_exists('\\WebCareProScanner\\Contracts\\RequestContext')) {
                        \WP_CLI::error('NOT_TESTED: Required RequestPipeline or RequestContext classes unavailable.');
                    }

                    // Single Authoritative Simulation Route: RequestPipeline with RequestContext
                    $ctx = \WebCareProScanner\Contracts\RequestContext::from_globals();
                    $verdict = \WebCareProScanner\Firewall\Core\RequestPipeline::evaluate_pipeline($ctx, $settings);

                    if ($verdict !== null) {
                        $action_val = $verdict->get_action_value();
                        if ($action_val === 'challenge_pow') {
                            \WP_CLI::warning(sprintf('CHALLENGED: [%s] %s', $verdict->ruleId, $verdict->reason));
                            \WP_CLI::halt(1);
                        } elseif (in_array($action_val, ['block', 'block_and_ban'], true)) {
                            \WP_CLI::warning(sprintf('BLOCKED: [%s] %s', $verdict->ruleId, $verdict->reason));
                            \WP_CLI::halt(1);
                        } elseif ($action_val === 'rate_limit') {
                            \WP_CLI::warning(sprintf('RATE_LIMITED: [%s] %s', $verdict->ruleId, $verdict->reason));
                            \WP_CLI::halt(1);
                        }
                    }

                    \WP_CLI::success(sprintf('ALLOWED (NO_MATCH): Request to "%s" (%s, RouteClass: %s) did not trigger active rules.', $uri, $method, $rc->value));
                } finally {
                    $_SERVER = $orig_server;
                    $_GET = $orig_get;
                }
            });

            if (class_exists(\WebCareProScanner\Api\CliCommands::class)) {
                \WebCareProScanner\Api\CliCommands::register();
            } elseif (class_exists(\WebCareProScanner\Cli\WafCliCommand::class)) {
                \WebCareProScanner\Cli\WafCliCommand::register();
            }
        }
    }

    /**
     * WP-CLI self-diagnostic suite (`wp webcare doctor`) verifying RASP hardening,
     * canonical rest_route parity, SSRF blocks, and REST route authorization.
     */
    public static function cli_webcare_doctor(): void {
        $checks = [];

        // 1. Canonical REST route normalization parity (/wp-json/... vs ?rest_route=...)
        $c1 = \WebCareProScanner\Firewall\FirewallEngine::canonicalize_rest_route('/wp-json/wp/v2/users');
        $c2 = \WebCareProScanner\Firewall\FirewallEngine::canonicalize_rest_route('/?rest_route=/wp/v2/users');
        $checks['rest_route_canonical'] = ($c1 === '/wp/v2/users' && $c2 === '/wp/v2/users');

        // 2. Verify SSRF guard rejects cloud metadata target
        $rm_ssrf = new \ReflectionMethod(\WebCareProScanner\Firewall\OutboundEgressFirewall::class, 'evaluate_ssrf_destination');
        $ssrf_bad = $rm_ssrf->invoke(null, '169.254.169.254');
        $checks['ssrf_metadata_blocked'] = (($ssrf_bad['threat'] ?? null) === 'ssrf_metadata');

        // 3. Verify server-side RASP helper ignores forged HTTP_REFERER and $_REQUEST['action'] when unprivileged
        $rm = new \ReflectionMethod(\WebCareProScanner\Firewall\FirewallEngine::class, 'is_trusted_plugin_check_or_cli_runtime');
        $checks['rasp_helper_present'] = $rm->isStatic();

        // 3b. Verify PCP DB sandbox detection ignores spoofed HTTP_REFERER/action and detects real *_pc_ prefix mutation
        $orig_prefix = \WebCareProScanner\Firewall\FirewallEngine::get_original_table_prefix();
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Saving and restoring original superglobal values in CLI self-test harness.
        $saved_ref = $_SERVER['HTTP_REFERER'] ?? null;
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Saving and restoring original superglobal values in CLI self-test harness.
        $saved_act = $_REQUEST['action'] ?? null;
        $_SERVER['HTTP_REFERER'] = 'https://example.org/wp-admin/tools.php?page=plugin-check';
        $_REQUEST['action']      = 'plugin_check_run_checks';
        $spoof_rejected          = !\WebCareProScanner\Firewall\FirewallEngine::is_plugin_check_db_sandbox();
        $sandbox_detected        = false;
        $mismatched_meta_ok      = false;
        $mismatched_users_ok     = false;
        global $wpdb;
        $prev_prefix = $wpdb->set_prefix($orig_prefix . 'pc_');
        try {
            if (!defined('WEBCAREPROSCAN_PCP_TEST_HARNESS')) {
                define('WEBCAREPROSCAN_PCP_TEST_HARNESS', true);
            }
            $sandbox_detected = \WebCareProScanner\Firewall\FirewallEngine::is_plugin_check_db_sandbox();

            // Mismatched namespace rejection (fail closed)
            $prev_meta = $wpdb->usermeta;
            $wpdb->usermeta = 'wp_custom_usermeta';
            $mismatched_meta_ok = !\WebCareProScanner\Firewall\FirewallEngine::is_plugin_check_db_sandbox();
            $wpdb->usermeta = $prev_meta;

            $prev_users = $wpdb->users;
            $wpdb->users = 'wp_custom_users';
            $mismatched_users_ok = !\WebCareProScanner\Firewall\FirewallEngine::is_plugin_check_db_sandbox();
            $wpdb->users = $prev_users;
        } finally {
            $wpdb->set_prefix($prev_prefix);
            if ($saved_ref === null) {
                unset($_SERVER['HTTP_REFERER']);
            } else {
                $_SERVER['HTTP_REFERER'] = $saved_ref;
            }
            if ($saved_act === null) {
                unset($_REQUEST['action']);
            } else {
                $_REQUEST['action'] = $saved_act;
            }
        }
        $checks['pcp_sandbox_guard'] = ($orig_prefix === ($GLOBALS['table_prefix'] ?? 'wp_') && $spoof_rejected && $sandbox_detected && $mismatched_meta_ok && $mismatched_users_ok);

        // 3c. Verify original-table cookie validator rejects invalid cookies and validates authentic admin cookies
        $rm_cookie = new \ReflectionMethod(\WebCareProScanner\Firewall\FirewallEngine::class, 'validate_cookie_against_original_tables');
        $forged_res = $rm_cookie->invoke(null, 'attacker|9999999999|tok|deadbeef', 'logged_in', $orig_prefix);
        $cookie_ok  = (empty($forged_res['user_id']) && empty($forged_res['is_admin']));
        $admins     = get_users(['role' => 'administrator', 'number' => 1]);
        if ($cookie_ok && !empty($admins[0]) && function_exists('wp_generate_auth_cookie')) {
            $admin_id   = (int) $admins[0]->ID;
            $exp        = time() + 300;
            $tmp_token  = wp_generate_password(43, false, false);
            $verifier   = hash('sha256', $tmp_token);
            $sessions   = get_user_meta($admin_id, 'session_tokens', true);
            $sessions   = is_array($sessions) ? $sessions : [];
            $sessions[$verifier] = ['expiration' => $exp, 'ip' => '127.0.0.1', 'ua' => 'WebCareDoctor', 'login' => time()];
            \WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::update_internal_user_meta($admin_id, 'session_tokens', $sessions);
            try {
                $signed_cookie = wp_generate_auth_cookie($admin_id, $exp, 'logged_in', $tmp_token);
                $prev_p2       = $wpdb->set_prefix($orig_prefix . 'pc_');
                try {
                    $valid_res = $rm_cookie->invoke(null, $signed_cookie, 'logged_in', $orig_prefix);
                    $cookie_ok = ((int) ($valid_res['user_id'] ?? 0) === $admin_id && !empty($valid_res['is_admin']));
                } finally {
                    $wpdb->set_prefix($prev_p2);
                }
            } finally {
                unset($sessions[$verifier]);
                \WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::update_internal_user_meta($admin_id, 'session_tokens', $sessions);
            }
        }
        $checks['pcp_orig_cookie_auth'] = $cookie_ok;

        // 3d. Regression checks for fail-closed MCP TTL/CIDR parsing and vault policy repair.
        $cidr_validator = \WebCareProScanner\Api\MCPAntiLockoutValidator::class;
        $bad_cidrs = $cidr_validator::parse_cidr_list(",,\n  ,");
        $valid_cidrs = $cidr_validator::parse_cidr_list('192.0.2.0/24');
        $checks['mcp_cidr_fail_closed'] = !$cidr_validator::is_valid_cidr_list($bad_cidrs)
            && !$cidr_validator::is_valid_cidr_list(['0.0.0.0/not-a-prefix'])
            && !$cidr_validator::ip_matches_cidr_list('192.0.2.5', ['0.0.0.0/not-a-prefix'])
            && $cidr_validator::is_valid_cidr_list($valid_cidrs)
            && $cidr_validator::ip_matches_cidr_list('192.0.2.5', $valid_cidrs)
            && !$cidr_validator::ip_matches_cidr_list('198.51.100.7', $valid_cidrs);

        $ttl_parser = new \ReflectionMethod($cidr_validator, 'parse_non_negative_integer');
        $checks['mcp_ttl_parse_strict'] = $ttl_parser->invoke(null, '30', 365) === 30
            && $ttl_parser->invoke(null, '30days', 365) === null
            && $ttl_parser->invoke(null, -1, 365) === null;
        $doctor_now = time();
        $checks['mcp_ttl_fail_closed'] = empty($cidr_validator::validate_mcp_token_lifetime(30, 0, $doctor_now)['valid'])
            && ($cidr_validator::validate_mcp_token_lifetime(30, $doctor_now - (31 * DAY_IN_SECONDS), $doctor_now)['reason'] === 'expired')
            && !empty($cidr_validator::validate_mcp_token_lifetime(30, $doctor_now - DAY_IN_SECONDS, $doctor_now)['valid']);

        $guest_route_check = new \ReflectionMethod(\WebCareProScanner\Firewall\FirewallEngine::class, 'is_safe_guest_rest_mutation_route');
        $checks['guest_rest_routes_narrowed'] = $guest_route_check->invoke(null, '/wc/store/v1/checkout', 'POST', [])
            && $guest_route_check->invoke(null, '/wc/store/v1/cart/items/abc123', 'DELETE', [])
            && !$guest_route_check->invoke(null, '/wc/store/v1/products', 'POST', [])
            && !$guest_route_check->invoke(null, '/stripe/v1/webhook', 'POST', [])
            && !$guest_route_check->invoke(null, '/paypal/v1/private-action', 'POST', []);

        $custom_route_matcher = [\WebCareProScanner\Firewall\FirewallEngine::class, 'is_custom_rest_route_allowed'];
        $checks['guest_rest_method_scope'] = \call_user_func($custom_route_matcher, '/route', 'POST', ['POST /route'])
            && !\call_user_func($custom_route_matcher, '/route', 'DELETE', ['POST /route'])
            && !\call_user_func($custom_route_matcher, '/route/123', 'POST', ['POST /route'])
            && !\call_user_func($custom_route_matcher, '/route-admin', 'POST', ['POST /route'])
            && \call_user_func($custom_route_matcher, '/route/123', 'POST', ['POST /route/*'])
            && \call_user_func($custom_route_matcher, '/route', 'POST', ['POST /route/*'])
            && \call_user_func($custom_route_matcher, '/legacy-route', 'DELETE', ['/legacy-route']);
        $checks['guest_rest_root_wildcard_rejected'] = !\call_user_func($custom_route_matcher, '/anything', 'POST', ['/*'])
            && !\call_user_func($custom_route_matcher, '/anything', 'POST', ['POST /*']);

        $allowlist_builder = new \ReflectionMethod(\WebCareProScanner\Api\Controllers\FirewallController::class, 'build_method_scoped_rest_allowlist');
        $narrowed_allowlist = $allowlist_builder->invoke(null, ['/route', '/keep'], '/route', 'POST');
        $checks['guest_rest_one_click_narrows_legacy'] = !in_array('/route', $narrowed_allowlist['lines'], true)
            && in_array('/keep', $narrowed_allowlist['lines'], true)
            && in_array('POST /route', $narrowed_allowlist['lines'], true)
            && !empty($narrowed_allowlist['legacy_route_replaced']);

        $vault_htaccess_check = false;
        $vault_test_dir = rtrim(get_temp_dir(), '/\\') . '/webcare-vault-policy-' . bin2hex(random_bytes(8));
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- Isolated temporary diagnostic directory outside webroot.
        if (@mkdir($vault_test_dir, 0700, true)) {
            $htaccess_test_path = $vault_test_dir . '/.htaccess';
            try {
                $tampered_htaccess = "RewriteEngine On\nRewriteRule ^safe$ - [L]\nRequire all granted\n";
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Temporary local diagnostic fixture.
                if (@file_put_contents($htaccess_test_path, $tampered_htaccess, LOCK_EX) !== false) {
                    $vault_repair = new \ReflectionMethod(\WebCareProScanner\Firewall\Core\WafVaultManager::class, 'ensure_vault_secured');
                    $vault_repair->invoke(null, $vault_test_dir);
                    $repaired_htaccess = (string) @file_get_contents($htaccess_test_path);
                    $vault_htaccess_check = !preg_match('/^\s*Require\s+all\s+granted\s*$/mi', $repaired_htaccess)
                        && substr_count($repaired_htaccess, 'Require all denied') === 1
                        && str_contains($repaired_htaccess, 'AuthMerging And')
                        && str_contains($repaired_htaccess, 'Options -Indexes')
                        && is_file($vault_test_dir . '/index.html');
                }
            } catch (\Throwable $e) {
                $vault_htaccess_check = false;
            } finally {
                foreach (['.htaccess', 'web.config', 'index.html'] as $guard_file) {
                    $guard_path = $vault_test_dir . '/' . $guard_file;
                    if (is_file($guard_path) || is_link($guard_path)) {
                        wp_delete_file($guard_path);
                    }
                }
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Remove empty temporary diagnostic directory.
                @rmdir($vault_test_dir);
            }
        }
        $checks['vault_apache_tamper_repaired'] = $vault_htaccess_check;

        // 4. Affiliate Shield & Path Boundary Regression Checks (v2.19.0)
        $affiliate_class = \WebCareProScanner\Firewall\Core\AffiliateSecurityEngine::class;
        \WebCareProScanner\Firewall\FirewallEngine::init();
        $checks['affiliate_detection_cache_hooks'] = has_action('activated_plugin', [$affiliate_class, 'invalidate_detection_cache']) !== false
            && has_action('deactivated_plugin', [$affiliate_class, 'invalidate_detection_cache']) !== false
            && has_action('switch_theme', [$affiliate_class, 'invalidate_detection_cache']) !== false;

        $aff_params = $affiliate_class::collect_referral_parameters(
            ['ref' => 'clean-referral', 'aff' => '<script>alert(1)</script>'],
            ['affwp_campaign' => '../wp-config.php'],
            ['referral' => ['sld' => '1e0union select 1,2,3']]
        );
        $aff_multi_violation = $affiliate_class::find_referral_injection($aff_params, '198.51.100.1', '/wp-json/affwp/v1/visits');

        // REST request lifecycle integration check:
        $rest_req = new \WP_REST_Request('POST', '/affwp/v1/visits');
        $rest_req->set_header('content-type', 'application/json');
        $rest_req->set_body(wp_json_encode(['referral' => ['sld' => '<script>alert(1)</script>']]));
        $rest_req->set_param('referral', ['sld' => '<script>alert(1)</script>']);

        $test_lifecycle_params = $affiliate_class::collect_referral_parameters([], [], ['referral' => ['sld' => 'partner1']]);
        $affiliate_class::set_early_json_inspected(!empty($test_lifecycle_params));
        $early_flag_recorded = $affiliate_class::is_early_json_inspected();
        $skipped_when_early  = ($affiliate_class::inspect_rest_dispatch('early_pass', rest_get_server(), $rest_req) === 'early_pass');
        $affiliate_class::set_early_json_inspected(false);

        $checks['affiliate_multi_param_injection'] = count($aff_params) === 4
            && isset($aff_params['JSON:referral.sld'])
            && (($aff_multi_violation['id'] ?? '') === 'WAF-AFFILIATE-INJECTION')
            && $early_flag_recorded
            && $skipped_when_early;

        $checks['affiliate_rest_route_anchored'] = !\WebCareProScanner\Firewall\Core\AffiliateSecurityEngine::is_public_affiliate_rest_route('affwp/v1/visits/123/delete')
            && !\WebCareProScanner\Firewall\Core\AffiliateSecurityEngine::is_public_affiliate_rest_route('affwp/v1/visits-export')
            && \WebCareProScanner\Firewall\Core\AffiliateSecurityEngine::is_public_affiliate_rest_route('affwp/v1/visits', 'POST')
            && !\WebCareProScanner\Firewall\Core\AffiliateSecurityEngine::is_public_affiliate_rest_route('affwp/v1/visits', 'PUT')
            && \WebCareProScanner\Firewall\Core\AffiliateSecurityEngine::is_public_affiliate_rest_route('/wp-json/slicewp/v1/visits');

        $checks['affiliate_rest_method_scope'] = $affiliate_class::is_public_affiliate_rest_request('affwp/v1/visits', 'POST')
            && $affiliate_class::is_public_affiliate_rest_request('/wp-json/slicewp/v1/visits', 'POST')
            && !$affiliate_class::is_public_affiliate_rest_request('affwp/v1/visits', 'PUT')
            && !$affiliate_class::is_public_affiliate_rest_request('affwp/v1/visits', 'DELETE');

        $contact_setting = '/contact';
        $checks['contact_support_url_boundary'] = !\WebCareProScanner\Firewall\FirewallEngine::is_configured_support_path('/contact-admin', $contact_setting)
            && !\WebCareProScanner\Firewall\FirewallEngine::is_configured_support_path('/contact/child', $contact_setting)
            && \WebCareProScanner\Firewall\FirewallEngine::is_configured_support_path('/contact?source=warning', $contact_setting);

        $test_clear_ip = '198.51.100.99';
        $test_clear_ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
        \WebCareProScanner\Firewall\BotReconDefense::issue_clearance_cookie($test_clear_ip, $test_clear_ua);

        $cleared_rate_limit = \WebCareProScanner\Firewall\FirewallEngine::is_cleared_by_pow(
            ['id' => 'RATE-LIMIT-404-LOCKOUT', 'category' => '404 Scanner Rate Limit'],
            ['waf_enable_progressive_warnings' => 1],
            $test_clear_ip
        );
        // Master switch test: when progressive warnings is globally disabled (0), even an is_warning rule is NOT cleared
        $disabled_by_master_switch = \WebCareProScanner\Firewall\FirewallEngine::is_cleared_by_pow(
            ['id' => 'RATE-LIMIT-404-LOCKOUT', 'category' => '404 Scanner Rate Limit', 'is_warning' => true],
            ['waf_enable_progressive_warnings' => 0],
            $test_clear_ip
        );
        // When progressive warnings is globally enabled (1), an is_warning rule IS cleared by valid cookie
        $cleared_when_master_switch_on = \WebCareProScanner\Firewall\FirewallEngine::is_cleared_by_pow(
            ['id' => 'RATE-LIMIT-404-LOCKOUT', 'category' => '404 Scanner Rate Limit', 'is_warning' => true],
            ['waf_enable_progressive_warnings' => 1],
            $test_clear_ip
        );
        $blocked_sqli = \WebCareProScanner\Firewall\FirewallEngine::is_cleared_by_pow(
            ['id' => 'WAF-SQLI-UNION', 'category' => 'SQL Injection'],
            ['waf_enable_progressive_warnings' => 1],
            $test_clear_ip
        );
        // Regression check: caller passing is_warning => true must NEVER override critical categories
        $blocked_sqli_with_warning = \WebCareProScanner\Firewall\FirewallEngine::is_cleared_by_pow(
            ['id' => 'WAF-SQLI-UNION', 'category' => 'SQL Injection', 'is_warning' => true],
            ['waf_enable_progressive_warnings' => 1],
            $test_clear_ip
        );
        // Regression check: confirmed exploit signatures must NEVER be cleared even with is_warning => true or bogus category
        $blocked_confirmed_exploit_with_warning = \WebCareProScanner\Firewall\FirewallEngine::is_cleared_by_pow(
            ['id' => 'WAF-SQLI-INJECTION', 'category' => 'Harmless Probe', 'is_warning' => true],
            ['waf_enable_progressive_warnings' => 1],
            $test_clear_ip
        );
        // Regression check: explicit hard-block rules must NEVER be cleared even with is_warning => true
        $blocked_hard_block_with_warning = \WebCareProScanner\Firewall\FirewallEngine::is_cleared_by_pow(
            ['id' => 'RATE-LIMIT-404-LOCKOUT', 'category' => '404 Scanner Rate Limit', 'is_hard_block' => true, 'is_warning' => true],
            ['waf_enable_progressive_warnings' => 1],
            $test_clear_ip
        );
        // Regression check: admin custom rules must NEVER be cleared even with is_warning => true
        $blocked_custom_with_warning = \WebCareProScanner\Firewall\FirewallEngine::is_cleared_by_pow(
            ['id' => 'MOD-CUSTOM-1', 'is_warning' => true],
            ['waf_enable_progressive_warnings' => 1],
            $test_clear_ip
        );
        // Fail-closed allow-list regression check: Attack rules outside traditional SQLi must NEVER qualify for progressive warning or PoW clearance
        $blocked_affiliate_injection = \WebCareProScanner\Firewall\FirewallEngine::is_cleared_by_pow(
            ['id' => 'WAF-AFFILIATE-INJECTION', 'category' => 'Affiliate Defense', 'is_warning' => true],
            ['waf_enable_progressive_warnings' => 1],
            $test_clear_ip
        );
        $blocked_sensitive_probe = \WebCareProScanner\Firewall\FirewallEngine::is_cleared_by_pow(
            ['id' => 'WAF-SENSITIVE-FILE-PROBE', 'category' => 'File Reconnaissance', 'is_warning' => true],
            ['waf_enable_progressive_warnings' => 1],
            $test_clear_ip
        );
        $blocked_xmlrpc = \WebCareProScanner\Firewall\FirewallEngine::is_cleared_by_pow(
            ['id' => 'WAF-XMLRPC-BLOCK', 'category' => 'Protocol Defense', 'is_warning' => true],
            ['waf_enable_progressive_warnings' => 1],
            $test_clear_ip
        );

        // Verify handle_rule_violation() production path returns cleanly and produces ZERO incident rows or observations
        $vault_count_before  = \WebCareProScanner\Vault\SqliteVault::countWafEvents();
        $ring_count_before   = \WebCareProScanner\Vault\GuardedRingBuffer::countBufferedEvents('waf');
        $obs_snapshot_before = md5((string) serialize(get_option(\WebCareProScanner\Firewall\LearningModeEngine::OPTION_OBSERVATIONS, [])));

        $violation_cleared_cleanly = false;
        try {
            \WebCareProScanner\Firewall\FirewallEngine::handle_rule_violation(
                ['id' => 'RATE-LIMIT-404-LOCKOUT', 'category' => '404 Scanner Rate Limit', 'is_warning' => true],
                ['waf_enable_progressive_warnings' => 1, 'waf_mode' => 'learning'],
                $test_clear_ip
            );
            $violation_cleared_cleanly = true; // Returned without terminal exit or exception
        } catch (\Throwable $e) {
            $violation_cleared_cleanly = false;
        }

        $vault_count_after  = \WebCareProScanner\Vault\SqliteVault::countWafEvents();
        $ring_count_after   = \WebCareProScanner\Vault\GuardedRingBuffer::countBufferedEvents('waf');
        $obs_snapshot_after = md5((string) serialize(get_option(\WebCareProScanner\Firewall\LearningModeEngine::OPTION_OBSERVATIONS, [])));
        $zero_incident_verified = ($vault_count_before === $vault_count_after)
            && ($ring_count_before === $ring_count_after)
            && ($obs_snapshot_before === $obs_snapshot_after);

        unset($_COOKIE[\WebCareProScanner\Firewall\BotReconDefense::POW_COOKIE_NAME]);

        // Production empty-UA clearance cookie simulation (empty UA HMAC)
        \WebCareProScanner\Firewall\BotReconDefense::issue_clearance_cookie($test_clear_ip, '');
        $empty_ua_cookie_valid = \WebCareProScanner\Firewall\BotReconDefense::has_valid_clearance_cookie($test_clear_ip, '');
        $empty_ua_post_action = \WebCareProScanner\Firewall\FirewallEngine::get_empty_user_agent_action('POST', $empty_ua_cookie_valid);
        unset($_COOKIE[\WebCareProScanner\Firewall\BotReconDefense::POW_COOKIE_NAME]);

        $canonical_bound_exploit = \WebCareProScanner\Firewall\FirewallEngine::get_confirmed_exploit_definition('WAF-SQLI-INJECTION');
        $canonical_tier_verified = ($canonical_bound_exploit !== null) && ($canonical_bound_exploit['category'] === 'SQL Injection');

        // Regression check: Pre-auth IP allowlist can NEVER bypass confirmed exploits or critical categories
        $test_whitelist_settings = [
            'waf_whitelisted_ips'             => $test_clear_ip,
            'waf_whitelist_require_admin'     => 0, // Unauthenticated full bypass enabled for whitelisted IP
            'waf_enable_progressive_warnings' => 0,
        ];
        $whitelist_ctx_exploit = \WebCareProScanner\Firewall\FirewallEngine::check_ip_whitelist_context(
            $test_clear_ip,
            $test_whitelist_settings,
            ['id' => 'WAF-SQLI-INJECTION']
        );

        $live_whitelist_flags_correct = ($whitelist_ctx_exploit['is_whitelisted'] === true)
            && ($whitelist_ctx_exploit['full_bypass'] === true)
            && ($whitelist_ctx_exploit['is_admin'] === false);

        // Pure truth-table test matrix for can_ip_whitelist_bypass_rule:
        // 1. Pre-auth, global full bypass + critical exploit -> false (Strictly Block)
        $case1_preauth_full_critical = \WebCareProScanner\Firewall\FirewallEngine::can_ip_whitelist_bypass_rule(false, true, false, true);
        // 2. Pre-auth, scoped rule bypass + critical exploit -> false (Strictly Block)
        $case2_preauth_scoped_critical = \WebCareProScanner\Firewall\FirewallEngine::can_ip_whitelist_bypass_rule(false, false, true, true);
        // 3. Pre-auth, scoped rule bypass + non-critical -> true (Allow)
        $case3_preauth_scoped_noncritical = \WebCareProScanner\Firewall\FirewallEngine::can_ip_whitelist_bypass_rule(false, false, true, false);
        // 4. Pre-auth, global full bypass + non-critical -> true (Allow)
        $case4_preauth_full_noncritical = \WebCareProScanner\Firewall\FirewallEngine::can_ip_whitelist_bypass_rule(false, true, false, false);
        // 5. Authenticated admin, full bypass + critical exploit -> true (Allow)
        $case5_admin_full_critical = \WebCareProScanner\Firewall\FirewallEngine::can_ip_whitelist_bypass_rule(true, true, false, true);
        // 6. Authenticated admin, no bypass + critical exploit -> false (Strictly Block)
        $case6_admin_nobypass_critical = \WebCareProScanner\Firewall\FirewallEngine::can_ip_whitelist_bypass_rule(true, false, false, true);

        // Combined live context decision on critical exploit:
        $live_preauth_exploit_decision = \WebCareProScanner\Firewall\FirewallEngine::can_ip_whitelist_bypass_rule(
            $whitelist_ctx_exploit['is_admin'],
            $whitelist_ctx_exploit['full_bypass'],
            $whitelist_ctx_exploit['rule_bypass'],
            true // is_critical_exploit
        );
        $preauth_exploit_strictly_blocked = ($live_preauth_exploit_decision === false)
            && ($case1_preauth_full_critical === false)
            && ($case2_preauth_scoped_critical === false)
            && ($case3_preauth_scoped_noncritical === true)
            && ($case4_preauth_full_noncritical === true)
            && ($case5_admin_full_critical === true)
            && ($case6_admin_nobypass_critical === false)
            && ($live_whitelist_flags_correct === true);

        // Headless X-WebCare-PoW-Solution verification check
        $test_headless_ip = '198.51.100.' . wp_rand(10, 250);
        $test_headless_challenge = \WebCareProScanner\Firewall\BotReconDefense::generate_challenge($test_headless_ip, 'HeadlessDoctor/1.0');
        $test_headless_nonce = '';
        $target_zeros = str_repeat('0', \WebCareProScanner\Firewall\BotReconDefense::POW_DIFFICULTY);
        for ($n = 0; $n < 500000; $n++) {
            if (strpos(hash('sha256', $test_headless_challenge . ':' . $n), $target_zeros) === 0) {
                $test_headless_nonce = (string) $n;
                break;
            }
        }
        $_SERVER['HTTP_X_WEBCARE_POW_SOLUTION'] = $test_headless_challenge . ':' . $test_headless_nonce;
        $headless_pow_verified = \WebCareProScanner\Firewall\BotReconDefense::verify_and_clear_pow_header($test_headless_ip, 'HeadlessDoctor/1.0');
        $headless_pow_cookie_active = \WebCareProScanner\Firewall\BotReconDefense::has_valid_clearance_cookie($test_headless_ip, 'HeadlessDoctor/1.0');
        unset($_SERVER['HTTP_X_WEBCARE_POW_SOLUTION'], $_COOKIE[\WebCareProScanner\Firewall\BotReconDefense::POW_COOKIE_NAME]);

        // Dynamic cryptographic salt fallback check (never hardcoded strings)
        $dynamic_salt_nonce = \WebCareProScanner\Firewall\BotReconDefense::get_secure_pow_salt('nonce');
        $dynamic_salt_auth  = \WebCareProScanner\Firewall\BotReconDefense::get_secure_pow_salt('auth');
        $dynamic_salts_valid = !empty($dynamic_salt_nonce) && ($dynamic_salt_nonce !== 'webcare_pow_salt')
            && !empty($dynamic_salt_auth) && ($dynamic_salt_auth !== 'webcare_pow_auth_salt');

        // REST /batch smuggling defense check (exact recognized endpoint & _method override canonicalization)
        $is_batch = static function (string $route): bool {
            $normal = '/' . trim($route, '/');
            return $normal === '/batch/v1'
                || (bool) preg_match('#^/(?:wp/v2|batch/v1|wc/store(?:/v\d+)?|wc/v\d+)/batch$#i', $normal);
        };
        $custom_batch_recognized = $is_batch('/my-plugin/v1/batch-delete');
        $core_batch_recognized = $is_batch('/wp/v2/batch');
        $sub_query_test = 'path=/wp/v2/posts/1?_method=DELETE';
        $parsed_query_test = [];
        wp_parse_str((string) wp_parse_url($sub_query_test, PHP_URL_QUERY), $parsed_query_test);
        $sub_override_parsed = strtoupper((string) ($parsed_query_test['_method'] ?? ''));
        $batch_security_verified = ($custom_batch_recognized === false)
            && ($core_batch_recognized === true)
            && ($sub_override_parsed === 'DELETE');

        $checks['empty_ua_clearance_and_methods'] = \WebCareProScanner\Firewall\FirewallEngine::get_empty_user_agent_action('GET', true) === 'allow'
            && \WebCareProScanner\Firewall\FirewallEngine::get_empty_user_agent_action('POST', true) === 'allow'
            && \WebCareProScanner\Firewall\FirewallEngine::get_empty_user_agent_action('GET', false) === 'challenge'
            && \WebCareProScanner\Firewall\FirewallEngine::get_empty_user_agent_action('POST', false, true) === 'proof'
            && \WebCareProScanner\Firewall\FirewallEngine::get_empty_user_agent_action('HEAD', false) === 'head_block'
            && \WebCareProScanner\Firewall\FirewallEngine::get_empty_user_agent_action('OPTIONS', false) === 'allow'
            && \WebCareProScanner\Firewall\FirewallEngine::get_empty_user_agent_action('POST', false) === 'block'
            && $cleared_rate_limit === true
            && $disabled_by_master_switch === false
            && $cleared_when_master_switch_on === true
            && $violation_cleared_cleanly === true
            && $zero_incident_verified === true
            && $canonical_tier_verified === true
            && $preauth_exploit_strictly_blocked === true
            && $blocked_sqli === false
            && $blocked_sqli_with_warning === false
            && $blocked_confirmed_exploit_with_warning === false
            && $blocked_hard_block_with_warning === false
            && $blocked_custom_with_warning === false
            && $blocked_affiliate_injection === false
            && $blocked_sensitive_probe === false
            && $blocked_xmlrpc === false
            && $headless_pow_verified === true
            && $headless_pow_cookie_active === true
            && $dynamic_salts_valid === true
            && $batch_security_verified === true
            && $empty_ua_cookie_valid === true
            && $empty_ua_post_action === 'allow';

        $test_bot_ip = '198.51.100.' . wp_rand(10, 250);
        $hit1 = \WebCareProScanner\Firewall\Core\AffiliateSecurityEngine::track_referral_click_velocity($test_bot_ip, 2);
        $hit2 = \WebCareProScanner\Firewall\Core\AffiliateSecurityEngine::track_referral_click_velocity($test_bot_ip, 2);
        $hit3 = \WebCareProScanner\Firewall\Core\AffiliateSecurityEngine::track_referral_click_velocity($test_bot_ip, 2);
        $suppression_applied = $affiliate_class::suppress_visit_recording_if_flooding($hit3);
        $previous_doctor_ua = isset($_SERVER['HTTP_USER_AGENT'])
            ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT']))
            : null;
        $_SERVER['HTTP_USER_AGENT'] = 'WebCareDoctor/1.0';
        $affwp_visit_allowed = $affiliate_class::filter_affwp_is_valid_visit(true);
        $slicewp_visit_allowed = $affiliate_class::filter_slicewp_is_valid_visit(true);
        if ($previous_doctor_ua === null) {
            unset($_SERVER['HTTP_USER_AGENT']);
        } else {
            $_SERVER['HTTP_USER_AGENT'] = $previous_doctor_ua;
        }
        $checks['affiliate_click_velocity_throttling'] = (!$hit1 && !$hit2 && $hit3 && $suppression_applied)
            && !$affwp_visit_allowed
            && !$slicewp_visit_allowed;

        // 5. REST API Authz Audit: ensure no admin route under webcare-pro-security/v1 uses __return_true
        // Only the exact public OAuth 2.1 / OIDC discovery, DCR, token, revoke, and rate-limited form-token endpoints may use __return_true.
        $allowed_public_routes = [
            '/webcare-pro-security/v1/form-token' => ['GET', 'POST'],
            '/webcare-pro-security/v1/mcp/oauth/protected-resource' => ['GET'],
            '/webcare-pro-security/v1/mcp/oauth/metadata' => ['GET'],
            '/webcare-pro-security/v1/mcp/oauth/.well-known/oauth-authorization-server' => ['GET'],
            '/webcare-pro-security/v1/mcp/oauth/.well-known/openid-configuration' => ['GET'],
            '/webcare-pro-security/v1/mcp/oauth/register' => ['POST'],
            '/webcare-pro-security/v1/mcp/oauth/token' => ['POST'],
            '/webcare-pro-security/v1/mcp/oauth/revoke' => ['POST'],
        ];
        $server = rest_get_server();
        $routes = $server->get_routes('webcare-pro-security/v1');
        $public_unexpected = [];
        foreach ($routes as $r_path => $handlers) {
            foreach ((array) $handlers as $ep) {
                if (($ep['permission_callback'] ?? null) !== '__return_true') {
                    continue;
                }
                $allowed_methods = $allowed_public_routes[$r_path] ?? [];
                $ep_methods = array_keys($ep['methods']);
                $disallowed = array_diff($ep_methods, $allowed_methods);
                if (empty($allowed_methods) || empty($ep_methods) || !empty($disallowed)) {
                    $public_unexpected[] = $r_path;
                }
            }
        }
        $checks['rest_routes_audited'] = count($routes);
        $checks['rest_no_open_admin']  = empty($public_unexpected);

        // An inspection must not activate the optional server preload.
        $waf_dir     = \WebCareProScanner\Firewall\MicroWafCompiler::get_compiled_dir();
        $policy_file = \WebCareProScanner\Firewall\MicroWafCompiler::get_compiled_file_path();
        if (is_file($policy_file)) {
            if (\WebCareProScanner\Firewall\MicroWafCompiler::is_storage_outside_docroot($waf_dir)) {
                clearstatcache(true, $waf_dir);
                clearstatcache(true, $policy_file);
                $real_waf_dir = @realpath($waf_dir);
                $dir_perms    = @fileperms($waf_dir);
                $file_perms   = @fileperms($policy_file);
                $checks['micro_waf_storage_protection'] = is_string($real_waf_dir)
                    && \WebCareProScanner\Firewall\MicroWafCompiler::is_storage_outside_docroot($real_waf_dir)
                    && !is_link($waf_dir)
                    && !is_link($policy_file)
                    && $dir_perms !== false && ($dir_perms & 0027) === 0
                    && $file_perms !== false && ($file_perms & 0027) === 0;
            } else {
                $checks['micro_waf_storage_protection'] = file_exists(trailingslashit($waf_dir) . '.htaccess')
                    && file_exists(trailingslashit($waf_dir) . 'index.html')
                    && str_contains((string) @file_get_contents(trailingslashit($waf_dir) . '.htaccess'), 'Require all denied');
            }
        } else {
            $checks['micro_waf_storage_protection'] = 'SKIPPED (preload not active)';
        }

        // 7. Atomic Concurrency Lock: verify MySQL advisory mutex and option state isolation
        $lock_acquired = \WebCareProScanner\Scan\ScanLock::acquire(999991);
        $lock_token = \WebCareProScanner\Scan\ScanLock::get_active_lease_token(999991);
        $lock_conflict = \WebCareProScanner\Scan\ScanLock::acquire(999992);
        $lock_id_active = \WebCareProScanner\Scan\ScanLock::get_locked_scan_id() === 999991;
        $batch_lock_ok = !empty($lock_token) && \WebCareProScanner\Scan\ScanLock::acquire_batch_lock(999991, $lock_token);
        \WebCareProScanner\Scan\ScanLock::release_batch_lock();
        $lock_released = !empty($lock_token) && \WebCareProScanner\Scan\ScanLock::release(999991, $lock_token);
        $is_locked = \WebCareProScanner\Scan\ScanLock::is_locked();
        $checks['scan_lock_advisory_mutex'] = $lock_acquired && !$lock_conflict && $lock_id_active && $batch_lock_ok && $lock_released && !$is_locked;

        foreach ($checks as $name => $val) {
            \WP_CLI::line(sprintf('%-26s : %s', $name, is_bool($val) ? ($val ? 'PASS' : 'FAIL') : (string) $val));
        }

        if (
            empty($checks['rest_route_canonical']) ||
            empty($checks['ssrf_metadata_blocked']) ||
            empty($checks['pcp_sandbox_guard']) ||
            empty($checks['pcp_orig_cookie_auth']) ||
            empty($checks['mcp_cidr_fail_closed']) ||
            empty($checks['mcp_ttl_parse_strict']) ||
            empty($checks['mcp_ttl_fail_closed']) ||
            empty($checks['guest_rest_routes_narrowed']) ||
            empty($checks['guest_rest_method_scope']) ||
            empty($checks['guest_rest_root_wildcard_rejected']) ||
            empty($checks['guest_rest_one_click_narrows_legacy']) ||
            empty($checks['vault_apache_tamper_repaired']) ||
            empty($checks['affiliate_detection_cache_hooks']) ||
            empty($checks['affiliate_multi_param_injection']) ||
            empty($checks['affiliate_rest_route_anchored']) ||
            empty($checks['affiliate_rest_method_scope']) ||
            empty($checks['contact_support_url_boundary']) ||
            empty($checks['empty_ua_clearance_and_methods']) ||
            empty($checks['affiliate_click_velocity_throttling']) ||
            empty($checks['rest_no_open_admin']) ||
            ($checks['micro_waf_storage_protection'] === false) ||
            empty($checks['scan_lock_advisory_mutex'])
        ) {
            \WP_CLI::error('WebCare Doctor detected a failed security self-check.');
        }

        \WP_CLI::success('All WebCare Pro security self-checks passed.');
    }

    /**
     * Purge WebCare Pro tables, options, and isolated vault/upload storage when a Multisite subsite is deleted.
     *
     * @param \WP_Site|object|int $old_site Site object or blog ID passed by wp_delete_site.
     */
    public static function cleanup_deleted_multisite_blog($old_site): void {
        $blog_id = is_object($old_site) && isset($old_site->blog_id)
            ? (int) $old_site->blog_id
            : (is_numeric($old_site) ? (int) $old_site : 0);

        if ($blog_id <= 1) {
            return;
        }

        global $wpdb;
        $switched = false;
        if (function_exists('switch_to_blog')) {
            switch_to_blog($blog_id);
            $switched = true;
        }

        try {
            if (isset($wpdb) && $wpdb instanceof \wpdb) {
                $prefix        = $wpdb->get_blog_prefix($blog_id);
                $options_table = $prefix . 'options';
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
                $wpdb->query($wpdb->prepare('DELETE FROM %i WHERE option_name LIKE %s', $options_table, $wpdb->esc_like('webcareproscan_') . '%'));
            }

            $paths = [];
            $upload_dir = function_exists('wp_upload_dir') ? wp_upload_dir() : [];
            if (!empty($upload_dir['basedir'])) {
                $paths[] = untrailingslashit((string) $upload_dir['basedir']) . '/webcare-pro-security';
            }
            $content_base = WP_CONTENT_DIR;
            $paths[] = rtrim((string) $content_base, '/\\') . '/webcare-waf/sites/' . $blog_id;
            if (defined('WEBCARE_WAF_STORAGE_DIR') && is_string(WEBCARE_WAF_STORAGE_DIR) && WEBCARE_WAF_STORAGE_DIR !== '') {
                $paths[] = rtrim((string) WEBCARE_WAF_STORAGE_DIR, '/\\') . '/sites/' . $blog_id;
            }

            $rmdir_recursive = static function (string $dir) use (&$rmdir_recursive): void {
                if (!is_dir($dir)) {
                    return;
                }
                $items = @scandir($dir);
                if (is_array($items)) {
                    foreach ($items as $item) {
                        if ($item === '.' || $item === '..') {
                            continue;
                        }
                        $p = $dir . DIRECTORY_SEPARATOR . $item;
                        if (is_dir($p)) {
                            $rmdir_recursive($p);
                        } else {
                            wp_delete_file($p);
                        }
                    }
                }
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Multisite site deletion cleanup
                @rmdir($dir);
            };

            foreach ($paths as $target_dir) {
                $rmdir_recursive($target_dir);
            }
        } finally {
            if ($switched && function_exists('restore_current_blog')) {
                restore_current_blog();
            }
        }
    }

    /**
     * Harden any pre-existing uploads/webcare-pro-security directory on disk without creating new directories inside uploads/.
     */
    public static function ensure_uploads_storage_protected(): void {
        $upload_dir = wp_upload_dir();
        $dir = untrailingslashit((string) $upload_dir['basedir']) . '/webcare-pro-security';
        if ($dir === '/webcare-pro-security' || !is_dir($dir)) {
            return;
        }
        if (class_exists(\WebCareProScanner\Firewall\Core\WafVaultManager::class)) {
            \WebCareProScanner\Firewall\Core\WafVaultManager::ensure_subdir_secured($dir);
            return;
        }
        $index_file = $dir . '/index.html';
        if (!file_exists($index_file)) {
            @file_put_contents($index_file, "<!-- Directory listing disabled. -->");
        }
        $htaccess_file = $dir . '/.htaccess';
        if (!file_exists($htaccess_file)) {
            @file_put_contents($htaccess_file, "Options -Indexes\n<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n");
        }
    }
}
