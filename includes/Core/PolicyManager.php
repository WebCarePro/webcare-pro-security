<?php
declare(strict_types=1);

namespace WebCareProScanner\Core;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * PolicyManager
 *
 * Developer & Agency Code-First Policy Loader.
 * Inspects and loads WP_CONTENT_DIR . '/webcare-policy.php' (Git-trackable declarative policy file).
 * Allows overriding database settings, registering custom evaluators, and defining route exemptions.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class PolicyManager {

    public const POLICY_FILE_NAME = 'webcare-policy.php';

    /**
     * Get the absolute path to the declarative policy file.
     */
    public static function get_policy_file_path(): string {
        $content_dir = WP_CONTENT_DIR;
        return wp_normalize_path(trailingslashit($content_dir) . self::POLICY_FILE_NAME);
    }

    /**
     * Explicit allowlist of non-destructive, safe tuning settings permitted via `webcare-policy.php`.
     * Core WAF rules, authentication/2FA gates, allowlists/blocklists, MCP governance, API keys, and
     * uninstall data-deletion flags can NEVER be overridden through `settings_overrides`.
     */
    public const ALLOWED_SETTINGS_OVERRIDES = [
        'waf_forms_safe_mode',
        'waf_ecommerce_safe_mode',
        'waf_allow_page_builders',
        'waf_allow_jetpack_xmlrpc',
        'waf_allow_uptime_monitors',
        'waf_allow_central_management',
        'waf_ai_allow_search_citations',
        'waf_ai_throttle_training_scrapers',
        'waf_ai_challenge_stealth_agents',
        'waf_404_threshold',
        'waf_404_window_seconds',
        'waf_404_lockout_duration',
        'waf_admin_ajax_limit_per_min',
        'waf_max_inspected_body_bytes',
        'waf_log_retention_days',
        'waf_woo_checkout_max_attempts',
        'waf_woo_carding_lockout_duration',
        'waf_woo_coupon_max_failures',
        'waf_woo_coupon_lockout_duration',
        'waf_woo_reg_max_per_ip',
        'waf_woo_reg_window_hours',
        'waf_woo_max_cart_items',
        'waf_woo_add_to_cart_rate_limit',
        'waf_woo_scraping_max_requests',
        'waf_woo_scraping_lockout_duration',
        'form_min_interaction_seconds',
        'form_max_submits_per_window',
        'form_flood_window_minutes',
        'form_max_urls_allowed',
        'form_quarantine_enabled',
        'form_shadow_drop_campaigns',
        'login_spray_unique_users_threshold',
        'login_spray_dist_ips_threshold',
        'scan_batch_size',
        'scan_batch_delay_ms',
        'scan_adaptive_throttling',
        'scan_memory_safety_envelope',
        'scan_nist_cve_audit_enabled',
        'cron_log_retention_days',
        'header_hsts',
        'header_hsts_preload',
        'header_x_frame_options',
        'header_x_frame_options_mode',
        'header_nosniff',
        'header_referrer_policy',
        'header_referrer_policy_value',
        'header_permissions_policy',
        'header_permissions_policy_value',
        'header_xss_protection',
    ];

    /**
     * Explicit denylist of core enforcement, identity, allowlist/blocklist, secret, and uninstall keys
     * rejected unconditionally before allowlist intersection.
     */
    public const PROTECTED_SETTINGS_DENYLIST = [
        'waf_enabled',
        'waf_mode',
        'waf_learning_until',
        'waf_complementary_mode',
        'waf_block_sqli',
        'waf_block_xss',
        'waf_block_traversal',
        'waf_block_php_injection',
        'waf_block_ssrf_metadata',
        'waf_block_malicious_uploads',
        'waf_block_uploads_php_exec',
        'waf_block_sensitive_file_probes',
        'waf_block_null_byte_attacks',
        'waf_block_unsafe_http_methods',
        'waf_block_open_redirects',
        'waf_block_install_php',
        'waf_block_empty_user_agent',
        'waf_block_empty_post_ua_referer',
        'waf_block_rest_user_enum',
        'waf_block_author_scan',
        'waf_runtime_rasp_privilege_guard',
        'waf_upload_deep_mime_sanitizer',
        'waf_enforce_host_allowlist',
        'waf_allowed_host_aliases',
        'waf_whitelisted_ips',
        'waf_whitelist_require_admin',
        'waf_blocked_ips',
        'waf_whitelisted_urls',
        'waf_targeted_allowlist_rules',
        'waf_trusted_proxies',
        'trusted_proxy_ips',
        'trusted_proxy_header',
        'waf_cloudflare_proxy_trust_mode',
        'waf_cloudflare_origin_secret',
        'waf_rewrite_server_remote_addr',
        'waf_sec_fetch_consistency_enabled',
        'waf_strict_sec_fetch_pow',
        'waf_block_ai_prompt_injection',
        'login_hardening_enabled',
        'login_max_retries',
        'login_lockout_duration',
        'login_spray_defense_enabled',
        'form_spam_protection_enabled',
        'form_block_headless_browsers',
        'form_honeypot_enabled',
        'form_speed_gate_enabled',
        'form_flood_limit_enabled',
        'form_content_filtering',
        'form_campaign_fingerprinting_enabled',
        'auth_2fa_enabled',
        'auth_2fa_enforce_admins',
        'twofa_block_app_passwords',
        'self_defense_watchdog_enabled',
        'privacy_strict_local_mode',
        'privacy_allow_wp_org_checksums',
        'privacy_allow_cve_bulk_feed',
        'privacy_allow_wpvuln_lookup',
        'privacy_allow_threat_intel_ip',
        'privacy_allow_crawler_feeds',
        'privacy_allow_hibp_range',
        'privacy_allow_self_defense_manifest',
        'privacy_allow_cloudflare_edge',
        'privacy_allow_ai_byok',
        'privacy_allow_user_webhooks',
        'mcp_enabled',
        'mcp_token',
        'mcp_permission_scope',
        'mcp_allowed_cidrs',
        'delete_data_on_uninstall',
        'uninstall_drop_tables',
        'uninstall_delete_options',
        'uninstall_delete_crons',
        'uninstall_delete_uploads',
    ];

    /**
     * Privacy keys that webcare-policy.php may ONLY tighten (force strict ON / channels OFF),
     * never loosen (cannot disable strict local mode or enable outbound channels from wp-content/).
     */
    private const array PRIVACY_TIGHTEN_ONLY_ALLOW_KEYS = [
        'privacy_allow_wp_org_checksums',
        'privacy_allow_cve_bulk_feed',
        'privacy_allow_wpvuln_lookup',
        'privacy_allow_threat_intel_ip',
        'privacy_allow_crawler_feeds',
        'privacy_allow_hibp_range',
        'privacy_allow_self_defense_manifest',
        'privacy_allow_cloudflare_edge',
        'privacy_allow_ai_byok',
        'privacy_allow_user_webhooks',
    ];

    /**
     * Secret credentials and destructive uninstall flags that can NEVER be overridden via
     * `webcare-policy.php` or exported in portable JSON profiles — even under WEBCAREPROSCAN_POLICY_FULL_CONTROL.
     */
    private const array NEVER_OVERRIDE_SECRET_OR_DESTRUCTIVE_KEYS = [
        'mcp_token',
        'cloudflare_api_token',
        'waf_cloudflare_origin_secret',
        'openai_api_key',
        'gemini_api_key',
        'claude_api_key',
        'deepseek_api_key',
        'openrouter_api_key',
        'slack_webhook_url',
        'discord_webhook_url',
        'clickup_webhook_url',
        'asana_webhook_url',
        'generic_webhook_url',
        'delete_data_on_uninstall',
        'uninstall_drop_tables',
        'uninstall_delete_options',
        'uninstall_delete_crons',
        'uninstall_delete_uploads',
    ];

    /**
     * Dynamic key-pattern safeguard catching any future secret/credential/webhook setting keys.
     */
    private const string DYNAMIC_SECRET_KEY_REGEX = '/(?:secret|token|api_key|password|private_key|webhook_url)/i';

    /**
     * Strip both static secret/destructive keys and any key matching dynamic secret patterns.
     *
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    private static function strip_secret_and_destructive_keys(array $data): array {
        $filtered = array_diff_key($data, array_flip(self::NEVER_OVERRIDE_SECRET_OR_DESTRUCTIVE_KEYS));
        foreach (array_keys($filtered) as $key) {
            if (preg_match(self::DYNAMIC_SECRET_KEY_REGEX, (string) $key) === 1) {
                unset($filtered[$key]);
            }
        }
        return $filtered;
    }

    /**
     * Whether the server owner has explicitly opted into full GitOps control via wp-config.php.
     */
    public static function is_full_control_enabled(): bool {
        return defined('WEBCAREPROSCAN_POLICY_FULL_CONTROL') && WEBCAREPROSCAN_POLICY_FULL_CONTROL;
    }

    /**
     * Warn if full GitOps control is active while webcare-policy.php is writable by the PHP process.
     */
    public static function is_policy_file_writable_warning(): bool {
        if (!self::is_full_control_enabled()) {
            return false;
        }
        $path = self::get_policy_file_path();
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable
        return file_exists($path) && @is_writable($path);
    }

    /**
     * Filter a settings_overrides map through both protected denylist and explicit safe allowlist,
     * plus tighten-only privacy rules (can force strict local mode ON or channels OFF, never loosen).
     * When WEBCAREPROSCAN_POLICY_FULL_CONTROL is explicitly true in wp-config.php, non-secret WAF/firewall
     * settings may also be overridden for GitOps/agency workflows.
     *
     * @param array<string, mixed> $overrides
     * @param bool|null            $full_control_override Optional test override for WEBCAREPROSCAN_POLICY_FULL_CONTROL.
     * @return array<string, mixed>
     */
    public static function sanitize_settings_overrides(array $overrides, ?bool $full_control_override = null): array {
        $full_control = $full_control_override ?? self::is_full_control_enabled();

        if ($full_control) {
            $sanitized = self::strip_secret_and_destructive_keys($overrides);
            // Air-gap constant always takes precedence
            if (defined('WEBCAREPROSCAN_STRICT_LOCAL_ONLY') && WEBCAREPROSCAN_STRICT_LOCAL_ONLY) {
                $sanitized['privacy_strict_local_mode'] = true;
            }
            return $sanitized;
        }

        $without_denied = array_diff_key($overrides, array_flip(self::PROTECTED_SETTINGS_DENYLIST));
        $sanitized      = array_intersect_key($without_denied, array_flip(self::ALLOWED_SETTINGS_OVERRIDES));

        // Tighten-only privacy boundary: allow forcing strict local mode ON, never OFF.
        if (array_key_exists('privacy_strict_local_mode', $overrides) && $overrides['privacy_strict_local_mode'] === true) {
            $sanitized['privacy_strict_local_mode'] = true;
        }

        // Tighten-only privacy boundary: allow forcing any outbound channel OFF, never ON.
        foreach (self::PRIVACY_TIGHTEN_ONLY_ALLOW_KEYS as $privacy_key) {
            if (array_key_exists($privacy_key, $overrides) && $overrides[$privacy_key] === false) {
                $sanitized[$privacy_key] = false;
            }
        }

        return $sanitized;
    }

    /**
     * Export a portable, secret-stripped JSON policy profile with a SHA-256 integrity envelope.
     *
     * @param array<string, mixed>|null $settings Optional preloaded settings array.
     * @return array<string, mixed>
     */
    public static function export_portable_policy(?array $settings = null): array {
        $raw = $settings ?? (class_exists(\WebCareProScanner\System\SettingsManager::class)
            ? \WebCareProScanner\System\SettingsManager::get_settings()
            : []);

        $portable = self::strip_secret_and_destructive_keys($raw);
        ksort($portable);

        $encoded  = (string) json_encode($portable, JSON_UNESCAPED_SLASHES);
        $checksum = hash('sha256', $encoded);

        return [
            'schema'      => 'webcare-pro-policy-v1',
            'plugin'      => 'webcare-pro-security',
            'version'     => defined('WEBCAREPROSCAN_VERSION') ? WEBCAREPROSCAN_VERSION : '0.0.1',
            'exported_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'sha256'      => $checksum,
            'settings'    => $portable,
        ];
    }

    /**
     * Validate and import a portable policy profile exported via export_portable_policy().
     *
     * @param array<string, mixed> $bundle
     * @return array{success: bool, imported_count: int, message: string}
     */
    public static function import_portable_policy(array $bundle): array {
        if (($bundle['schema'] ?? '') !== 'webcare-pro-policy-v1' || !isset($bundle['settings']) || !is_array($bundle['settings'])) {
            return [
                'success'        => false,
                'imported_count' => 0,
                'message'        => __('Invalid policy bundle schema.', 'webcare-pro-security'),
            ];
        }

        $settings = $bundle['settings'];
        ksort($settings);

        // Mandatory 64-character hex SHA-256 integrity verification (never optional)
        $provided_hash = isset($bundle['sha256']) && is_string($bundle['sha256']) ? strtolower(trim($bundle['sha256'])) : '';
        if (preg_match('/^[a-f0-9]{64}$/', $provided_hash) !== 1) {
            return [
                'success'        => false,
                'imported_count' => 0,
                'message'        => __('Policy bundle is missing a valid 64-character SHA-256 integrity checksum.', 'webcare-pro-security'),
            ];
        }

        $expected = hash('sha256', (string) json_encode($settings, JSON_UNESCAPED_SLASHES));
        if (!hash_equals($expected, $provided_hash)) {
            return [
                'success'        => false,
                'imported_count' => 0,
                'message'        => __('Policy bundle SHA-256 integrity verification failed.', 'webcare-pro-security'),
            ];
        }

        // Strip secret/destructive keys (static + dynamic regex) unconditionally on import
        $safe = self::strip_secret_and_destructive_keys($settings);

        // Tighten-only privacy boundary: an imported bundle can narrow consent, never broaden it.
        $current = class_exists(\WebCareProScanner\System\SettingsManager::class)
            ? \WebCareProScanner\System\SettingsManager::get_settings()
            : [];
        if (array_key_exists('privacy_strict_local_mode', $safe) && $safe['privacy_strict_local_mode'] !== true) {
            unset($safe['privacy_strict_local_mode']);
        }
        foreach (self::PRIVACY_TIGHTEN_ONLY_ALLOW_KEYS as $privacy_key) {
            if (array_key_exists($privacy_key, $safe) && $safe[$privacy_key] !== false) {
                unset($safe[$privacy_key]);
            }
        }

        // Enforce wp-config.php air-gap lock so an imported bundle can never weaken strict local mode
        if (defined('WEBCAREPROSCAN_STRICT_LOCAL_ONLY') && WEBCAREPROSCAN_STRICT_LOCAL_ONLY) {
            $safe['privacy_strict_local_mode'] = true;
        }
        if (class_exists(\WebCareProScanner\System\SettingsManager::class)) {
            \WebCareProScanner\System\SettingsManager::save_settings(array_merge($current, $safe));
        }

        return [
            'success'        => true,
            'imported_count' => count($safe),
            /* translators: %d: number of imported settings keys */
            'message'        => sprintf(__('Imported %d portable policy settings cleanly.', 'webcare-pro-security'), count($safe)),
        ];
    }

    /**
     * Check if a developer-defined policy file exists.
     */
    public static function has_policy_file(): bool {
        return file_exists(self::get_policy_file_path());
    }

    /**
     * Load developer policy configuration and register custom hooks.
     * Enforces strict governance: permits ONLY explicitly allowlisted tuning keys in settings_overrides.
     *
     * @return array<string, mixed>
     */
    public static function load_policy(): array {
        $path = self::get_policy_file_path();
        if (!file_exists($path)) {
            return [];
        }

        try {
            $policy = @include $path;
            if (is_array($policy)) {
                // If policy declares settings overrides, intersect strictly with safe allowlist and strip protected keys
                if (!empty($policy['settings_overrides']) && is_array($policy['settings_overrides'])) {
                    $sanitized_overrides = self::sanitize_settings_overrides($policy['settings_overrides']);
                    if (!empty($sanitized_overrides)) {
                        add_filter('webcareproscan_settings', static function (array $settings) use ($sanitized_overrides): array {
                            return array_merge($settings, $sanitized_overrides);
                        }, 999);
                    }
                }

                if (!empty($policy['custom_crawlers']) && is_array($policy['custom_crawlers']) && class_exists(\WebCareProScanner\Firewall\CustomCrawlerRegistry::class)) {
                    \WebCareProScanner\Firewall\CustomCrawlerRegistry::set_policy_crawlers($policy['custom_crawlers']);
                }

                if (!empty($policy['allowed_cross_site_origins']) && is_array($policy['allowed_cross_site_origins'])) {
                    $policy_origins = array_values(array_filter(array_map('strval', $policy['allowed_cross_site_origins'])));
                    if (!empty($policy_origins)) {
                        add_filter('webcareproscan_allowed_cross_site_origins', static function ($origins) use ($policy_origins): array {
                            return array_values(array_unique(array_merge(is_array($origins) ? $origins : [], $policy_origins)));
                        }, 20);
                    }
                }

                if (!empty($policy['quarantine_exempt_sources']) && is_array($policy['quarantine_exempt_sources'])) {
                    $exempt_terms = array_values(array_filter(array_map(static fn($v): string => strtolower(trim((string) $v)), $policy['quarantine_exempt_sources'])));
                    if (!empty($exempt_terms)) {
                        add_filter('webcareproscan_quarantine_eligible_source', static function (bool $eligible, string $source) use ($exempt_terms): bool {
                            if (!$eligible) {
                                return false;
                            }
                            $src_lower = strtolower($source);
                            foreach ($exempt_terms as $term) {
                                if ($term !== '' && str_contains($src_lower, $term)) {
                                    return false;
                                }
                            }
                            return true;
                        }, 20, 2);
                    }
                }

                if (!empty($policy['spray_exempt_ips']) && is_array($policy['spray_exempt_ips'])) {
                    $exempt_ips = array_values(array_filter(array_map('trim', array_map('strval', $policy['spray_exempt_ips']))));
                    if (!empty($exempt_ips)) {
                        add_filter('webcareproscan_spray_exempt_ip', static function (bool $exempt, string $ip) use ($exempt_ips): bool {
                            if ($exempt) {
                                return true;
                            }
                            foreach ($exempt_ips as $range) {
                                if (class_exists(\WebCareProScanner\Firewall\Core\ClientIpResolver::class) && \WebCareProScanner\Firewall\Core\ClientIpResolver::ip_in_range($ip, $range)) {
                                    return true;
                                }
                                if (hash_equals($range, $ip)) {
                                    return true;
                                }
                            }
                            return false;
                        }, 20, 2);
                    }
                }

                return $policy;
            }
        } catch (\Throwable $e) {
            if (defined('WP_DEBUG') && WP_DEBUG) {
                // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
                @error_log('[WebCare Pro Policy Error] Failed loading webcare-policy.php: ' . $e->getMessage());
            }
        }

        return [];
    }
}
