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
        $content_dir = defined('WP_CONTENT_DIR') ? WP_CONTENT_DIR : ABSPATH . 'wp-content';
        return wp_normalize_path(trailingslashit($content_dir) . self::POLICY_FILE_NAME);
    }

    public const PROTECTED_SETTINGS_DENYLIST = [
        'waf_enabled',
        'waf_block_sqli',
        'waf_block_xss',
        'waf_block_ssrf_metadata',
        'waf_runtime_rasp_privilege_guard',
        'waf_enforce_host_allowlist',
        'auth_2fa_enabled',
        'auth_2fa_enforce_admins',
        'self_defense_watchdog_enabled',
    ];

    /**
     * Check if a developer-defined policy file exists.
     */
    public static function has_policy_file(): bool {
        return file_exists(self::get_policy_file_path());
    }

    /**
     * Load developer policy configuration and register custom hooks.
     * Enforces strict protection: strips core security keys from settings overrides.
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
                // If policy declares settings overrides, sanitize against denylist and apply via filter
                if (!empty($policy['settings_overrides']) && is_array($policy['settings_overrides'])) {
                    $sanitized_overrides = array_diff_key(
                        $policy['settings_overrides'],
                        array_flip(self::PROTECTED_SETTINGS_DENYLIST)
                    );

                    add_filter('webcareproscan_settings', static function (array $settings) use ($sanitized_overrides): array {
                        return array_merge($settings, $sanitized_overrides);
                    }, 999);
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
