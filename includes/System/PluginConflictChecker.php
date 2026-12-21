<?php

declare(strict_types=1);

namespace WebCareProScanner\System;

use WebCareProScanner\Firewall\MicroWafCompiler;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * PluginConflictChecker
 *
 * Read-only, memory-safe compatibility analyzer that inspects active plugins,
 * preload directives, and WebCare Pro settings to surface potential overlaps
 * in plain, calm, non-technical language. Never modifies third-party settings.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final readonly class PluginConflictChecker {

    /**
     * Run a full compatibility and conflict check against active plugins.
     *
     * @return array<string, mixed>
     */
    public static function run_check(): array {
        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }

        $all_plugins    = function_exists('get_plugins') ? get_plugins() : [];
        $active_plugins = (array) get_option('active_plugins', []);

        $reviewed = 0;

        $settings  = class_exists(SettingsManager::class) ? SettingsManager::get_settings() : [];
        $conflicts = [];

        foreach ($active_plugins as $plugin_file) {
            if (!is_string($plugin_file) || str_starts_with($plugin_file, 'webcare-pro-security/')) {
                continue;
            }

            ++$reviewed;
            $meta        = $all_plugins[$plugin_file] ?? [];
            $plugin_name = sanitize_text_field((string) ($meta['Name'] ?? basename($plugin_file, '.php')));
            $slug_lower  = strtolower($plugin_file . ' ' . $plugin_name);

            // 1. Overlapping Security / WAF / 2FA plugins
            if (preg_match('/\b(wordfence|ithemes|better-wp-security|solid-security|sucuri|all-in-one-wp-security|aiowps|malcare|ninjafirewall|wp-cerber|shield-security|wp-simple-firewall|bulletproof-security)\b/i', $slug_lower)) {
                $conflicts[] = [
                    'id'                 => 'overlap_waf_' . sanitize_key($plugin_file),
                    'severity'           => 'attention',
                    'plugin_name'        => $plugin_name,
                    'plugin_file'        => $plugin_file,
                    'category'           => __('Security & Firewall Overlap', 'webcare-pro-security'),
                    'plain_title'        => sprintf(
                        /* translators: %s: active plugin name */
                        __('%s may also offer firewall or login protection', 'webcare-pro-security'),
                        $plugin_name
                    ),
                    'extended_details'   => __('Running two full security firewalls at the same time can occasionally cause duplicate login lockouts, double 2FA prompts, or slower page loads because every visitor request is inspected twice.', 'webcare-pro-security'),
                    'recommended_action' => __('Keep your current access open and compare the times in both activity logs before making changes.', 'webcare-pro-security'),
                    'target_page'        => 'webcare-pro-firewall',
                    'target_tab'         => 'rules',
                ];
            }

            // 2. Standalone 2FA plugins when WebCare 2FA is active
            if (!empty($settings['auth_2fa_enabled']) && preg_match('/\b(two-factor|wp-2fa|google-authenticator|miniorange-2-factor)\b/i', $slug_lower)) {
                $conflicts[] = [
                    'id'                 => 'overlap_2fa_' . sanitize_key($plugin_file),
                    'severity'           => 'attention',
                    'plugin_name'        => $plugin_name,
                    'plugin_file'        => $plugin_file,
                    'category'           => __('Two-Factor Authentication (2FA)', 'webcare-pro-security'),
                    'plain_title'        => sprintf(
                        /* translators: %s: active plugin name */
                        __('%s may ask for a second 2FA code at login', 'webcare-pro-security'),
                        $plugin_name
                    ),
                    'extended_details'   => __('WebCare Pro already includes built-in 2FA and Passkeys. Having a second 2FA plugin active at the same time can ask administrators to enter two different verification codes when signing in.', 'webcare-pro-security'),
                    'recommended_action' => __('Keep a separate administrator session open. Verify another second factor and a recovery method before changing sign-in settings.', 'webcare-pro-security'),
                    'target_page'        => 'webcare-pro-login',
                    'target_tab'         => '2fa',
                    'fix_action'         => 'disable_webcare_2fa',
                    'fix_label'          => __('Review WebCare Pro two-factor settings', 'webcare-pro-security'),
                ];
            }

            // 3. Login URL customizers vs Login Hardening
            if (preg_match('/\b(wps-hide-login|rename-wp-login|hide-my-wp|perfmatters)\b/i', $slug_lower)) {
                $conflicts[] = [
                    'id'                 => 'overlap_login_url_' . sanitize_key($plugin_file),
                    'severity'           => 'info',
                    'plugin_name'        => $plugin_name,
                    'plugin_file'        => $plugin_file,
                    'category'           => __('Login Page Compatibility', 'webcare-pro-security'),
                    'plain_title'        => sprintf(
                        /* translators: %s: active plugin name */
                        __('%s may change the sign-in address', 'webcare-pro-security'),
                        $plugin_name
                    ),
                    'extended_details'   => __('Two login redirects can lead to a missing page or a redirect loop.', 'webcare-pro-security'),
                    'recommended_action' => __('Keep an administrator session open and test the intended sign-in URL in another window.', 'webcare-pro-security'),
                    'target_page'        => 'webcare-pro-login',
                    'target_tab'         => 'rules',
                ];
            }

            // 4. Full-page caching plugins
            if (preg_match('/\b(wp-rocket|litespeed-cache|w3-total-cache|wp-super-cache|wp-fastest-cache|flying-press|breeze|sg-cachepress|autoptimize)\b/i', $slug_lower)) {
                $conflicts[] = [
                    'id'                 => 'compat_cache_' . sanitize_key($plugin_file),
                    'severity'           => 'info',
                    'plugin_name'        => $plugin_name,
                    'plugin_file'        => $plugin_file,
                    'category'           => __('Page Caching Compatibility', 'webcare-pro-security'),
                    'plain_title'        => sprintf(
                        /* translators: %s: active plugin name */
                        __('%s may serve cached pages', 'webcare-pro-security'),
                        $plugin_name
                    ),
                    'extended_details' => __('Cached pages can affect form checks and response headers. Test a form submission with the cache enabled and compare the result on an uncached page.', 'webcare-pro-security'),
                    'recommended_action' => __('Compare a fresh private window with an existing session. Check the form time against firewall activity.', 'webcare-pro-security'),
                    'target_page'        => 'webcare-pro-logs',
                    'target_tab'         => 'firewall',
                ];
            }
        }

        // 5. Check PHP auto_prepend_file ownership for Preload Micro-WAF
        $auto_prepend = (string) ini_get('auto_prepend_file');
        if ($auto_prepend !== '' && !MicroWafCompiler::is_active_in_runtime()) {
            $conflicts[] = [
                'id'                 => 'env_auto_prepend_other',
                'severity'           => 'attention',
                'category'           => __('Server startup', 'webcare-pro-security'),
                'plain_title'        => __('PHP has a startup file configured', 'webcare-pro-security'),
                'extended_details'   => __('WebCare Pro could not confirm that its early firewall is running. Other startup files can change how requests are handled.', 'webcare-pro-security'),
                'recommended_action' => __('Check the preload status with your host. Leave the existing configuration in place until you know who manages it.', 'webcare-pro-security'),
                'target_page'        => 'webcare-pro-firewall',
                'target_tab'         => 'rules',
            ];
        }

        // 6. Check Cloudflare Proxy Real Visitor IP Restoration when Cloudflare is active
        $cf_headers_seen = !empty($_SERVER['HTTP_CF_CONNECTING_IP']) || !empty($_SERVER['HTTP_CF_RAY']);
        $cf_connected    = !empty($settings['cloudflare_enabled']);
        $cf_trust_mode   = (string) ($settings['waf_cloudflare_proxy_trust_mode'] ?? 'disabled');
        if (($cf_headers_seen || $cf_connected) && $cf_trust_mode === 'disabled') {
            $conflicts[] = [
                'id'                 => 'env_cloudflare_proxy_trust_disabled',
                'severity'           => 'attention',
                'plugin_name'        => 'Cloudflare Proxy',
                'plugin_file'        => 'cloudflare-edge',
                'category'           => __('Cloudflare Real Visitor IP', 'webcare-pro-security'),
                'plain_title'        => __('Check how WordPress identifies visitors', 'webcare-pro-security'),
                'extended_details'   => $cf_connected
                    ? __('Cloudflare is enabled in WebCare Pro. Proxy trust is off. Shared addresses can affect rate limits.', 'webcare-pro-security')
                    : __('This request included a Cloudflare header. A header alone cannot identify a verified proxy.', 'webcare-pro-security'),
                'recommended_action' => __('Verify the proxy path with your host before changing how visitor addresses are read.', 'webcare-pro-security'),
                'target_page'        => 'webcare-pro-firewall',
                'target_tab'         => 'rules',
                ...($cf_connected ? [
                    'fix_action' => 'enable_cloudflare_proxy_trust',
                    'fix_label'  => __('Review verified proxy trust', 'webcare-pro-security'),
                ] : []),
            ];
        }

        foreach ($conflicts as &$row) {
            unset($row['plugin_file']);
            $row['confidence'] = 'possible';
        }
        unset($row);
        $attention = count(array_filter($conflicts, static fn (array $item): bool => $item['severity'] === 'attention'));
        return [
            'success'               => true,
            'checked_plugins_count' => $reviewed,
            'attention_count'       => $attention,
            'conflicts'             => $conflicts,
            'checks'                => self::workflow_checks(),
            'checked_at_gmt'        => gmdate('c'),
        ];
    }

    /** Read only registered signals. Never dispatch a request or run a theme callback. */
    private static function workflow_checks(): array {
        $theme = wp_get_theme();
        $theme_present = $theme->exists();
        $rest = has_filter('rest_pre_dispatch') || has_filter('rest_request_before_callbacks');
        $ajax = false;
        foreach (['wp_ajax_nopriv_wpforms_submit', 'wp_ajax_nopriv_elementor_pro_forms_send_form',
                  'wp_ajax_nopriv_ninja_forms_submit', 'wc_ajax_checkout', 'wp_ajax_nopriv_woocommerce_checkout'] as $hook) {
            if (has_action($hook)) {
                $ajax = true;
                break;
            }
        }
        return [
            [
                'id'       => 'theme',
                'signal'   => $theme_present ? 'observed' : 'unknown',
                'title'    => __('Theme and templates', 'webcare-pro-security'),
                'evidence' => !$theme_present ? __('Active theme information is unavailable.', 'webcare-pro-security')
                    : ($theme->get_template() !== $theme->get_stylesheet()
                        ? __('A child theme can override its parent templates.', 'webcare-pro-security')
                        : __('One active theme was identified. Template behavior was not tested.', 'webcare-pro-security')),
                'next'     => __('If a form or menu disappears, compare an editor preview and a signed-out view before changing protection.', 'webcare-pro-security'),
            ],
            [
                'id'       => 'rest',
                'signal'   => $rest ? 'observed' : 'unknown',
                'title'    => __('Editor and REST API', 'webcare-pro-security'),
                'evidence' => $rest ? __('A filter is registered before REST requests run. Core and plugins can register these.', 'webcare-pro-security')
                    : __('No matching REST filter was visible during this check.', 'webcare-pro-security'),
                'next'     => __('If saving fails, try a private draft. Compare the time with local firewall activity.', 'webcare-pro-security'),
            ],
            [
                'id'       => 'ajax',
                'signal'   => $ajax ? 'observed' : 'unknown',
                'title'    => __('Forms and AJAX', 'webcare-pro-security'),
                'evidence' => $ajax ? __('A guest form or checkout handler is registered.', 'webcare-pro-security')
                    : __('None of the sampled guest handlers was visible here. Other handlers may load on the public page.', 'webcare-pro-security'),
                'next'     => __('Check a safe test form in a signed-out session. Avoid submitting a real payment or personal information.', 'webcare-pro-security'),
            ],
        ];
    }

    /**
     * Only apply the reviewed, still-relevant WebCare Pro setting.
     * Never modifies third-party plugin files or third-party plugin options.
     *
     * @return array<string, mixed>
     */
    public static function apply_fix(string $fix_action, ?int $expected_revision = null): array {
        if (!current_user_can('manage_options')) {
            return ['success' => false, 'status' => 403, 'code' => 'rest_forbidden',
                'message' => __('Administrator access is required to change settings.', 'webcare-pro-security')];
        }
        $action = sanitize_key($fix_action);
        if (!class_exists(SettingsManager::class)) {
            return [
                'success' => false,
                'code'    => 'settings_unavailable',
                'status'  => 500,
                'message' => __('Settings manager is unavailable.', 'webcare-pro-security'),
            ];
        }

        $patch = match ($action) {
            'enable_cloudflare_proxy_trust' => ['waf_cloudflare_proxy_trust_mode' => 'enabled'],
            'disable_webcare_2fa'           => ['auth_2fa_enabled' => false],
            default                         => null,
        };

        if ($patch === null) {
            return [
                'success' => false,
                'code'    => 'unsupported_fix_action',
                'status'  => 400,
                'message' => __('Requested compatibility fix action is not supported.', 'webcare-pro-security'),
            ];
        }

        $expected_revision ??= SettingsManager::get_settings_revision();
        $report = self::run_check();
        if (!in_array($action, array_column($report['conflicts'], 'fix_action'), true)) {
            return ['success' => false, 'status' => 409, 'code' => 'check_changed',
                'message' => __('This suggestion has changed. Run the check again before making a change.', 'webcare-pro-security')];
        }
        $saved = SettingsManager::save_settings_at_revision($patch, $expected_revision);
        if ($saved === false) {
            $err = SettingsManager::get_last_save_error();
            return [
                'success' => false,
                'code'    => !empty($err['code']) ? (string) $err['code'] : 'save_failed',
                'status'  => ($err['code'] ?? '') === 'revision_conflict' ? 409 : 500,
                'message' => !empty($err['message'])
                    ? (string) $err['message']
                    : __('Failed to persist compatibility setting.', 'webcare-pro-security'),
            ];
        }

        if ($action === 'enable_cloudflare_proxy_trust' && class_exists(MicroWafCompiler::class)) {
            MicroWafCompiler::refresh_if_installed();
        }

        SettingsManager::reset_settings_cache();
        $live = SettingsManager::get_settings();
        if (SettingsManager::get_settings_revision() !== $expected_revision + 1 ||
            array_intersect_key($live, $patch) !== $patch) {
            return ['success' => false, 'status' => 409, 'code' => 'check_changed',
                'message' => __('Could not confirm the saved change. Refresh settings before continuing.', 'webcare-pro-security')];
        }
        return [
            'success'      => true,
            'action'       => $action,
            'settings'     => SettingsManager::get_settings_for_ui($live),
            'revision'     => $expected_revision + 1,
            'applied_keys' => array_keys($patch),
            'message'      => __('WebCare Pro saved the setting. Test the affected task before concluding that it works.', 'webcare-pro-security'),
            'report'  => self::run_check(),
        ];
    }
}
