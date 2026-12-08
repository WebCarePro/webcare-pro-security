<?php
namespace WebCareProScanner\Notifications;

use WebCareProScanner\System\SettingsManager;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * DevSecOps Chat & Automation Webhook Service
 *
 * Dispatches real-time security alerts and automated tickets to:
 * - Slack (Block Kit interactive cards)
 * - Discord (Rich Embed cards)
 * - ClickUp (Task & notification webhooks)
 * - Asana (Project task creation & automation webhooks)
 * - Generic Automations (Zapier, Make.com, n8n, custom webhooks)
 */
class WebhookService {

    const COLOR_CRITICAL = '#dc2626'; // 14428198
    const COLOR_WARNING  = '#f59e0b'; // 16096779
    const COLOR_SUCCESS  = '#10b981'; // 1096065
    const COLOR_INFO     = '#0284c7'; // 164999

    const CRON_HOOK_DISPATCH_QUEUE = 'webcareproscan_dispatch_webhook_queue';

    /**
     * Initialize WebhookService async cron handler.
     */
    public static function init(): void {
        add_action(self::CRON_HOOK_DISPATCH_QUEUE, [__CLASS__, 'process_queued_webhooks']);
    }

    /**
     * Enqueue a webhook alert for asynchronous delivery to protect live request paths.
     *
     * @param string $url
     * @param array  $payload
     * @param string $platform_name
     * @return void
     */
    /**
     * Validate a webhook destination URL against SSRF & insecure schemes.
     *
     * @param string $url Target webhook URL.
     * @return array{valid:bool,message:string}
     */
    public static function validate_webhook_target(string $url): array {
        $url = trim($url);
        if ($url === '') {
            return ['valid' => false, 'message' => __('Webhook URL cannot be empty.', 'webcare-pro-security')];
        }

        $parsed = wp_parse_url($url);
        if (!is_array($parsed)) {
            return ['valid' => false, 'message' => __('Invalid webhook URL syntax.', 'webcare-pro-security')];
        }

        $scheme = strtolower((string) ($parsed['scheme'] ?? ''));
        $host   = strtolower((string) ($parsed['host'] ?? ''));
        if ($host === '') {
            return ['valid' => false, 'message' => __('Webhook URL is missing a valid hostname.', 'webcare-pro-security')];
        }

        $unbracketed_host = trim($host, '[]');
        $is_local_dev     = defined('WP_ENVIRONMENT_TYPE') && WP_ENVIRONMENT_TYPE === 'local';
        $is_loopback_host = in_array($unbracketed_host, ['localhost', '127.0.0.1', '::1'], true);

        // Strict HTTPS enforcement (allow loopback HTTP strictly if WP_ENVIRONMENT_TYPE === 'local')
        if ($scheme !== 'https') {
            if (!($is_local_dev && $is_loopback_host && $scheme === 'http')) {
                return ['valid' => false, 'message' => __('Webhook URL must use secure HTTPS.', 'webcare-pro-security')];
            }
        }

        // SSRF protection: reject AWS/GCP/Azure metadata, internal hostnames, and private/reserved IPs
        $blocked_hosts = [
            '169.254.169.254',
            '169.254.170.2',
            'fd00:ec2::254',
            'metadata.google.internal',
            'metadata.goog',
            'instance-data',
            'localhost.localdomain',
            'ip6-localhost',
            'ip6-loopback',
            '0.0.0.0',
            '0',
            '::',
        ];
        if (
            in_array($unbracketed_host, $blocked_hosts, true)
            || (!$is_local_dev && $is_loopback_host)
            || str_ends_with($unbracketed_host, '.internal')
            || str_ends_with($unbracketed_host, '.local')
            || str_ends_with($unbracketed_host, '.localhost')
        ) {
            return ['valid' => false, 'message' => __('Webhook URL rejected: Prohibited local, internal, or metadata endpoint.', 'webcare-pro-security')];
        }

        // Reject decimal/hex/octal obfuscated IPv4 literals or direct private/reserved IP literals
        if (
            preg_match('/^(?:0x[0-9a-f]+|0[0-7]+|\d{7,10})$/i', $unbracketed_host)
            || (
                filter_var($unbracketed_host, FILTER_VALIDATE_IP) !== false
                && !($is_local_dev && $is_loopback_host)
                && filter_var($unbracketed_host, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false
            )
        ) {
            return ['valid' => false, 'message' => __('Webhook URL rejected: Private or reserved IP address target is prohibited.', 'webcare-pro-security')];
        }

        return ['valid' => true, 'message' => ''];
    }

    /**
     * Redact accidental secrets/credentials from outbound webhook payloads before queueing or posting.
     */
    public static function sanitize_webhook_payload(array $payload): array {
        if (class_exists('\\WebCareProScanner\\Firewall\\NextGen\\ResponseDlpSentinel')) {
            $has_leak        = false;
            $matched_pattern = '';
            $cleaned         = \WebCareProScanner\Firewall\NextGen\ResponseDlpSentinel::redact_data_recursive($payload, $has_leak, $matched_pattern);
            if (is_array($cleaned)) {
                return $cleaned;
            }
        }
        return $payload;
    }

    /**
     * Enqueue a webhook request asynchronously so live WAF/auth responses are never blocked by remote timeouts.
     */
    public static function enqueue_webhook(string $url, array $payload, string $platform_name): void {
        $target_check = self::validate_webhook_target($url);
        if (empty($target_check['valid'])) {
            return;
        }
        $payload = self::sanitize_webhook_payload($payload);

        $queue = get_option('webcareproscan_async_webhook_queue', []);
        if (!is_array($queue)) {
            $queue = [];
        }

        // Bounded queue ceiling to prevent option bloat under DDoS
        if (count($queue) >= 50) {
            array_shift($queue);
        }

        $queue[] = [
            'url'           => $url,
            'payload'       => $payload,
            'platform_name' => $platform_name,
            'enqueued_at'   => time(),
        ];

        \WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::update_internal_option('webcareproscan_async_webhook_queue', $queue, false);

        if (!wp_next_scheduled(self::CRON_HOOK_DISPATCH_QUEUE)) {
            wp_schedule_single_event(time() + 5, self::CRON_HOOK_DISPATCH_QUEUE);
        }
    }

    /**
     * Process asynchronous queue items via scheduled task.
     */
    public static function process_queued_webhooks(): void {
        if (function_exists('ignore_user_abort') && !(defined('WP_CLI') && WP_CLI)) {
            // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged
            @ignore_user_abort(true);
        }
        $queue = get_option('webcareproscan_async_webhook_queue', []);
        if (!is_array($queue) || empty($queue)) {
            return;
        }

        \WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::update_internal_option('webcareproscan_async_webhook_queue', [], false);

        foreach ($queue as $item) {
            if (empty($item['url']) || !is_array($item['payload'])) {
                continue;
            }
            self::post_webhook($item['url'], $item['payload'], $item['platform_name'] ?? 'Webhook', false);
        }
    }

    /**
     * Dispatch a test alert to verify webhook integration
     */
    public static function send_test(string $platform, ?string $custom_url = null): array {
        $settings = SettingsManager::get_settings();
        $site_name = wp_specialchars_decode(get_bloginfo('name'), ENT_QUOTES) ?: 'WordPress';
        $site_url  = get_site_url();
        $dashboard_url = \WebCareProScanner\Admin\RouteRegistry::url('webcare-pro-security');
        $plugin_version = defined('WEBCAREPROSCAN_VERSION') ? WEBCAREPROSCAN_VERSION : '0.0.1';
        $raw_custom = (!empty($custom_url) && !str_contains($custom_url, '••')) ? trim($custom_url) : '';

        if ($platform === 'slack') {
            $url = $raw_custom !== '' ? $raw_custom : ($settings['slack_webhook_url'] ?? '');
            if (empty($url)) {
                return ['success' => false, 'code' => 400, 'message' => __('No Slack Webhook URL provided.', 'webcare-pro-security')];
            }

            $payload = [
                'text' => "🧪 [TEST] WebCare Pro Security alert for {$site_name}",
                'attachments' => [
                    [
                        'color' => self::COLOR_SUCCESS,
                        'blocks' => [
                            [
                                'type' => 'header',
                                'text' => ['type' => 'plain_text', 'text' => '🧪 WebCare Pro Security Webhook Test', 'emoji' => true]
                            ],
                            [
                                'type' => 'section',
                                'text' => [
                                    'type' => 'mrkdwn',
                                    'text' => "*Site:* <{$site_url}|{$site_name}>\n*Status:* Webhook delivery test successful!\n*Security Engine:* WebCare Pro Security & Firewall v{$plugin_version}"
                                ]
                            ],
                            [
                                'type' => 'actions',
                                'elements' => [
                                    [
                                        'type' => 'button',
                                        'text' => ['type' => 'plain_text', 'text' => 'Open Security Dashboard'],
                                        'url' => $dashboard_url,
                                        'style' => 'primary'
                                    ]
                                ]
                            ]
                        ]
                    ]
                ]
            ];

            return self::post_webhook($url, $payload, 'Slack', true);

        } elseif ($platform === 'discord') {
            $url = $raw_custom !== '' ? $raw_custom : ($settings['discord_webhook_url'] ?? '');
            if (empty($url)) {
                return ['success' => false, 'code' => 400, 'message' => __('No Discord Webhook URL provided.', 'webcare-pro-security')];
            }

            $payload = [
                'username' => 'WebCare Pro Security Bot',
                'embeds' => [
                    [
                        'title' => '🧪 WebCare Pro Security Webhook Test',
                        'description' => "Real-time security alert integration with **{$site_name}** is operational.",
                        'url' => $dashboard_url,
                        'color' => 1096065, // Emerald green
                        'fields' => [
                            ['name' => 'Site URL', 'value' => $site_url, 'inline' => true],
                            ['name' => 'Engine Version', 'value' => 'v' . $plugin_version, 'inline' => true],
                            ['name' => 'Status', 'value' => 'Connected & Ready', 'inline' => true],
                        ],
                        'footer' => ['text' => 'WebCare Pro DevSecOps Security Hub'],
                        'timestamp' => gmdate('Y-m-d\TH:i:s\Z'),
                    ]
                ]
            ];

            return self::post_webhook($url, $payload, 'Discord', true);

        } elseif ($platform === 'clickup') {
            $url = $raw_custom !== '' ? $raw_custom : ($settings['clickup_webhook_url'] ?? '');
            if (empty($url)) {
                return ['success' => false, 'code' => 400, 'message' => __('No ClickUp Webhook URL provided.', 'webcare-pro-security')];
            }

            $payload = [
                'name'         => "🧪 [TEST] WebCare Pro Security Test Task - {$site_name}",
                'content'      => "Verification task generated by WebCare Pro Security v{$plugin_version}.\n\n- **Site:** {$site_name} ({$site_url})\n- **Dashboard:** {$dashboard_url}\n- **Timestamp:** " . current_time('mysql'),
                'description'  => "Verification task generated by WebCare Pro Security v{$plugin_version} for {$site_name}.",
                'text'         => "🧪 [TEST] WebCare Pro Security Test Task created for {$site_name}",
                'event'        => 'test_alert',
                'site_name'    => $site_name,
                'site_url'     => $site_url,
                'priority'     => 3, // Normal
                'status'       => 'to do',
                'tags'         => ['security', 'webcare-pro-security', 'test'],
            ];

            return self::post_webhook($url, $payload, 'ClickUp', true);

        } elseif ($platform === 'asana') {
            $url = $raw_custom !== '' ? $raw_custom : ($settings['asana_webhook_url'] ?? '');
            if (empty($url)) {
                return ['success' => false, 'code' => 400, 'message' => __('No Asana Webhook URL provided.', 'webcare-pro-security')];
            }

            $payload = [
                'name'      => "🧪 [TEST] WebCare Pro Security Task - {$site_name}",
                'notes'     => "Automated security test task dispatched from WebCare Pro Security v{$plugin_version}.\n\nSite: {$site_name} ({$site_url})\nSecurity Dashboard: {$dashboard_url}\nDelivered at: " . current_time('mysql'),
                'text'      => "🧪 [TEST] WebCare Pro Security Task - {$site_name}",
                'event'     => 'test_alert',
                'site_name' => $site_name,
                'site_url'  => $site_url,
                'data'      => [
                    'name'  => "🧪 [TEST] WebCare Pro Security Task - {$site_name}",
                    'notes' => "Automated security test task dispatched from WebCare Pro Security v{$plugin_version}.\n\nSite: {$site_name} ({$site_url})\nDashboard: {$dashboard_url}",
                ],
            ];

            return self::post_webhook($url, $payload, 'Asana', true);

        } elseif ($platform === 'generic') {
            $url = $raw_custom !== '' ? $raw_custom : ($settings['generic_webhook_url'] ?? '');
            if (empty($url)) {
                return ['success' => false, 'code' => 400, 'message' => __('No Automation Webhook URL provided.', 'webcare-pro-security')];
            }

            $payload = [
                'event'         => 'test_alert',
                'site_name'     => $site_name,
                'site_url'      => $site_url,
                'dashboard_url' => $dashboard_url,
                'version'       => $plugin_version,
                'severity'      => 'info',
                'title'         => "🧪 WebCare Pro Security Webhook Test",
                'message'       => "Automation webhook delivery test from {$site_name} was successful.",
                'timestamp'     => time(),
                'datetime'      => gmdate('c'),
            ];

            return self::post_webhook($url, $payload, 'Automation Webhook', true);
        }

        return ['success' => false, 'code' => 400, 'message' => __('Unsupported platform.', 'webcare-pro-security')];
    }

    /**
     * Send HTTP POST to webhook endpoint.
     * Enforces SSRF defense (HTTPS-only, rejects RFC 1918 / loopback / cloud metadata).
     */
    private static function post_webhook(string $url, array $payload, string $platform_name, bool $is_manual_test = false): array {
        $target_check = self::validate_webhook_target($url);
        if (empty($target_check['valid'])) {
            return [
                'success' => false,
                'code'    => 400,
                'message' => $target_check['message'],
            ];
        }

        $payload = self::sanitize_webhook_payload($payload);
        $timeout = $is_manual_test ? 4 : 5;

        // Route through PrivacyGateway to enforce Strict Local Mode, redirection => 0, and SSRF IP boundaries
        $response = \WebCareProScanner\Kernel\PrivacyGateway::httpRequest(
            \WebCareProScanner\Kernel\PrivacyGateway::CHANNEL_WEBHOOK_NOTIFICATIONS,
            $url,
            [
                'method'      => 'POST',
                'timeout'     => $timeout,
                'blocking'    => true,
                'headers'     => ['Content-Type' => 'application/json'],
                'body'        => wp_json_encode($payload),
                'data_format' => 'body',
            ]
        );

        if (is_wp_error($response)) {
            if ($response->get_error_code() === 'webcare_privacy_blocked') {
                return ['success' => false, 'code' => 0, 'message' => __('Webhook dispatch blocked by Strict Local Mode.', 'webcare-pro-security')];
            }
            return [
                'success' => false,
                'code'    => 500,
                /* translators: 1: platform name, 2: error message */
                'message' => sprintf(__('%1$s delivery error: %2$s', 'webcare-pro-security'), $platform_name, $response->get_error_message()),
            ];
        }

        $code = wp_remote_retrieve_response_code($response);
        if ($code >= 200 && $code < 300) {
            return [
                'success' => true,
                'code'    => $code,
                /* translators: 1: platform name, 2: HTTP status code */
                'message' => sprintf(__('%1$s alert delivered successfully (HTTP %2$d).', 'webcare-pro-security'), $platform_name, $code),
            ];
        }

        $body = wp_remote_retrieve_body($response);
        return [
            'success' => false,
            'code'    => $code,
            /* translators: 1: platform name, 2: HTTP status code, 3: response body snippet */
            'message' => sprintf(__('%1$s returned HTTP %2$d: %3$s', 'webcare-pro-security'), $platform_name, $code, substr($body, 0, 120)),
        ];
    }
}
