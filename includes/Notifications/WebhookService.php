<?php
declare(strict_types=1);

namespace WebCareProScanner\Notifications;

use WebCareProScanner\Core\PrivacyGate;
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
        add_action('load-plugins.php', [WebhookOutbox::class, 'recover']);
    }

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

    private const array PLATFORMS = [
        'slack' => 'Slack', 'discord' => 'Discord', 'clickup' => 'ClickUp',
        'asana' => 'Asana', 'generic' => 'Automation Webhook',
    ];

    /** Resolve current destinations locally. No DNS, raw evidence or HTTP on enqueue. */
    private static function targets(array $settings): array {
        $targets = [];
        if (!PrivacyGate::is_channel_allowed(PrivacyGate::CHANNEL_USER_WEBHOOKS, $settings)) {
            return [];
        }
        foreach (self::PLATFORMS as $platform => $label) {
            $enabled = $platform === 'generic' ? 'generic_webhook_enabled' : $platform . '_enabled';
            $url = trim((string) ($settings[$platform . '_webhook_url'] ?? ''));
            if (!empty($settings[$enabled]) && self::eligible($url)) {
                $targets[$platform] = $url;
            }
        }
        return $targets;
    }

    private static function eligible(string $url): bool {
        $parsed = wp_parse_url($url);
        return is_array($parsed) && ($parsed['scheme'] ?? '') === 'https'
            && !isset($parsed['user']) && !isset($parsed['pass']) && !isset($parsed['fragment'])
            && self::validate_webhook_target($url)['valid']
            && PrivacyGate::is_host_allowed($url, PrivacyGate::CHANNEL_USER_WEBHOOKS);
    }

    private static function reference(string $url): string {
        return hash_hmac('sha256', 'webcare-webhook|' . $url, wp_salt('auth'));
    }

    public static function enqueue_event(string $event): bool {
        if (!isset(NotificationDispatcher::get_event_catalog()[$event])
            || !NotificationDispatcher::is_event_enabled($event, 'webhook')) {
            return false;
        }
        $targets = self::targets(SettingsManager::get_settings());
        return WebhookOutbox::enqueue($event, array_map(self::reference(...), $targets));
    }

    public static function process_queued_webhooks(int $recovery_attempt = 0): void {
        $status = WebhookOutbox::status();
        if (!$status['available']) {
            // Cron consumes a one-shot event before it runs. Contention must not strand pending alerts.
            if ($recovery_attempt >= 0 && $recovery_attempt < 3 && !$status['scheduled']) {
                $args = [$recovery_attempt + 1];
                if (wp_next_scheduled(self::CRON_HOOK_DISPATCH_QUEUE, $args) === false) {
                    wp_schedule_single_event(time() + (15 << $recovery_attempt), self::CRON_HOOK_DISPATCH_QUEUE, $args);
                }
            }
            return;
        }
        if (empty($status['pending'])) {
            return;
        }
        // Schedule recovery before claiming. A fatal error must not orphan leased jobs.
        if (!WebhookOutbox::schedule(65)) {
            return;
        }
        $deadline = microtime(true) + 4;
        for ($i = 0; $i < 4 && microtime(true) < $deadline; ++$i) {
            $job = WebhookOutbox::claim();
            if ($job === null) {
                return;
            }
            try {
                $outcome = self::deliver($job);
            } catch (\Throwable) {
                $outcome = 'retry';
            }
            if (!WebhookOutbox::finish($job, $outcome)) {
                return;
            }
        }
    }

    private static function deliver(array $job): string {
        $event = $job['event'];
        $platform = $job['platform'];
        $meta = NotificationDispatcher::get_event_catalog()[$event] ?? null;
        $url = self::targets(SettingsManager::get_settings())[$platform] ?? '';
        if (!$meta || $url === '' || !NotificationDispatcher::is_event_enabled($event, 'webhook')
            || !hash_equals($job['destination'], self::reference($url))) {
            return 'revoked';
        }
        $payload = self::message($platform, $event, $meta['title'], $meta['severity'], $job['created']);
        $result = self::post_webhook($url, $payload, self::PLATFORMS[$platform]);
        if ($result['success']) {
            return 'sent';
        }
        $code = $result['code'];
        if ($code === 0) {
            return 'revoked';
        }
        return $code >= 500 || in_array($code, [408, 429], true) ? 'retry' : 'failed';
    }

    private static function message(string $platform, string $event, string $title, string $severity, int $timestamp): array {
        $text = 'WebCare Pro [' . strtoupper($severity) . '] ' . $title;
        $summary = ['event' => $event, 'title' => $title, 'severity' => $severity, 'timestamp' => $timestamp];
        return match ($platform) {
            'slack' => ['text' => $text],
            'discord' => ['content' => $text, 'allowed_mentions' => ['parse' => []]],
            'clickup' => ['name' => $text, 'description' => $event],
            'asana' => ['data' => ['name' => $text, 'notes' => $event]],
            default => $summary,
        };
    }

    /** Explicit admin tests use synthetic content only. */
    public static function send_test(string $platform, ?string $custom_url = null): array {
        $settings = SettingsManager::get_settings();
        $url = trim((string) ($custom_url ?? $settings[$platform . '_webhook_url'] ?? ''));
        if (!isset(self::PLATFORMS[$platform]) || !PrivacyGate::is_channel_allowed(PrivacyGate::CHANNEL_USER_WEBHOOKS, $settings)
            || !self::eligible($url)) {
            return ['success' => false, 'code' => 400, 'message' => __('Check the webhook URL and outbound permissions.', 'webcare-pro-security')];
        }
        $payload = self::message($platform, 'test_alert', __('Webhook test', 'webcare-pro-security'), 'info', time());
        return self::post_webhook($url, $payload, self::PLATFORMS[$platform], true);
    }

    public static function test_configured(array $overrides): bool {
        $targets = $overrides ?: self::targets(SettingsManager::get_settings());
        $ok = !empty($targets);
        foreach ($targets as $platform => $url) {
            $ok = !empty(self::send_test($platform, $url)['success']) && $ok;
        }
        return $ok;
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
                'limit_response_size' => 4096,
                'user-agent'  => 'WebCare-Pro-Security',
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
                /* translators: %s: webhook platform name. */
                'message' => sprintf(__('%s delivery failed. Check the destination and try again.', 'webcare-pro-security'), $platform_name),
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

        return [
            'success' => false,
            'code'    => $code,
            /* translators: 1: platform name, 2: HTTP status code */
            'message' => sprintf(__('%1$s returned HTTP %2$d.', 'webcare-pro-security'), $platform_name, $code),
        ];
    }
}
