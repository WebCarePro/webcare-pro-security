<?php
declare(strict_types=1);

namespace WebCareProScanner\Kernel;

use WebCareProScanner\Core\PrivacyGate;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * PrivacyGateway
 *
 * Single fail-closed outbound HTTP, DNS, and TLS egress gateway for WebCare Pro Security & Firewall.
 * Enforces Strict Local Mode channel consent, HTTPS transport for external calls,
 * SSRF IP/encoding rejection, wp_safe_remote_* dispatch, and redirection => 0.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class PrivacyGateway {

    public const string CHANNEL_WP_ORG_CHECKSUMS      = PrivacyGate::CHANNEL_WP_ORG_CHECKSUMS;
    public const string CHANNEL_SELECTIVE_INTEL       = PrivacyGate::CHANNEL_SELECTIVE_INTEL;
    public const string CHANNEL_CVE_BULK_FEED         = PrivacyGate::CHANNEL_CVE_BULK_FEED;
    public const string CHANNEL_WPVULN_LOOKUP         = PrivacyGate::CHANNEL_WPVULN_LOOKUP;
    public const string CHANNEL_ADVISORY_FEED         = PrivacyGate::CHANNEL_CVE_BULK_FEED;
    public const string CHANNEL_THREAT_INTEL_IP       = PrivacyGate::CHANNEL_THREAT_INTEL_IP;
    public const string CHANNEL_CRAWLER_FEEDS         = PrivacyGate::CHANNEL_CRAWLER_FEEDS;
    public const string CHANNEL_HIBP_RANGE            = PrivacyGate::CHANNEL_HIBP_RANGE;
    public const string CHANNEL_HIBP_K_ANON           = PrivacyGate::CHANNEL_HIBP_RANGE;
    public const string CHANNEL_SELF_DEFENSE_MANIFEST = PrivacyGate::CHANNEL_SELF_DEFENSE_MANIFEST;
    public const string CHANNEL_CLOUDFLARE_EDGE       = PrivacyGate::CHANNEL_CLOUDFLARE_EDGE;
    public const string CHANNEL_AI_BYOK               = PrivacyGate::CHANNEL_AI_BYOK;
    public const string CHANNEL_AI_ASSISTANT          = PrivacyGate::CHANNEL_AI_BYOK;
    public const string CHANNEL_USER_WEBHOOKS         = PrivacyGate::CHANNEL_USER_WEBHOOKS;
    public const string CHANNEL_WEBHOOK_NOTIFICATIONS = PrivacyGate::CHANNEL_USER_WEBHOOKS;
    public const string CHANNEL_SITE_DIAGNOSTICS      = PrivacyGate::CHANNEL_SITE_DIAGNOSTICS;
    public const string CHANNEL_VISITOR_DNS           = PrivacyGate::CHANNEL_VISITOR_DNS;
    public const string CHANNEL_EMAIL                 = PrivacyGate::CHANNEL_EMAIL;
    public const string CHANNEL_EMAIL_DELIVERY        = PrivacyGate::CHANNEL_EMAIL;

    /**
     * Check whether a destination host is a private, loopback, metadata, or obfuscated SSRF target.
     */
    public static function isBlockedSsrfHost(string $host): bool {
        $clean = strtolower(trim($host, " \t\r\n.[]"));
        if ($clean === '') {
            return true;
        }

        if (
            $clean === 'localhost'
            || str_ends_with($clean, '.localhost')
            || str_ends_with($clean, '.local')
            || str_ends_with($clean, '.internal')
        ) {
            return true;
        }

        // Reject obfuscated single-integer decimal, hex, or octal IPv4 encodings (e.g. 2130706433, 0x7f000001, 017700000001)
        if (preg_match('/^(?:0x[0-9a-f]+|0[0-7]+|\d+)$/i', $clean) === 1) {
            return true;
        }

        // Reject dotted numeric forms with hex/octal octets or shorthand < 4 octets (e.g. 127.1, 0177.0.0.1, 0x7f.0.0.1)
        if (preg_match('/^[0-9a-fx.]+$/i', $clean) === 1 && str_contains($clean, '.')) {
            $parts = explode('.', $clean);
            if (count($parts) !== 4) {
                return true;
            }
            foreach ($parts as $part) {
                if ($part === '' || str_starts_with($part, '0x') || (strlen($part) > 1 && str_starts_with($part, '0')) || !ctype_digit($part)) {
                    return true;
                }
            }
        }

        $packed = @inet_pton($clean);
        if ($packed === false) {
            return false;
        }

        if (strlen($packed) === 4) {
            $long = unpack('N', $packed)[1];
            if (
                ($long & 0xFF000000) === 0x7F000000 // 127.0.0.0/8 loopback
                || ($long & 0xFF000000) === 0x00000000 // 0.0.0.0/8 unspecified
                || ($long & 0xFFFF0000) === 0xA9FE0000 // 169.254.0.0/16 cloud metadata / link-local
                || ($long & 0xFFC00000) === 0x64400000 // 100.64.0.0/10 CGNAT
                || ($long & 0xFF000000) === 0x0A000000 // 10.0.0.0/8 RFC1918
                || ($long & 0xFFF00000) === 0xAC100000 // 172.16.0.0/12 RFC1918
                || ($long & 0xFFFF0000) === 0xC0A80000 // 192.168.0.0/16 RFC1918
            ) {
                return true;
            }
            return filter_var($clean, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false;
        }

        if (strlen($packed) === 16) {
            // ::1 or ::
            if (
                $packed === "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01"
                || $packed === str_repeat("\x00", 16)
            ) {
                return true;
            }
            // fe80::/10 link-local or fc00::/7 unique local
            $b0 = ord($packed[0]);
            $b1 = ord($packed[1]);
            if (($b0 === 0xfe && ($b1 & 0xc0) === 0x80) || ($b0 & 0xfe) === 0xfc) {
                return true;
            }
            // IPv4-mapped (::ffff:x.x.x.x) or IPv4-compatible (::x.x.x.x)
            if (
                substr($packed, 0, 12) === "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff"
                || substr($packed, 0, 12) === str_repeat("\x00", 12)
            ) {
                $mappedV4 = @inet_ntop(substr($packed, 12));
                if (is_string($mappedV4) && $mappedV4 !== '') {
                    return self::isBlockedSsrfHost($mappedV4);
                }
                return true;
            }
            return filter_var($clean, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false;
        }

        return true;
    }

    /**
     * Execute a privacy-enforced, redirect-disabled, SSRF-checked HTTP request.
     *
     * @param string               $channel                 Privacy channel constant (empty string only when $allowSameOriginLoopback is true).
     * @param string               $url                     Target URL.
     * @param array<string, mixed> $args                    WordPress HTTP API arguments.
     * @param bool                 $allowSameOriginLoopback Permit same-origin HTTP probes when Strict Local Mode is off.
     * @return array<string, mixed>|\WP_Error
     */
    public static function httpRequest(
        string $channel,
        string $url,
        array $args = [],
        bool $allowSameOriginLoopback = false
    ): array|\WP_Error {
        $cleanUrl = trim($url);
        if ($cleanUrl === '') {
            return new \WP_Error('webcare_invalid_url', __('Empty outbound URL rejected.', 'webcare-pro-security'));
        }

        $parsed = wp_parse_url($cleanUrl);
        if (!is_array($parsed) || empty($parsed['host']) || empty($parsed['scheme'])) {
            return new \WP_Error('webcare_invalid_url', __('Malformed outbound URL rejected.', 'webcare-pro-security'));
        }

        $scheme = strtolower((string) $parsed['scheme']);
        $host   = strtolower((string) $parsed['host']);

        if ($allowSameOriginLoopback) {
            if (self::isStrictLocalMode()) {
                return new \WP_Error('webcare_privacy_blocked', __('Site HTTP loopbacks are unavailable in Strict Local Mode.', 'webcare-pro-security'));
            }
            if (!in_array($scheme, ['http', 'https'], true) || !PrivacyGate::is_same_origin_loopback($cleanUrl)) {
                return new \WP_Error('webcare_privacy_blocked', __('Non-loopback HTTP probe rejected by WebCare Pro PrivacyGateway.', 'webcare-pro-security'));
            }
        } else {
            if ($scheme !== 'https') {
                return new \WP_Error('webcare_insecure_transport', __('External outbound requests require HTTPS transport.', 'webcare-pro-security'));
            }
            if (self::isBlockedSsrfHost($host)) {
                return new \WP_Error('webcare_ssrf_blocked', __('Outbound request to private, loopback, or obfuscated IP host blocked.', 'webcare-pro-security'));
            }
            if ($channel !== '' && !PrivacyGate::is_host_allowed($cleanUrl, $channel)) {
                return new \WP_Error('webcare_privacy_blocked', __('Outbound HTTP request skipped by WebCare Pro Strict Local Mode.', 'webcare-pro-security'));
            }
        }

        $safeArgs = array_merge([
            'method'      => 'GET',
            'timeout'     => 10,
            'redirection' => 0,
            'sslverify'   => true,
        ], $args);

        // Enforce redirection => 0 unconditionally to defeat open-redirect SSRF.
        $safeArgs['redirection'] = 0;
        if (!$allowSameOriginLoopback) {
            $safeArgs['sslverify'] = true;
        }
        if (in_array($channel, [self::CHANNEL_SELECTIVE_INTEL, self::CHANNEL_CVE_BULK_FEED], true)) {
            $safeArgs['user-agent'] = 'WebCare-Pro-Security';
            $safeArgs['cookies'] = [];
            $headers = $safeArgs['headers'] ?? [];
            $safeArgs['headers'] = [];
            if (is_array($headers)) {
                $headers = array_change_key_case($headers, CASE_LOWER);
                foreach (['Accept', 'If-None-Match', 'If-Modified-Since'] as $allowedHeader) {
                    $value = $headers[strtolower($allowedHeader)] ?? null;
                    if (is_string($value)) {
                        $safeArgs['headers'][$allowedHeader] = $value;
                    }
                }
            }
        }

        $method = strtoupper((string) ($safeArgs['method'] ?? 'GET'));
        if ($method === 'GET') {
            return wp_safe_remote_get($cleanUrl, $safeArgs);
        }
        if ($method === 'POST') {
            return wp_safe_remote_post($cleanUrl, $safeArgs);
        }

        return wp_safe_remote_request($cleanUrl, $safeArgs);
    }

    public static function isStrictLocalMode(?array $settings = null): bool {
        return PrivacyGate::is_strict_local_mode($settings);
    }

    public static function isChannelAllowed(string $channel): bool {
        return PrivacyGate::is_channel_allowed($channel);
    }

    public static function isHostAllowed(string $url, string $channel): bool {
        return PrivacyGate::is_host_allowed($url, $channel);
    }

    public static function isSameOriginLoopback(string $url): bool {
        return PrivacyGate::is_same_origin_loopback($url);
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public static function safeDnsGetRecord(string $hostname, int $type, string $channel = self::CHANNEL_SITE_DIAGNOSTICS): array {
        return PrivacyGate::safe_dns_get_record($hostname, $type, $channel);
    }

    public static function safeGethostbyaddr(string $ip, string $channel = self::CHANNEL_VISITOR_DNS): ?string {
        return PrivacyGate::safe_gethostbyaddr($ip, $channel);
    }

    /**
     * @param array<string, mixed> $sslOptions
     * @return array{allowed: bool, stream: resource|null, error: string}
     */
    public static function safeSslProbe(
        string $domain,
        int $port = 443,
        int $timeout = 5,
        array $sslOptions = [],
        string $channel = self::CHANNEL_SITE_DIAGNOSTICS
    ): array {
        return PrivacyGate::safe_ssl_probe($domain, $port, $timeout, $sslOptions, $channel);
    }
}
