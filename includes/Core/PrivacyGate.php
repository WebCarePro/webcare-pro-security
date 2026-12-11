<?php
declare(strict_types=1);

namespace WebCareProScanner\Core;

use WebCareProScanner\System\SettingsManager;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * PrivacyGate
 *
 * Single auditable authority for all outbound network calls made by WebCare Pro Security & Firewall.
 * Guarantees 100% local-first privacy by default (zero outbound bytes without explicit owner opt-in),
 * validates destination hosts against per-channel allowlists, and records a zero-DB ring-buffered
 * audit ledger inside the isolated WAF vault directory.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final readonly class PrivacyGate {

    public const string CHANNEL_WP_ORG_CHECKSUMS      = 'wp_org_checksums';
    public const string CHANNEL_SELECTIVE_INTEL       = 'selective_intel_shards';
    public const string CHANNEL_CVE_BULK_FEED         = 'cve_bulk_feed';
    public const string CHANNEL_WPVULN_LOOKUP         = 'wpvuln_lookup';
    public const string CHANNEL_THREAT_INTEL_IP       = 'threat_intel_ip';
    public const string CHANNEL_CRAWLER_FEEDS         = 'crawler_feeds';
    public const string CHANNEL_HIBP_RANGE            = 'hibp_range';
    public const string CHANNEL_SELF_DEFENSE_MANIFEST = 'self_defense_manifest';
    public const string CHANNEL_CLOUDFLARE_EDGE       = 'cloudflare_edge';
    public const string CHANNEL_AI_BYOK               = 'ai_byok';
    public const string CHANNEL_USER_WEBHOOKS         = 'user_webhooks';
    public const string CHANNEL_SITE_DIAGNOSTICS       = 'site_diagnostics';
    public const string CHANNEL_VISITOR_DNS           = 'visitor_dns';
    public const string CHANNEL_EMAIL                = 'email';

    private const int MAX_LEDGER_ENTRIES = 100;
    private const string LEDGER_FILENAME = 'privacy-outbound-ledger.json';

    /**
     * Canonical metadata and host allowlists for every outbound channel.
     *
     * @return array<string, array{
     *     id: string,
     *     label: string,
     *     setting_key: string,
     *     fallback_setting_keys: list<string>,
     *     hosts: list<string>,
     *     allow_custom_https_host: bool,
     *     disclosure: string,
     *     risk_level: string
     * }>
     */
    public static function get_channel_catalog(): array {
        return [
            self::CHANNEL_SITE_DIAGNOSTICS => [
                'id' => self::CHANNEL_SITE_DIAGNOSTICS,
                'label' => __('Site DNS and TLS Diagnostics', 'webcare-pro-security'),
                'setting_key' => 'privacy_allow_site_diagnostics',
                'fallback_setting_keys' => [], 'hosts' => ['System DNS resolver', 'Configured site'],
                'allow_custom_https_host' => false,
                'disclosure' => __('Site diagnostics may send the site hostname or server IP to the system resolver and DNS reputation services. TLS checks connect to the configured site.', 'webcare-pro-security'),
                'risk_level' => 'moderate',
            ],
            self::CHANNEL_VISITOR_DNS => [
                'id' => self::CHANNEL_VISITOR_DNS,
                'label' => __('Visitor DNS Verification', 'webcare-pro-security'),
                'setting_key' => 'privacy_allow_visitor_dns',
                'fallback_setting_keys' => [], 'hosts' => ['System DNS resolver', 'origin.asn.cymru.com'],
                'allow_custom_https_host' => false,
                'disclosure' => __('Crawler and allowlist verification may disclose visitor IP addresses and resolved hostnames to DNS resolvers and ASN lookup services.', 'webcare-pro-security'),
                'risk_level' => 'elevated',
            ],
            self::CHANNEL_EMAIL => [
                'id' => self::CHANNEL_EMAIL,
                'label' => __('Plugin Email Delivery', 'webcare-pro-security'),
                'setting_key' => 'privacy_allow_plugin_email',
                'fallback_setting_keys' => [], 'hosts' => ['WordPress mail transport'],
                'allow_custom_https_host' => false,
                'disclosure' => __('Sends selected alerts and administrator-initiated reset notices through the site mail service. The service receives the recipient and message contents.', 'webcare-pro-security'),
                'risk_level' => 'elevated',
            ],
            self::CHANNEL_WP_ORG_CHECKSUMS => [
                'id'                      => self::CHANNEL_WP_ORG_CHECKSUMS,
                'label'                   => __('WordPress.org Checksums & Core/Plugin Verification', 'webcare-pro-security'),
                'setting_key'             => 'privacy_allow_wp_org_checksums',
                'fallback_setting_keys'   => [],
                'hosts'                   => [
                    'api.wordpress.org',
                    'downloads.wordpress.org',
                    'core.svn.wordpress.org',
                    'plugins.svn.wordpress.org',
                    'themes.svn.wordpress.org',
                ],
                'allow_custom_https_host' => false,
                'disclosure'              => __('Sends WordPress version or plugin/theme slugs and versions to WordPress.org to verify official file checksums or download clean repair packages.', 'webcare-pro-security'),
                'risk_level'              => 'moderate',
            ],
            self::CHANNEL_SELECTIVE_INTEL => [
                'id'                      => self::CHANNEL_SELECTIVE_INTEL,
                'label'                   => __('Selective Intelligence Sync (GitHub Pages)', 'webcare-pro-security'),
                'setting_key'             => 'privacy_allow_selective_intel',
                'fallback_setting_keys'   => [],
                'hosts'                   => [
                    // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Host allowlist for opt-in signed inventory-selected hash shards, not an offloaded asset.
                    'webcarepro.github.io',
                    // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Host allowlist for opt-in signed inventory-selected hash shards, not an offloaded asset.
                    'webcare-intelligence.webcarepro.dev',
                ],
                'allow_custom_https_host' => false,
                'disclosure'              => __('Downloads signed feed buckets based on the installed plugins and themes. The feed host can correlate the bucket pattern with site inventory. Strict Local Mode uses bundled data and signed local imports.', 'webcare-pro-security'),
                'risk_level'              => 'medium',
            ],
            self::CHANNEL_CVE_BULK_FEED => [
                'id'                      => self::CHANNEL_CVE_BULK_FEED,
                'label'                   => __('Public Vulnerability Catalogs and Signed Advisory Downloads', 'webcare-pro-security'),
                'setting_key'             => 'privacy_allow_cve_bulk_feed',
                'fallback_setting_keys'   => [],
                'hosts'                   => [
                    'services.nvd.nist.gov',
                    'www.cisa.gov',
                    'cisa.gov',
                    // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Host allowlist for opt-in, signed advisory JSON.
                    'raw.githubusercontent.com',
                    // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Host allowlist for opt-in, signed advisory JSON.
                    'webcarepro.github.io',
                    // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Host allowlist for opt-in, signed advisory JSON.
                    'intel.webcarepro.dev',
                ],
                'allow_custom_https_host' => false,
                'disclosure'              => __('Downloads public catalogs from CISA and NIST NVD, or the same signed WebCare Pro advisory snapshot from GitHub for every site. The signed snapshot request sends no installed component names, versions, or site URL.', 'webcare-pro-security'),
                'risk_level'              => 'low',
            ],
            self::CHANNEL_WPVULN_LOOKUP => [
                'id'                      => self::CHANNEL_WPVULN_LOOKUP,
                'label'                   => __('WPVulnerability Per-Component Lookup', 'webcare-pro-security'),
                'setting_key'             => 'privacy_allow_wpvuln_lookup',
                'fallback_setting_keys'   => [],
                'hosts'                   => [
                    'www.wpvulnerability.net',
                    'wpvulnerability.net',
                ],
                'allow_custom_https_host' => false,
                'disclosure'              => __('Sends installed plugin and theme folder slugs to wpvulnerability.net — off by default.', 'webcare-pro-security'),
                'risk_level'              => 'elevated',
            ],
            self::CHANNEL_THREAT_INTEL_IP => [
                'id'                      => self::CHANNEL_THREAT_INTEL_IP,
                'label'                   => __('Public Threat Intelligence IP Blocklists', 'webcare-pro-security'),
                'setting_key'             => 'privacy_allow_threat_intel_ip',
                'fallback_setting_keys'   => [],
                'hosts'                   => [
                    // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Hostname allowlist entry for opt-in security feeds/API, not an offloaded frontend asset.
                    'raw.githubusercontent.com',
                    'lists.blocklist.de',
                    'check.torproject.org',
                    'www.spamhaus.org',
                    'spamhaus.org',
                ],
                'allow_custom_https_host' => false,
                'disclosure'              => __('Downloads public malicious IP and CIDR feeds (Blocklist.de, Tor, Spamhaus) without sending site data.', 'webcare-pro-security'),
                'risk_level'              => 'low',
            ],
            self::CHANNEL_CRAWLER_FEEDS => [
                'id'                      => self::CHANNEL_CRAWLER_FEEDS,
                'label'                   => __('Verified Search & AI Crawler IP Feeds', 'webcare-pro-security'),
                'setting_key'             => 'privacy_allow_crawler_feeds',
                'fallback_setting_keys'   => [],
                'hosts'                   => [
                    'developers.google.com',
                    'www.bing.com',
                    'openai.com',
                    'www.perplexity.ai',
                    'duckduckgo.com',
                    'search.developer.apple.com',
                    'www.mojeek.com',
                ],
                'allow_custom_https_host' => false,
                'disclosure'              => __('Refreshes official JSON IP range lists published by search engines and verified crawlers.', 'webcare-pro-security'),
                'risk_level'              => 'low',
            ],
            self::CHANNEL_HIBP_RANGE => [
                'id'                      => self::CHANNEL_HIBP_RANGE,
                'label'                   => __('Have I Been Pwned (k-Anonymity Password Check)', 'webcare-pro-security'),
                'setting_key'             => 'privacy_allow_hibp_range',
                'fallback_setting_keys'   => [],
                'hosts'                   => [
                    'api.pwnedpasswords.com',
                ],
                'allow_custom_https_host' => false,
                'disclosure'              => __('Sends only the first 5 characters of a SHA-1 password hash (k-anonymity) to check for breached passwords.', 'webcare-pro-security'),
                'risk_level'              => 'low',
            ],
            self::CHANNEL_SELF_DEFENSE_MANIFEST => [
                'id'                      => self::CHANNEL_SELF_DEFENSE_MANIFEST,
                'label'                   => __('Local Self-Defense Manifest Verification', 'webcare-pro-security'),
                'setting_key'             => 'privacy_allow_self_defense_manifest',
                'fallback_setting_keys'   => [],
                'hosts'                   => [],
                'allow_custom_https_host' => false,
                'disclosure'              => __('Verifies plugin files offline against the bundled signed manifest without making external network requests.', 'webcare-pro-security'),
                'risk_level'              => 'low',
            ],
            self::CHANNEL_CLOUDFLARE_EDGE => [
                'id'                      => self::CHANNEL_CLOUDFLARE_EDGE,
                'label'                   => __('Cloudflare Edge API & Anycast IP Sync', 'webcare-pro-security'),
                'setting_key'             => 'privacy_allow_cloudflare_edge',
                'fallback_setting_keys'   => ['cloudflare_enabled'],
                'hosts'                   => [
                    'api.cloudflare.com',
                    // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Hostname allowlist entry for opt-in security feeds/API, not an offloaded frontend asset.
                    'www.cloudflare.com',
                    // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Hostname allowlist entry for opt-in security feeds/API, not an offloaded frontend asset.
                    'cloudflare.com',
                ],
                'allow_custom_https_host' => false,
                'disclosure'              => __('Connects to Cloudflare API to sync WAF bans and official Anycast proxy IP ranges.', 'webcare-pro-security'),
                'risk_level'              => 'moderate',
            ],
            self::CHANNEL_AI_BYOK => [
                'id'                      => self::CHANNEL_AI_BYOK,
                'label'                   => __('Bring-Your-Own-Key (BYOK) AI Security Assistant', 'webcare-pro-security'),
                'setting_key'             => 'privacy_allow_ai_byok',
                'fallback_setting_keys'   => ['ai_enabled'],
                'hosts'                   => [
                    'generativelanguage.googleapis.com',
                    'api.openai.com',
                    'api.anthropic.com',
                    'api.deepseek.com',
                    'openrouter.ai',
                ],
                'allow_custom_https_host' => false,
                'disclosure'              => __('Sends sanitized, fenced code snippets or incident summaries to your configured AI provider.', 'webcare-pro-security'),
                'risk_level'              => 'elevated',
            ],
            self::CHANNEL_USER_WEBHOOKS => [
                'id'                      => self::CHANNEL_USER_WEBHOOKS,
                'label'                   => __('Owner-Configured Alert Webhooks', 'webcare-pro-security'),
                'setting_key'             => 'privacy_allow_user_webhooks',
                'fallback_setting_keys'   => [
                    'slack_enabled',
                    'discord_enabled',
                    'clickup_enabled',
                    'asana_enabled',
                    'generic_webhook_enabled',
                ],
                'hosts'                   => [],
                'allow_custom_https_host' => true,
                'disclosure'              => __('Sends security alert payloads over HTTPS to webhook endpoints you explicitly configure.', 'webcare-pro-security'),
                'risk_level'              => 'moderate',
            ],
        ];
    }

    /**
     * Determine whether Strict Local Mode (zero external network connections) is active.
     *
     * @param array<string, mixed>|null $settings Optional preloaded settings array.
     */
    public static function is_strict_local_mode(?array $settings = null): bool {
        if (defined('WEBCAREPROSCAN_STRICT_LOCAL_ONLY') && WEBCAREPROSCAN_STRICT_LOCAL_ONLY) {
            return true;
        }

        $resolved = $settings ?? self::load_settings();
        if (!array_key_exists('privacy_strict_local_mode', $resolved)) {
            return true;
        }

        return !empty($resolved['privacy_strict_local_mode']);
    }

    public static function is_transport_allowed(string $channel, string $transport): bool {
        $allowed = self::is_channel_allowed($channel);
        self::record_outbound_event($channel, $transport, $allowed, $allowed ? 'allowed' : 'skipped_by_privacy');
        return $allowed;
    }

    /**
     * Check whether an outbound channel is permitted by current privacy settings.
     *
     * @param string                    $channel  One of self::CHANNEL_* constants.
     * @param array<string, mixed>|null $settings Optional preloaded settings array.
     */
    public static function is_channel_allowed(string $channel, ?array $settings = null): bool {
        $resolved = $settings ?? self::load_settings();
        $catalog  = self::get_channel_catalog();

        if (!isset($catalog[$channel])) {
            return false;
        }

        if (self::is_strict_local_mode($resolved)) {
            $allowed = false;
        } else {
            $meta        = $catalog[$channel];
            $setting_key = $meta['setting_key'];
            $allowed     = !empty($resolved[$setting_key]);

            if (!$allowed && !array_key_exists($setting_key, $resolved) && !empty($meta['fallback_setting_keys'])) {
                foreach ($meta['fallback_setting_keys'] as $fallback_key) {
                    if (!empty($resolved[$fallback_key])) {
                        $allowed = true;
                        break;
                    }
                }
            }
        }

        if (function_exists('apply_filters')) {
            $allowed = (bool) apply_filters('webcareproscan_privacy_channel_allowed', $allowed, $channel, $resolved);
        }

        // wp-config.php air-gap lock cannot be overridden by filters.
        if (defined('WEBCAREPROSCAN_STRICT_LOCAL_ONLY') && WEBCAREPROSCAN_STRICT_LOCAL_ONLY) {
            return false;
        }

        return $allowed;
    }

    /**
     * Verify whether an outbound request to $url is permitted for $channel,
     * and record the decision in the zero-DB vault audit ledger.
     *
     * @param string                    $url      Target URL.
     * @param string                    $channel  One of self::CHANNEL_* constants.
     * @param array<string, mixed>|null $settings Optional preloaded settings array.
     */
    public static function is_host_allowed(string $url, string $channel, ?array $settings = null): bool {
        $url = trim($url);
        if ($url === '') {
            return false;
        }

        $parsed = wp_parse_url($url);
        if (!is_array($parsed) || empty($parsed['host'])) {
            self::record_outbound_event($channel, 'invalid-url', false, 'invalid_url');
            return false;
        }

        $host   = strtolower((string) $parsed['host']);
        $scheme = strtolower((string) ($parsed['scheme'] ?? ''));

        // Pure same-origin loopback is always permitted without opening external channels.
        if (self::is_same_origin_loopback($url)) {
            return true;
        }

        if (!self::is_channel_allowed($channel, $settings)) {
            $reason = self::is_strict_local_mode($settings) ? 'strict_local_mode' : 'channel_disabled';
            self::record_outbound_event($channel, $host, false, $reason);
            return false;
        }

        $catalog = self::get_channel_catalog();
        $meta    = $catalog[$channel] ?? null;
        if ($meta === null) {
            self::record_outbound_event($channel, $host, false, 'unknown_channel');
            return false;
        }

        $host_allowed = false;
        if ($meta['allow_custom_https_host']) {
            // Owner-configured webhooks must strictly use HTTPS.
            $host_allowed = ($scheme === 'https');
        } else {
            $host_allowed = in_array($host, $meta['hosts'], true);
        }

        if (function_exists('apply_filters')) {
            $host_allowed = (bool) apply_filters(
                'webcareproscan_privacy_allow_outbound_host',
                $host_allowed,
                $host,
                $channel,
                $url
            );
        }

        if (!$host_allowed) {
            self::record_outbound_event($channel, $host, false, 'host_not_allowlisted');
            return false;
        }

        self::record_outbound_event($channel, $host, true, 'allowed');
        return true;
    }

    /**
     * Verify that $url targets only the site's own host (or loopback alias matching the site host),
     * preventing same-origin health/self-probe helpers from being redirected to third-party domains.
     */
    public static function is_same_origin_loopback(string $url): bool {
        $url = trim($url);
        if ($url === '') {
            return false;
        }

        $parsed = wp_parse_url($url);
        if (!is_array($parsed) || empty($parsed['host'])) {
            return false;
        }

        $scheme = strtolower((string) ($parsed['scheme'] ?? ''));
        if ($scheme !== 'http' && $scheme !== 'https') {
            return false;
        }

        $target_host = strtolower(trim((string) $parsed['host'], '[]'));
        if ($target_host === '') {
            return false;
        }

        $allowed_hosts = [];

        if (function_exists('home_url')) {
            $home_host = wp_parse_url(home_url('/'), PHP_URL_HOST);
            if (is_string($home_host) && $home_host !== '') {
                $allowed_hosts[] = strtolower(trim($home_host, '[]'));
            }
        }

        if (function_exists('site_url')) {
            $site_host = wp_parse_url(site_url('/'), PHP_URL_HOST);
            if (is_string($site_host) && $site_host !== '') {
                $allowed_hosts[] = strtolower(trim($site_host, '[]'));
            }
        }

        // Security invariant: NEVER trust spoofable $_SERVER['HTTP_HOST'] here — only canonical home_url()/site_url().
        $allowed_hosts = array_values(array_unique($allowed_hosts));
        if (in_array($target_host, $allowed_hosts, true)) {
            return true;
        }

        // Allow loopback aliases (localhost, 127.0.0.1, ::1) only when the site itself runs on loopback.
        $loopback_aliases = ['localhost', '127.0.0.1', '::1'];
        if (in_array($target_host, $loopback_aliases, true)) {
            foreach ($allowed_hosts as $site_h) {
                if (in_array($site_h, $loopback_aliases, true)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Register a scoped pre_http_request safety net for Strict Local Mode.
     * Inspects ONLY requests originating from WebCare Pro code — never third-party plugins.
     */
    public static function register_runtime_safety_net(): void {
        if (!function_exists('add_filter')) {
            return;
        }

        add_filter('pre_http_request', [self::class, 'filter_plugin_http_request'], 5, 3);
    }

    /**
     * Scoped pre_http_request filter: blocks unexpected non-loopback requests originating from WebCare Pro
     * when Strict Local Mode is active, without ever interfering with other WordPress plugins.
     *
     * @param false|array<string, mixed>|\WP_Error $preempt
     * @param array<string, mixed>                 $parsed_args
     * @param string                               $url
     * @return false|array<string, mixed>|\WP_Error
     */
    public static function filter_plugin_http_request(mixed $preempt, array $parsed_args, string $url): mixed {
        if ($preempt !== false) {
            return $preempt;
        }

        if (!self::is_strict_local_mode()) {
            return $preempt;
        }

        if (self::is_same_origin_loopback($url)) {
            return $preempt;
        }

        if (!self::is_originating_from_webcare($parsed_args)) {
            return $preempt;
        }

        $parsed = wp_parse_url($url);
        $host   = (is_array($parsed) && !empty($parsed['host'])) ? strtolower((string) $parsed['host']) : 'unknown';

        self::record_outbound_event('runtime_guard', $host, false, 'blocked_by_strict_local_safety_net');

        if (class_exists('\WP_Error')) {
            return new \WP_Error(
                'webcare_privacy_blocked',
                __('Outbound request blocked by WebCare Pro Strict Local Mode.', 'webcare-pro-security')
            );
        }

        return false;
    }

    /**
     * Record a sanitized outbound gate decision into the vault-only JSON ring buffer.
     * Never writes to wp_options or $wpdb, and never stores URL paths, query strings, or secrets.
     */
    public static function record_outbound_event(string $channel, string $host, bool $allowed, string $reason = ''): void {
        $ledger_path = self::get_ledger_file_path();
        if ($ledger_path === '') {
            return;
        }

        $clean_host = strtolower(trim($host));
        // Strip any accidental scheme/path/query fragments.
        if (str_contains($clean_host, '://')) {
            $parsed     = wp_parse_url($clean_host);
            $clean_host = (is_array($parsed) && !empty($parsed['host'])) ? strtolower((string) $parsed['host']) : 'invalid-host';
        }
        $clean_host = preg_replace('/[^a-z0-9.\-:]/', '', $clean_host) ?: 'unknown';

        $clean_channel = preg_replace('/[^a-z0-9_\-]/', '', strtolower($channel)) ?: 'unknown';
        $clean_reason  = preg_replace('/[^a-z0-9_\-]/', '', strtolower($reason)) ?: ($allowed ? 'allowed' : 'blocked');

        $entry = [
            'timestamp' => time(),
            'channel'   => $clean_channel,
            'host'      => $clean_host,
            'allowed'   => $allowed,
            'reason'    => $clean_reason,
        ];

        $dir = dirname($ledger_path);
        if (!is_dir($dir)) {
            self::ensure_state_directory($dir);
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fh = @fopen($ledger_path, 'c+b');
        if (!is_resource($fh)) {
            return;
        }

        try {
            if (@flock($fh, LOCK_EX)) {
                $raw = stream_get_contents($fh);
                $entries = [];
                if (is_string($raw) && $raw !== '' && json_validate($raw)) {
                    $decoded = json_decode($raw, true);
                    if (is_array($decoded)) {
                        $entries = $decoded;
                    }
                }

                $entries[] = $entry;
                if (count($entries) > self::MAX_LEDGER_ENTRIES) {
                    $entries = array_slice($entries, -self::MAX_LEDGER_ENTRIES);
                }

                $encoded = json_encode($entries, JSON_UNESCAPED_SLASHES);
                if (is_string($encoded)) {
                    rewind($fh);
                    ftruncate($fh, 0);
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
                    fwrite($fh, $encoded);
                    fflush($fh);
                }

                @flock($fh, LOCK_UN);
            }
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            fclose($fh);
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($ledger_path, 0600);
    }

    /**
     * Build the full Privacy Audit report for the Admin UI, REST API, and WP-CLI.
     *
     * @param array<string, mixed>|null $settings Optional preloaded settings array.
     * @return array<string, mixed>
     */
    public static function get_privacy_audit_report(?array $settings = null): array {
        $resolved      = $settings ?? self::load_settings();
        $strict_local  = self::is_strict_local_mode($resolved);
        $constant_lock = defined('WEBCAREPROSCAN_STRICT_LOCAL_ONLY') && WEBCAREPROSCAN_STRICT_LOCAL_ONLY;
        $ledger        = self::read_ledger_entries();
        $catalog       = self::get_channel_catalog();

        $last_by_channel = [];
        $allowed_count   = 0;
        $blocked_count   = 0;

        foreach ($ledger as $event) {
            if (!is_array($event)) {
                continue;
            }
            $ch = (string) ($event['channel'] ?? '');
            $ts = (int) ($event['timestamp'] ?? 0);
            if (!empty($event['allowed'])) {
                $allowed_count++;
                if ($ch !== '' && (!isset($last_by_channel[$ch]) || $ts > $last_by_channel[$ch])) {
                    $last_by_channel[$ch] = $ts;
                }
            } else {
                $blocked_count++;
            }
        }

        $channels = [];
        foreach ($catalog as $channel_id => $meta) {
            $channels[] = [
                'id'                      => $channel_id,
                'label'                   => $meta['label'],
                'setting_key'             => $meta['setting_key'],
                'enabled'                 => self::is_channel_allowed($channel_id, $resolved),
                'opt_in_saved'            => !empty($resolved[$meta['setting_key']]),
                'hosts'                   => $meta['hosts'],
                'allow_custom_https_host' => $meta['allow_custom_https_host'],
                'disclosure'              => $meta['disclosure'],
                'risk_level'              => $meta['risk_level'],
                'last_contact_timestamp'  => $last_by_channel[$channel_id] ?? null,
            ];
        }

        return [
            'strict_local_mode' => $strict_local,
            'constant_locked'   => $constant_lock,
            'storage_path'      => self::get_ledger_file_path(),
            'summary'           => [
                'total_events'   => count($ledger),
                'allowed_events' => $allowed_count,
                'blocked_events' => $blocked_count,
                'active_channels' => count(array_filter($channels, static fn(array $c): bool => (bool) $c['enabled'])),
            ],
            'channels'          => $channels,
            'recent_events'     => array_reverse($ledger),
        ];
    }

    /**
     * Resolve the isolated vault ledger file path, respecting WEBCARE_WAF_STORAGE_DIR.
     */
    public static function get_ledger_file_path(): string {
        $base = self::resolve_storage_root();
        if ($base === '') {
            return '';
        }

        return $base . '/state/' . self::LEDGER_FILENAME;
    }

    /**
     * Remove the ledger file (for deterministic unit testing).
     */
    public static function clear_ledger_for_testing(): void {
        $path = self::get_ledger_file_path();
        if ($path !== '' && file_exists($path)) {
            if (function_exists('wp_delete_file')) {
                wp_delete_file($path);
            } else {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
                @unlink($path);
            }
        }
    }

    /**
     * Resolve the isolated uploads storage vault root for plugin state and ledger files.
     */
    public static function resolve_storage_root(bool $create = true): string {
        if (defined('WEBCARE_WAF_STORAGE_DIR') && is_string(WEBCARE_WAF_STORAGE_DIR) && trim(WEBCARE_WAF_STORAGE_DIR) !== '') {
            $root = rtrim(str_replace('\\', '/', trim(WEBCARE_WAF_STORAGE_DIR)), '/');
            if (function_exists('is_multisite') && is_multisite() && function_exists('get_current_blog_id')) {
                $blog_id = (int) get_current_blog_id();
                if ($blog_id > 1) {
                    $root .= '/sites/' . $blog_id;
                }
            }
            return $root;
        }

        $upload_dir = function_exists('wp_upload_dir') ? wp_upload_dir(null, $create) : [];
        if (is_array($upload_dir) && empty($upload_dir['error']) && !empty($upload_dir['basedir'])) {
            $base = (string) $upload_dir['basedir'];
        } else {
            $content_dir = defined('WP_CONTENT_DIR') ? WP_CONTENT_DIR : (defined('ABSPATH') ? ABSPATH . 'wp-content' : '');
            if ($content_dir === '') {
                return '';
            }
            $base = rtrim(str_replace('\\', '/', $content_dir), '/') . '/uploads';
        }

        $token = function_exists('get_option') ? (string) get_option('webcareproscan_storage_vault_token', '') : '';
        if ($token === '' || !preg_match('/^[a-zA-Z0-9_-]{8,64}$/', $token)) {
            if ($create && function_exists('update_option')) {
                $token = 'vault-' . bin2hex(random_bytes(8));
                update_option('webcareproscan_storage_vault_token', $token, false);
            } else {
                $token = 'vault';
            }
        }

        $root = rtrim(str_replace('\\', '/', $base), '/') . '/webcare-pro-security/' . $token;
        if (function_exists('is_multisite') && is_multisite() && function_exists('get_current_blog_id')) {
            $blog_id = (int) get_current_blog_id();
            if ($blog_id > 1) {
                $root .= '/sites/' . $blog_id;
            }
        }

        return $root;
    }

    /**
     * Create a protected data-only directory in uploads with Apache, IIS/web.config, and index guards.
     */
    public static function ensure_protected_dir(string $dir): void {
        if ($dir === '') {
            return;
        }

        if (!is_dir($dir)) {
            if (function_exists('wp_mkdir_p')) {
                wp_mkdir_p($dir);
            } else {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir
                @mkdir($dir, 0750, true);
            }
        }

        if (!is_dir($dir)) {
            return;
        }

        // phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod, WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
        @chmod($dir, 0750);

        $htaccess = $dir . '/.htaccess';
        if (!file_exists($htaccess)) {
            @file_put_contents($htaccess, "# WebCare Pro Security - Deny Direct HTTP Access\nOptions -Indexes\n<IfModule mod_authz_core.c>\n    AuthMerging And\n    Require all denied\n</IfModule>\n", LOCK_EX);
            @chmod($htaccess, 0600);
        }

        $web_config = $dir . '/web.config';
        if (!file_exists($web_config)) {
            @file_put_contents($web_config, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<configuration><system.webServer><authorization><deny users=\"*\"/></authorization></system.webServer></configuration>\n", LOCK_EX);
            @chmod($web_config, 0600);
        }

        $index_html = $dir . '/index.html';
        if (!file_exists($index_html)) {
            @file_put_contents($index_html, "<!-- Silence is golden. -->\n", LOCK_EX);
            @chmod($index_html, 0600);
        }
        // phpcs:enable
    }

    /**
     * Read all recorded events from the vault ledger.
     *
     * @return list<array<string, mixed>>
     */
    private static function read_ledger_entries(): array {
        $path = self::get_ledger_file_path();
        if ($path === '' || !is_readable($path)) {
            return [];
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
        $raw = @file_get_contents($path);
        if (!is_string($raw) || $raw === '' || !json_validate($raw)) {
            return [];
        }

        $decoded = json_decode($raw, true);
        return is_array($decoded) ? array_values($decoded) : [];
    }

    /**
     * Create the state directory with restrictive permissions and web-access guards.
     */
    private static function ensure_state_directory(string $dir): void {
        self::ensure_protected_dir($dir);
    }

    /**
     * Check whether an outbound HTTP call originated from WebCare Pro code.
     *
     * @param array<string, mixed> $parsed_args
     */
    private static function is_originating_from_webcare(array $parsed_args): bool {
        $ua = '';
        if (!empty($parsed_args['user-agent']) && is_string($parsed_args['user-agent'])) {
            $ua = $parsed_args['user-agent'];
        } elseif (!empty($parsed_args['headers']) && is_array($parsed_args['headers'])) {
            foreach ($parsed_args['headers'] as $k => $v) {
                if (strtolower((string) $k) === 'user-agent' && is_string($v)) {
                    $ua = $v;
                    break;
                }
            }
        }

        if ($ua !== '' && (str_contains($ua, 'WebCare') || str_contains($ua, 'WEBCARE'))) {
            return true;
        }

        $plugin_root = defined('WEBCAREPROSCAN_PATH')
            ? rtrim(str_replace('\\', '/', (string) WEBCAREPROSCAN_PATH), '/')
            : rtrim(str_replace('\\', '/', dirname(__DIR__, 2)), '/');

        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace
        $trace = debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 20);
        foreach ($trace as $frame) {
            if (empty($frame['file']) || !is_string($frame['file'])) {
                continue;
            }
            $file = str_replace('\\', '/', $frame['file']);
            if ($file === str_replace('\\', '/', __FILE__)) {
                continue;
            }
            if (str_starts_with($file, $plugin_root . '/includes/')) {
                return true;
            }
        }

        return false;
    }

    /**
     * Load current plugin settings safely.
     *
     * @return array<string, mixed>
     */
    private static function load_settings(): array {
        if (class_exists(SettingsManager::class)) {
            return SettingsManager::get_settings();
        }
        return [];
    }

    /**
     * Privacy-enforced wrapper around dns_get_record().
     * Fails closed (`[]`) whenever Strict Local Mode is active or the channel is not allowed.
     *
     * @return array<int, array<string, mixed>>
     */
    public static function safe_dns_get_record(string $hostname, int $type, string $channel = self::CHANNEL_SITE_DIAGNOSTICS): array {
        $clean_host = trim($hostname, " \t.");
        if ($clean_host === '' || !self::is_transport_allowed($channel, 'dns:' . $clean_host)) {
            return [];
        }
        if (!function_exists('dns_get_record')) {
            return [];
        }
        $records = @dns_get_record($clean_host, $type);
        return is_array($records) ? $records : [];
    }

    /**
     * Privacy-enforced wrapper around gethostbyaddr().
     * Fails closed (`null`) whenever Strict Local Mode is active or the channel is not allowed.
     */
    public static function safe_gethostbyaddr(string $ip, string $channel = self::CHANNEL_VISITOR_DNS): ?string {
        $clean_ip = trim($ip);
        if ($clean_ip === '' || !filter_var($clean_ip, FILTER_VALIDATE_IP)) {
            return null;
        }
        if (!self::is_transport_allowed($channel, 'rdns:' . $clean_ip)) {
            return null;
        }
        $resolved = @gethostbyaddr($clean_ip);
        if (!is_string($resolved) || $resolved === '' || $resolved === $clean_ip) {
            return null;
        }
        return $resolved;
    }

    /**
     * Privacy-enforced wrapper around gethostbyname().
     * Fails closed (`null`) whenever Strict Local Mode is active or the channel is not allowed.
     */
    public static function safe_gethostbyname(string $hostname, string $channel = self::CHANNEL_SITE_DIAGNOSTICS): ?string {
        $clean_host = trim($hostname, " \t.");
        if ($clean_host === '' || !self::is_transport_allowed($channel, 'dns:' . $clean_host)) {
            return null;
        }
        $resolved = @gethostbyname($clean_host);
        if (!is_string($resolved) || $resolved === '' || !filter_var($resolved, FILTER_VALIDATE_IP)) {
            return null;
        }
        return $resolved;
    }

    /**
     * Privacy-enforced wrapper around gethostbynamel().
     * Fails closed (`[]`) whenever Strict Local Mode is active or the channel is not allowed.
     *
     * @return list<string>
     */
    public static function safe_gethostbynamel(string $hostname, string $channel = self::CHANNEL_SITE_DIAGNOSTICS): array {
        $clean_host = trim($hostname, " \t.");
        if ($clean_host === '' || !self::is_transport_allowed($channel, 'dns:' . $clean_host)) {
            return [];
        }
        $resolved = @gethostbynamel($clean_host);
        if (!is_array($resolved)) {
            return [];
        }
        return array_values(array_filter(
            $resolved,
            static fn(mixed $ip): bool => is_string($ip) && filter_var($ip, FILTER_VALIDATE_IP) !== false
        ));
    }

    /**
     * Privacy-enforced wrapper around stream_socket_client() for TLS/SSL certificate probes.
     * Fails closed whenever Strict Local Mode is active or the channel is not allowed.
     *
     * @param array<string, mixed> $ssl_options
     * @return array{allowed: bool, stream: resource|null, error: string}
     */
    public static function safe_ssl_probe(
        string $domain,
        int $port = 443,
        int $timeout = 5,
        array $ssl_options = [],
        string $channel = self::CHANNEL_SITE_DIAGNOSTICS
    ): array {
        $clean_domain = trim($domain, " \t.");
        if ($clean_domain === '' || !self::is_transport_allowed($channel, 'ssl://' . $clean_domain . ':' . $port)) {
            return [
                'allowed' => false,
                'stream'  => null,
                'error'   => 'blocked_by_privacy_gate',
            ];
        }

        if (!function_exists('stream_socket_client')) {
            return [
                'allowed' => true,
                'stream'  => null,
                'error'   => 'stream_socket_client_unavailable',
            ];
        }

        $port    = max(1, min(65535, $port));
        $timeout = max(1, min(30, $timeout));
        $context = stream_context_create([
            'ssl' => array_merge([
                'capture_peer_cert' => true,
                'verify_peer'       => false,
                'verify_peer_name'  => false,
            ], $ssl_options),
        ]);

        $errno  = 0;
        $errstr = '';
        $client = @stream_socket_client("ssl://{$clean_domain}:{$port}", $errno, $errstr, $timeout, STREAM_CLIENT_CONNECT, $context);

        return [
            'allowed' => true,
            'stream'  => is_resource($client) ? $client : null,
            'error'   => is_resource($client) ? '' : ($errstr !== '' ? $errstr : 'connection_failed'),
        ];
    }

    /**
     * Unified PrivacyGate HTTP gateway enforcing wp_safe_remote_request() and redirection => 0.
     *
     * @param string               $url
     * @param array<string, mixed> $args
     * @param string|null          $channel                    Privacy channel identifier (when not a same-origin loopback probe).
     * @param bool                 $allow_same_origin_loopback Permit verified same-origin loopback probes even under Strict Local Mode.
     * @return array<string, mixed>|\WP_Error
     */
    public static function http_request(
        string $url,
        array $args = [],
        ?string $channel = null,
        bool $allow_same_origin_loopback = false
    ): array|\WP_Error {
        return \WebCareProScanner\Kernel\PrivacyGateway::httpRequest(
            (string) ($channel ?? ''),
            $url,
            $args,
            $allow_same_origin_loopback
        );
    }
}
