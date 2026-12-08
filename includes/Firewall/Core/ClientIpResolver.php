<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall\Core;

use WebCareProScanner\System\SettingsManager;
use WebCareProScanner\System\ServerInfo;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Client IP Resolver & Trusted Proxy Sentinel.
 *
 * Resolves authentic visitor IP addresses, performs reverse-traversal on multi-proxy chains,
 * verifies Cloudflare Anycast CIDRs, and validates RFC 1918 / RFC 4193 private ranges.
 *
 * @package WebCareProScanner\Firewall\Core
 */
class ClientIpResolver {

    /**
     * Cached resolved client IP address for the current PHP lifecycle.
     */
    private static ?string $real_ip = null;

    /**
     * Immutable direct connecting peer IP resolved during get_client_ip().
     */
    private static ?string $connecting_peer_ip = null;

    /**
     * Forwarding headers that indicate a request traversed a reverse proxy or CDN.
     */
    private const FORWARDING_SERVER_KEYS = [
        'HTTP_CF_CONNECTING_IP',
        'HTTP_X_FORWARDED_FOR',
        'HTTP_X_REAL_IP',
        'HTTP_FORWARDED',
        'HTTP_X_FORWARDED',
        'HTTP_VIA',
    ];

    /**
     * Shared proxy-trust contract state for downstream WAF evaluators & Micro-WAF parity.
     */
    public static string $remote_peer_ip = '';
    public static string $verified_client_ip = '';
    public static string $proxy_trust_state = 'direct'; // 'direct' | 'trusted_cf' | 'trusted_proxy' | 'unverified_cf' | 'unconfigured_proxy'

    /**
     * Determine whether any proxy forwarding headers are present on the current request.
     */
    public static function has_proxy_forwarding_headers(): bool {
        foreach (self::FORWARDING_SERVER_KEYS as $key) {
            if (!empty($_SERVER[$key])) {
                return true;
            }
        }
        return false;
    }

    /**
     * Determine whether the direct peer appears to be an unconfigured reverse proxy
     * (loopback or private/container peer sending proxy forwarding headers without trust configuration).
     */
    public static function is_unconfigured_proxy_peer(?string $ip = null): bool {
        if (self::$real_ip === null) {
            self::get_client_ip();
        }
        if (self::$proxy_trust_state === 'unconfigured_proxy') {
            return true;
        }
        $candidate = $ip !== null ? trim($ip) : self::$remote_peer_ip;
        if ($candidate === '' || !filter_var($candidate, FILTER_VALIDATE_IP)) {
            return false;
        }
        $is_local_or_private = ($candidate === '127.0.0.1' || $candidate === '::1' || self::is_private_ip($candidate));
        return $is_local_or_private && !self::is_trusted_proxy($candidate) && self::has_proxy_forwarding_headers();
    }

    /**
     * Get the immutable direct TCP connecting peer IP.
     *
     * @return string
     */
    public static function get_connecting_peer_ip(): string {
        if (self::$connecting_peer_ip !== null) {
            return self::$connecting_peer_ip;
        }
        if (class_exists('\\WebCareProScanner\\Firewall\\FirewallEngine') && \WebCareProScanner\Firewall\FirewallEngine::$connecting_peer_ip !== null) {
            self::$connecting_peer_ip = \WebCareProScanner\Firewall\FirewallEngine::$connecting_peer_ip;
            return self::$connecting_peer_ip;
        }
        $raw = isset($_SERVER['REMOTE_ADDR']) ? trim(sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR']))) : '';
        self::$connecting_peer_ip = filter_var($raw, FILTER_VALIDATE_IP) ? $raw : '127.0.0.1';
        return self::$connecting_peer_ip;
    }

    /**
     * Reset internal static cache (for testing environments).
     *
     * @return void
     */
    public static function reset_cache(): void {
        self::$real_ip = null;
        self::$connecting_peer_ip = null;
        self::$remote_peer_ip = '';
        self::$verified_client_ip = '';
        self::$proxy_trust_state = 'direct';
    }

    public static function get_bucket_ip(string $ip): string {
        $trimmed = trim($ip);
        if ($trimmed === '' || !filter_var($trimmed, FILTER_VALIDATE_IP)) {
            return $trimmed;
        }
        if (filter_var($trimmed, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            $bin = @inet_pton($trimmed);
            if ($bin !== false && strlen($bin) === 16) {
                $net_bin = substr($bin, 0, 8) . "\x00\x00\x00\x00\x00\x00\x00\x00";
                $net_str = @inet_ntop($net_bin);
                if (is_string($net_str) && $net_str !== '') {
                    return $net_str . '/64';
                }
            }
        }
        return $trimmed;
    }

    /**
     * Expose the structured shared proxy trust contract for diagnostics and evaluators.
     *
     * @return array{remote_peer_ip:string,verified_client_ip:string,proxy_trust_state:string}
     */
    public static function get_trust_contract(): array {
        $resolved = self::get_client_ip();
        return [
            'remote_peer_ip'     => self::$remote_peer_ip !== '' ? self::$remote_peer_ip : $resolved,
            'verified_client_ip' => self::$verified_client_ip,
            'proxy_trust_state'  => self::$proxy_trust_state,
        ];
    }

    /**
     * Return true only when peer identity is verified and a non-empty visitor IP was resolved.
     * Any Cloudflare or unconfigured reverse proxy connection without verified client IP extraction fails closed.
     */
    public static function is_client_identity_verified(): bool {
        if (self::$real_ip === null) {
            self::get_client_ip();
        }
        return !in_array(self::$proxy_trust_state, ['unverified_cf', 'unconfigured_proxy'], true)
            && self::$verified_client_ip !== '';
    }

    /**
     * Determine whether an IP represents an unverified Cloudflare Anycast edge peer
     * (trust disabled, missing CF-Connecting-IP, or origin secret failure) that must NEVER
     * be used as an individual visitor identity in rate limiters, allowlists, or bans.
     */
    public static function is_unverified_cloudflare_peer(?string $ip = null): bool {
        if (self::$real_ip === null) {
            self::get_client_ip();
        }

        $candidate = $ip !== null ? trim($ip) : self::$remote_peer_ip;
        if ($candidate === '' || !filter_var($candidate, FILTER_VALIDATE_IP)) {
            return false;
        }

        if (self::$proxy_trust_state === 'unverified_cf') {
            if ($candidate === self::$remote_peer_ip || self::is_cloudflare_ip($candidate)) {
                return true;
            }
        }

        if (self::is_cloudflare_ip($candidate) && (!self::is_client_identity_verified() || $candidate === self::$remote_peer_ip)) {
            return true;
        }

        return false;
    }

    /**
     * Shared constant-time origin secret check reused by get_client_ip() and is_trusted_cloudflare_request().
     */
    public static function verify_cloudflare_origin_secret(string $cf_origin_secret): bool {
        if (class_exists(\WebCareProScanner\Firewall\ClientIpTrust::class)) {
            return \WebCareProScanner\Firewall\ClientIpTrust::verifyOriginSecret($cf_origin_secret);
        }
        if ($cf_origin_secret === '') {
            return true;
        }
        $incoming_secret = '';
        foreach (['HTTP_X_WEBCARE_ORIGIN_SECRET', 'HTTP_X_ORIGIN_SECRET', 'HTTP_CF_ORIGIN_SECRET'] as $secret_hdr_key) {
            if (isset($_SERVER[$secret_hdr_key]) && is_string($_SERVER[$secret_hdr_key])) {
                // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Exact secret bytes are length/control-char validated without lossy sanitization before hash_equals()
                $candidate_secret = (string) wp_unslash($_SERVER[$secret_hdr_key]);
                if ($candidate_secret !== '') {
                    $incoming_secret = $candidate_secret;
                    break;
                }
            }
        }
        $sec_len = strlen($incoming_secret);
        if ($sec_len === 0 || $sec_len > 512 || preg_match('/[\x00-\x1F\x7F]/', $incoming_secret) === 1) {
            return false;
        }
        return hash_equals($cf_origin_secret, $incoming_secret);
    }

    /**
     * Synchronize and normalize $_SERVER['REMOTE_ADDR'] to the resolved real visitor IP.
     *
     * Gated behind opt-in setting 'waf_rewrite_server_remote_addr' (default false)
     * so $_SERVER['REMOTE_ADDR'] is not mutated globally unless explicitly enabled by admin.
     *
     * @return void
     */
    public static function normalize_server_remote_addr(): void {
        if (empty($_SERVER['REMOTE_ADDR'])) {
            return;
        }

        // Capture immutable direct connecting peer IP before $_SERVER['REMOTE_ADDR'] is mutated
        if (self::$connecting_peer_ip === null) {
            self::get_connecting_peer_ip();
        }

        // Opt-in check: only rewrite $_SERVER['REMOTE_ADDR'] if explicitly enabled in settings
        $settings = class_exists(SettingsManager::class) ? SettingsManager::get_settings() : [];
        if (empty($settings['waf_rewrite_server_remote_addr'])) {
            return;
        }

        $real_ip = self::get_client_ip();
        if (!empty($real_ip) && $real_ip !== $_SERVER['REMOTE_ADDR']) {
            $_SERVER['REMOTE_ADDR'] = $real_ip;
        }
    }

    /**
     * Resolve Real Client IP Address with Strict Trusted Proxy Verification.
     *
     * Strictly verifies REMOTE_ADDR against Cloudflare and configured trusted proxies.
     * If the direct connecting peer is untrusted, forwarding headers (CF-Connecting-IP,
     * X-Forwarded-For) are completely ignored to prevent IP spoofing of firewalls and allowlists.
     *
     * @return string
     */
    public static function get_client_ip(): string {
        if (self::$real_ip !== null) {
            return self::$real_ip;
        }

        $remote_addr = isset($_SERVER['REMOTE_ADDR']) ? trim(sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR']))) : '';
        if (stripos($remote_addr, '::ffff:') === 0) {
            $mapped_v4 = substr($remote_addr, 7);
            if (filter_var($mapped_v4, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                $remote_addr = $mapped_v4;
            }
        }
        if (!filter_var($remote_addr, FILTER_VALIDATE_IP)) {
            $remote_addr = '127.0.0.1';
        }

        self::$remote_peer_ip = $remote_addr;

        // DEFENSE: If REMOTE_ADDR is NOT a trusted proxy, forwarding headers MUST NOT be trusted.
        // Return REMOTE_ADDR directly to prevent spoofing of allowlists, rate limiters, and logs.
        if (!self::is_trusted_proxy($remote_addr)) {
            $is_local_or_priv = ($remote_addr === '127.0.0.1' || $remote_addr === '::1' || self::is_private_ip($remote_addr));
            self::$real_ip = $remote_addr;
            if ($is_local_or_priv && self::has_proxy_forwarding_headers()) {
                self::$verified_client_ip = '';
                self::$proxy_trust_state  = 'unconfigured_proxy';
            } else {
                self::$verified_client_ip = $remote_addr;
                self::$proxy_trust_state  = 'direct';
            }
            return self::$real_ip;
        }

        $resolved_ip = '';

        // Check Cloudflare Proxy Trust Mode & Origin Secret
        $settings = class_exists(SettingsManager::class) ? SettingsManager::get_settings() : [];
        $cf_trust_mode = (string) ($settings['waf_cloudflare_proxy_trust_mode'] ?? 'disabled');
        $cf_origin_secret = (string) ($settings['waf_cloudflare_origin_secret'] ?? '');

        $cf_trusted = false;
        if ($cf_trust_mode === 'enabled') {
            $cf_trusted = true;
        } elseif ($cf_trust_mode === 'auto_detected') {
            $has_cf_hdr = !empty($_SERVER['HTTP_CF_RAY']) || !empty($_SERVER['HTTP_CF_CONNECTING_IP']);
            // Prevent Cloudflare Worker origin-IP spoofing in auto_detected mode unless origin proof (HMAC secret or Origin Pull mTLS) is active.
            $cf_trusted = $has_cf_hdr && ($cf_origin_secret !== '' || self::has_verified_origin_mtls());
        }

        $origin_secret_failed = false;
        if ($cf_trusted && $cf_origin_secret !== '' && !self::verify_cloudflare_origin_secret($cf_origin_secret)) {
            $cf_trusted = false;
            $origin_secret_failed = true;
        }

        // Strict Cloudflare peer boundary:
        // When peer IP belongs to Cloudflare, NEVER fall through to X-Forwarded-For or X-Real-IP if CF trust/secret failed.
        if (self::is_cloudflare_ip($remote_addr)) {
            if ($cf_trusted && !empty($_SERVER['HTTP_CF_CONNECTING_IP'])) {
                $cf_ip = trim(sanitize_text_field(wp_unslash($_SERVER['HTTP_CF_CONNECTING_IP'])));
                if (stripos($cf_ip, '::ffff:') === 0) {
                    $mapped_cf = substr($cf_ip, 7);
                    if (filter_var($mapped_cf, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                        $cf_ip = $mapped_cf;
                    }
                }
                if (filter_var($cf_ip, FILTER_VALIDATE_IP)) {
                    self::$real_ip = $cf_ip;
                    self::$verified_client_ip = $cf_ip;
                    self::$proxy_trust_state = 'trusted_cf';
                    return self::$real_ip;
                }
            }

            self::$proxy_trust_state  = 'unverified_cf';
            self::$real_ip            = $remote_addr;
            self::$verified_client_ip = '';
            return self::$real_ip;
        }

        // Priority 2: X-Forwarded-For for explicitly configured non-Cloudflare custom proxies (reverse order traversal)
        if (!empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
            $raw_xff = sanitize_text_field(wp_unslash($_SERVER['HTTP_X_FORWARDED_FOR']));
            $parts = array_map('sanitize_text_field', array_map('trim', explode(',', $raw_xff)));
            $reversed = array_reverse($parts);
            foreach ($reversed as $candidate) {
                if (stripos($candidate, '::ffff:') === 0) {
                    $mapped_c = substr($candidate, 7);
                    if (filter_var($mapped_c, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                        $candidate = $mapped_c;
                    }
                }
                if (filter_var($candidate, FILTER_VALIDATE_IP)) {
                    if ($candidate === '127.0.0.1' || $candidate === '::1' || self::is_trusted_proxy($candidate)) {
                        continue;
                    }
                    $resolved_ip = $candidate;
                    break;
                }
            }
        }

        // Priority 3: X-Real-IP for Nginx / single-hop reverse proxy upstreams when peer is an explicitly trusted proxy
        if ($resolved_ip === '' && !empty($_SERVER['HTTP_X_REAL_IP'])) {
            $real_ip_cand = trim(sanitize_text_field(wp_unslash((string) $_SERVER['HTTP_X_REAL_IP'])));
            if (stripos($real_ip_cand, '::ffff:') === 0) {
                $mapped_r = substr($real_ip_cand, 7);
                if (filter_var($mapped_r, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                    $real_ip_cand = $mapped_r;
                }
            }
            if (filter_var($real_ip_cand, FILTER_VALIDATE_IP)
                && $real_ip_cand !== '127.0.0.1'
                && $real_ip_cand !== '::1'
                && !self::is_trusted_proxy($real_ip_cand)
            ) {
                $resolved_ip = $real_ip_cand;
            }
        }

        self::$real_ip = $resolved_ip ?: $remote_addr;
        if (stripos(self::$real_ip, '::ffff:') === 0) {
            $mapped_final = substr(self::$real_ip, 7);
            if (filter_var($mapped_final, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                self::$real_ip = $mapped_final;
            }
        }
        self::$verified_client_ip = self::$real_ip;
        self::$proxy_trust_state  = $resolved_ip !== '' ? 'trusted_proxy' : 'direct';
        return self::$real_ip;
    }

    /**
     * Reset the cached resolved IP address (used for testing and lifecycle hooks).
     *
     * @return void
     */
    public static function reset_client_ip_cache(): void {
        self::$real_ip = null;
        self::$remote_peer_ip = '';
        self::$verified_client_ip = '';
        self::$proxy_trust_state = 'direct';
    }

    /**
     * Check whether the web server verified a Cloudflare Authenticated Origin Pull mTLS client certificate.
     */
    private static function has_verified_origin_mtls(): bool {
        if (!isset($_SERVER['SSL_CLIENT_VERIFY']) || !is_string($_SERVER['SSL_CLIENT_VERIFY'])) {
            return false;
        }
        return strtoupper(trim(sanitize_text_field(wp_unslash($_SERVER['SSL_CLIENT_VERIFY'])))) === 'SUCCESS';
    }

    /**
     * Verify that incoming Cloudflare edge headers (CF-IPCountry, CF-IPASN, CF-Ray, etc.)
     * originate from an authenticated Cloudflare proxy peer rather than client spoofing.
     */
    public static function is_trusted_cloudflare_request(): bool {
        $has_cf_hdr = !empty($_SERVER['HTTP_CF_RAY'])
            || !empty($_SERVER['HTTP_CF_CONNECTING_IP'])
            || !empty($_SERVER['HTTP_CF_IPCOUNTRY'])
            || !empty($_SERVER['HTTP_CF_CONNECTING_IP_COUNTRY'])
            || !empty($_SERVER['HTTP_CF_IPASN']);
        if (!$has_cf_hdr) {
            return false;
        }

        $remote_addr = isset($_SERVER['REMOTE_ADDR']) ? trim(sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR']))) : '';
        if (stripos($remote_addr, '::ffff:') === 0) {
            $mapped_v4 = substr($remote_addr, 7);
            if (filter_var($mapped_v4, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                $remote_addr = $mapped_v4;
            }
        }
        if (!filter_var($remote_addr, FILTER_VALIDATE_IP)) {
            return false;
        }

        $settings         = class_exists(SettingsManager::class) ? SettingsManager::get_settings() : [];
        $cf_trust_mode    = (string) ($settings['waf_cloudflare_proxy_trust_mode'] ?? 'disabled');
        $cf_origin_secret = (string) ($settings['waf_cloudflare_origin_secret'] ?? '');

        if ($cf_trust_mode === 'disabled') {
            return false;
        }

        if ($cf_trust_mode === 'auto_detected' && $cf_origin_secret === '' && !self::has_verified_origin_mtls()) {
            return false;
        }

        $is_cf_peer = self::is_cloudflare_ip($remote_addr);
        if (!$is_cf_peer && !self::is_trusted_proxy($remote_addr)) {
            return false;
        }

        if ($cf_origin_secret !== '' && !self::verify_cloudflare_origin_secret($cf_origin_secret)) {
            return false;
        }

        return true;
    }

    public const CRON_HOOK_REFRESH_CIDRS = 'webcareproscan_refresh_cf_cidrs';
    public const OPTION_CF_CIDR_CACHE     = 'webcareproscan_cf_cidr_cache';

    /**
     * Official Cloudflare IPv4 and IPv6 CIDR ranges for Anycast edge proxy verification.
     * Checks persistent cache first; falls back to embedded defaults.
     *
     * @return array<int, string>
     */
    public static function get_cloudflare_ip_ranges(): array {
        $cached = get_option(self::OPTION_CF_CIDR_CACHE, []);
        if (is_array($cached) && !empty($cached)) {
            return $cached;
        }

        if (class_exists(\WebCareProScanner\Firewall\ClientIpTrust::class)) {
            return \WebCareProScanner\Firewall\ClientIpTrust::getCloudflareCidrs();
        }

        return [
            // Cloudflare IPv4 CIDRs
            '103.21.244.0/22',
            '103.22.200.0/22',
            '103.31.4.0/22',
            '104.16.0.0/13',
            '104.24.0.0/14',
            '108.162.192.0/18',
            '131.0.72.0/22',
            '141.101.64.0/18',
            '162.158.0.0/15',
            '172.64.0.0/13',
            '173.245.48.0/20',
            '188.114.96.0/20',
            '190.93.240.0/20',
            '197.234.240.0/22',
            '198.41.128.0/17',

            // Cloudflare IPv6 CIDRs
            '2400:cb00::/32',
            '2606:4700::/32',
            '2803:f800::/32',
            '2405:b500::/32',
            '2405:8100::/32',
            '2a06:98c0::/29',
            '2c0f:f248::/32',
        ];
    }

    /**
     * Check whether a candidate CIDR subnet overlaps any official Cloudflare Anycast IPv4/IPv6 CIDR range.
     *
     * @param string $cidr Candidate CIDR (e.g. '172.64.0.0/12' or '172.71.155.0/24')
     * @return bool True if the CIDR overlaps any Cloudflare range (or is malformed).
     */
    public static function cidr_overlaps_cloudflare(string $cidr): bool {
        $bounds_a = self::cidr_to_binary_bounds($cidr);
        if ($bounds_a === null) {
            return true; // Fail-closed on malformed CIDR
        }

        foreach (self::get_cloudflare_ip_ranges() as $cf_cidr) {
            $bounds_b = self::cidr_to_binary_bounds($cf_cidr);
            if ($bounds_b === null || $bounds_a['len'] !== $bounds_b['len']) {
                continue;
            }
            if ($bounds_a['start'] <= $bounds_b['end'] && $bounds_b['start'] <= $bounds_a['end']) {
                return true;
            }
        }

        return false;
    }

    /**
     * Convert an IPv4 or IPv6 CIDR string into comparable packed binary start/end bounds.
     *
     * @return array{start: string, end: string, len: int}|null
     */
    private static function cidr_to_binary_bounds(string $cidr): ?array {
        $parts = explode('/', trim($cidr), 2);
        if (count($parts) !== 2 || !ctype_digit($parts[1])) {
            return null;
        }
        $bin = @inet_pton($parts[0]);
        if ($bin === false) {
            return null;
        }
        $len      = strlen($bin);
        $max_bits = $len * 8;
        $prefix   = (int) $parts[1];
        if ($prefix < 0 || $prefix > $max_bits) {
            return null;
        }

        $mask = '';
        $rem  = $prefix;
        for ($i = 0; $i < $len; $i++) {
            if ($rem >= 8) {
                $mask .= "\xff";
                $rem  -= 8;
            } elseif ($rem > 0) {
                $mask .= chr((0xff << (8 - $rem)) & 0xff);
                $rem   = 0;
            } else {
                $mask .= "\x00";
            }
        }

        $start = $bin & $mask;
        $end   = $start | (~$mask);

        return ['start' => $start, 'end' => $end, 'len' => $len];
    }

    /**
     * Asynchronously refresh official Cloudflare IPv4 and IPv6 CIDR lists from cloudflare.com.
     *
     * @return bool True if CIDRs were refreshed, false otherwise.
     */
    public static function refresh_cloudflare_cidrs(): bool {
        if (
            // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Official Cloudflare plain-text Anycast CIDR list for proxy IP validation, not an offloaded frontend asset.
            !\WebCareProScanner\Core\PrivacyGate::is_host_allowed('https://www.cloudflare.com/ips-v4', \WebCareProScanner\Core\PrivacyGate::CHANNEL_CLOUDFLARE_EDGE)
            // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Official Cloudflare plain-text Anycast CIDR list for proxy IP validation, not an offloaded frontend asset.
            || !\WebCareProScanner\Core\PrivacyGate::is_host_allowed('https://www.cloudflare.com/ips-v6', \WebCareProScanner\Core\PrivacyGate::CHANNEL_CLOUDFLARE_EDGE)
        ) {
            return false;
        }

        // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Official Cloudflare plain-text Anycast CIDR IP list endpoint, not an offloaded asset
        $v4_res = wp_safe_remote_get('https://www.cloudflare.com/ips-v4', ['timeout' => 5]);
        // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Official Cloudflare plain-text Anycast CIDR IP list endpoint, not an offloaded asset
        $v6_res = wp_safe_remote_get('https://www.cloudflare.com/ips-v6', ['timeout' => 5]);

        if (is_wp_error($v4_res) || is_wp_error($v6_res)) {
            return false;
        }

        $v4_body = wp_remote_retrieve_body($v4_res);
        $v6_body = wp_remote_retrieve_body($v6_res);

        $v4_lines = array_filter(array_map('trim', explode("\n", $v4_body)));
        $v6_lines = array_filter(array_map('trim', explode("\n", $v6_body)));

        $valid_cidrs = [];
        foreach (array_merge($v4_lines, $v6_lines) as $cidr) {
            if ($cidr === '') {
                continue;
            }
            if (str_contains($cidr, '/')) {
                [$sub, $bits] = explode('/', $cidr, 2);
                if (filter_var($sub, FILTER_VALIDATE_IP) && ctype_digit($bits)) {
                    $valid_cidrs[] = $cidr;
                }
            }
        }

        if (count($valid_cidrs) >= 15) {
            update_option(self::OPTION_CF_CIDR_CACHE, $valid_cidrs, false);
            return true;
        }

        return false;
    }

    /**
     * Check if an IPv4 or IPv6 address belongs to Cloudflare's Anycast Proxy ranges.
     *
     * @param string $ip
     * @return bool
     */
    public static function is_cloudflare_ip(string $ip): bool {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return false;
        }

        foreach (self::get_cloudflare_ip_ranges() as $cidr) {
            if (self::ip_in_range($ip, $cidr)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Check if a remote connecting IP address belongs to a verified trusted proxy.
     *
     * @param string $ip
     * @return bool
     */
    public static function is_trusted_proxy(string $ip): bool {
        $ip = trim($ip);
        if (stripos($ip, '::ffff:') === 0) {
            $mapped_v4 = substr($ip, 7);
            if (filter_var($mapped_v4, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                $ip = $mapped_v4;
            }
        }

        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return false;
        }

        // 1. Check Cloudflare edge network proxy ranges
        if (self::is_cloudflare_ip($ip)) {
            return true;
        }

        // 2. Check explicitly configured reverse proxy CIDRs/IPs
        $configured = self::get_configured_trusted_proxies();
        foreach ($configured as $range) {
            if (self::ip_in_range($ip, $range)) {
                return true;
            }
        }

        // 3. Localhost / loopback / internal reverse proxy check
        $is_local_or_private = ($ip === '127.0.0.1' || $ip === '::1' || self::is_private_ip($ip));
        if ($is_local_or_private) {
            if (defined('WEBCARE_TRUST_LOCAL_PROXY') && WEBCARE_TRUST_LOCAL_PROXY) {
                return true;
            }
        }

        return false;
    }

    /**
     * Check if an IP address belongs to private or loopback ranges (RFC 1918 / RFC 4193).
     *
     * @param string $ip
     * @return bool
     */
    public static function is_private_ip(string $ip): bool {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return false;
        }
        return !filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);
    }

    /**
     * Retrieve array of configured trusted proxy IPs/CIDRs from constants, environment, or settings.
     *
     * @return array<int, string>
     */
    public static function get_configured_trusted_proxies(): array {
        $proxies = [];

        // 1. From constant WEBCARE_TRUSTED_PROXIES
        if (defined('WEBCARE_TRUSTED_PROXIES') && is_string(WEBCARE_TRUSTED_PROXIES) && WEBCARE_TRUSTED_PROXIES !== '') {
            $parts = preg_split('/[\s,;]+/', WEBCARE_TRUSTED_PROXIES);
            if (is_array($parts)) {
                foreach ($parts as $p) {
                    $p = trim($p);
                    if ($p !== '') {
                        $proxies[] = $p;
                    }
                }
            }
        }

        // 2. From environment variable WEBCARE_TRUSTED_PROXIES
        $env_proxies = getenv('WEBCARE_TRUSTED_PROXIES') ?: (isset($_ENV['WEBCARE_TRUSTED_PROXIES']) ? sanitize_text_field(wp_unslash($_ENV['WEBCARE_TRUSTED_PROXIES'])) : '');
        if (!empty($env_proxies) && is_string($env_proxies)) {
            $parts = preg_split('/[\s,;]+/', $env_proxies);
            if (is_array($parts)) {
                foreach ($parts as $p) {
                    $p = trim($p);
                    if ($p !== '') {
                        $proxies[] = $p;
                    }
                }
            }
        }

        // 3. From WordPress option and SettingsManager proxy keys
        $opt_sources = [
            function_exists('get_option') ? get_option('webcareproscan_trusted_proxies', '') : '',
            class_exists(SettingsManager::class) ? SettingsManager::get('trusted_proxy_ips', '') : '',
            class_exists(SettingsManager::class) ? SettingsManager::get('waf_trusted_proxy_cidrs', '') : '',
        ];
        foreach ($opt_sources as $opt) {
            if (!empty($opt) && is_string($opt)) {
                $parts = preg_split('/[\s,;]+/', $opt);
                if (is_array($parts)) {
                    foreach ($parts as $p) {
                        $p = trim($p);
                        if ($p !== '') {
                            $proxies[] = $p;
                        }
                    }
                }
            }
        }

        return array_values(array_unique($proxies));
    }

    /**
     * Check whether an IP address belongs strictly to local loopback or this server's OS interfaces
     * (used for anti-self-ban safety guards, independent of HTTP proxy forwarding headers).
     */
    public static function is_local_or_host_interface_ip(string $ip): bool {
        $ip = trim($ip);
        if ($ip === '') {
            return false;
        }
        if (stripos($ip, '::ffff:') === 0) {
            $mapped_v4 = substr($ip, 7);
            if (filter_var($mapped_v4, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                $ip = $mapped_v4;
            }
        }

        // 1. Standard loopback
        if (in_array($ip, ['127.0.0.1', '::1'], true)) {
            return true;
        }

        // 2. Direct server environment address
        if (!empty($_SERVER['SERVER_ADDR']) && $ip === $_SERVER['SERVER_ADDR']) {
            return true;
        }
        if (!empty($_SERVER['LOCAL_ADDR']) && $ip === $_SERVER['LOCAL_ADDR']) {
            return true;
        }

        // 3. Compare against resolved ServerInfo interface IPs (IPv4 and IPv6) with binary normalization
        if (class_exists(ServerInfo::class)) {
            $all_server_ips = ServerInfo::get_all_server_ips();
            if (in_array($ip, $all_server_ips, true)) {
                return true;
            }
            $ip_bin = @inet_pton($ip);
            if ($ip_bin !== false) {
                foreach ($all_server_ips as $sip) {
                    $sip_bin = @inet_pton($sip);
                    if ($sip_bin !== false && $sip_bin === $ip_bin) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * Check if a request IP qualifies as a genuine local server-origin / loopback call.
     * Fails closed whenever the request traversed a proxy or carries forwarding headers,
     * and never trusts attacker-supplied HTTP_HOST strings or unverified container subnets.
     *
     * @param string $ip
     * @return bool
     */
    public static function is_server_origin_or_loopback(string $ip): bool {
        if (!self::is_local_or_host_interface_ip($ip)) {
            return false;
        }

        // Resolve proxy trust state if connecting peer context hasn't run yet during this lifecycle
        if (self::$real_ip === null && !empty($_SERVER['REMOTE_ADDR'])) {
            self::get_client_ip();
        }

        // Trusted Cloudflare / configured reverse proxy: allow verified public host-interface IPs
        // (e.g., server's own public IPv4/IPv6 hairpinning through Cloudflare for wp-cron.php),
        // while never allowing loopback/private IPs (127.0.0.1, ::1) or untrusted proxy headers.
        if (in_array(self::$proxy_trust_state, ['trusted_cf', 'trusted_proxy'], true)) {
            $normalized_ip = $ip;
            if (stripos($normalized_ip, '::ffff:') === 0) {
                $mapped_v4 = substr($normalized_ip, 7);
                if (filter_var($mapped_v4, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                    $normalized_ip = $mapped_v4;
                }
            }
            return filter_var($normalized_ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
        }

        // Unconfigured proxies or untrusted proxied traffic must never inherit loopback WAF exemptions
        if (self::has_proxy_forwarding_headers() || in_array(self::$proxy_trust_state, ['unconfigured_proxy', 'unverified_cf'], true)) {
            return false;
        }

        return true;
    }

    /**
     * Check if an IP address falls within a given CIDR subnet or matches a single IP.
     * Supports both IPv4 and IPv6 CIDR notations.
     *
     * @param string $ip
     * @param string $range
     * @return bool
     */
    public static function ip_in_range(string $ip, string $range): bool {
        $ip = trim($ip);
        $range = trim($range);

        // Normalize IPv4-mapped IPv6 address (::ffff:x.x.x.x)
        if (stripos($ip, '::ffff:') === 0) {
            $mapped_v4 = substr($ip, 7);
            if (filter_var($mapped_v4, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                $ip = $mapped_v4;
            }
        }

        if (!str_contains($range, '/')) {
            if (stripos($range, '::ffff:') === 0) {
                $mapped_r = substr($range, 7);
                if (filter_var($mapped_r, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                    $range = $mapped_r;
                }
            }
            return $ip === $range;
        }

        $parts = explode('/', $range, 2);
        if (count($parts) !== 2 || !ctype_digit(trim($parts[1]))) {
            return false;
        }

        $subnet = trim($parts[0]);
        if (stripos($subnet, '::ffff:') === 0) {
            $mapped_sub = substr($subnet, 7);
            if (filter_var($mapped_sub, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                $subnet = $mapped_sub;
            }
        }
        $bits = (int) trim($parts[1]);

        // IPv4 check
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            if (!filter_var($subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                return false;
            }
            if ($bits < 0 || $bits > 32) {
                return false;
            }
            $ip_long = ip2long($ip);
            $subnet_long = ip2long($subnet);
            if ($ip_long === false || $subnet_long === false) {
                return false;
            }
            $mask = $bits === 0 ? 0 : (-1 << (32 - $bits));
            return (($ip_long & $mask) === ($subnet_long & $mask));
        }

        // IPv6 check
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            if (!filter_var($subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
                return false;
            }
            if ($bits < 0 || $bits > 128) {
                return false;
            }
            $ip_bin = @inet_pton($ip);
            $subnet_bin = @inet_pton($subnet);
            if ($ip_bin === false || $subnet_bin === false) {
                return false;
            }

            $bytes = intdiv($bits, 8);
            if ($bytes > 0 && substr($ip_bin, 0, $bytes) !== substr($subnet_bin, 0, $bytes)) {
                return false;
            }

            $rem_bits = $bits % 8;
            if ($rem_bits > 0) {
                $mask = (0xFF << (8 - $rem_bits)) & 0xFF;
                if ((ord($ip_bin[$bytes]) & $mask) !== (ord($subnet_bin[$bytes]) & $mask)) {
                    return false;
                }
            }

            return true;
        }

        return false;
    }

    /**
     * Determine whether two IP addresses or CIDR ranges overlap in either direction
     * (exact match, subset, superset, or partial intersection).
     *
     * Two networks of the same address family overlap if and only if they share
     * the same first min(maskA, maskB) prefix bits.
     */
    public static function cidrs_overlap(string $range_a, string $range_b): bool {
        $parsed_a = self::parse_cidr_to_binary_and_mask($range_a, false);
        $parsed_b = self::parse_cidr_to_binary_and_mask($range_b, false);

        if ($parsed_a === null || $parsed_b === null) {
            return false;
        }

        // Only normalize IPv4-mapped IPv6 (::ffff:x.x.x.x) when comparing across IPv4 and IPv6
        if (strlen($parsed_a[0]) !== strlen($parsed_b[0])) {
            $parsed_a = self::parse_cidr_to_binary_and_mask($range_a, true);
            $parsed_b = self::parse_cidr_to_binary_and_mask($range_b, true);
            if ($parsed_a === null || $parsed_b === null) {
                return false;
            }
        }

        [$bin_a, $bits_a] = $parsed_a;
        [$bin_b, $bits_b] = $parsed_b;

        if (strlen($bin_a) !== strlen($bin_b)) {
            return false;
        }

        $common_bits = min($bits_a, $bits_b);
        $bytes       = intdiv($common_bits, 8);
        if ($bytes > 0 && substr($bin_a, 0, $bytes) !== substr($bin_b, 0, $bytes)) {
            return false;
        }

        $rem_bits = $common_bits % 8;
        if ($rem_bits > 0) {
            $mask = (0xFF << (8 - $rem_bits)) & 0xFF;
            if ((ord($bin_a[$bytes]) & $mask) !== (ord($bin_b[$bytes]) & $mask)) {
                return false;
            }
        }

        return true;
    }

    /**
     * Curated Special-Purpose & Reserved IPv4/IPv6 CIDR Prefixes (RFC 6890 / RFC 5737 / RFC 3849).
     *
     * @var array<int, string>
     */
    public const SPECIAL_PURPOSE_CIDRS = [
        '0.0.0.0/8',       // RFC 1122 "This network"
        '10.0.0.0/8',      // RFC 1918 Private-Use
        '100.64.0.0/10',   // RFC 6598 Shared Address Space (CGNAT)
        '127.0.0.0/8',     // RFC 1122 Loopback
        '169.254.0.0/16',  // RFC 3927 Link-Local / Cloud Metadata
        '172.16.0.0/12',   // RFC 1918 Private-Use
        '192.0.0.0/24',    // RFC 6890 IETF Protocol Assignments
        '192.0.2.0/24',    // RFC 5737 TEST-NET-1 Documentation
        '192.88.99.0/24',  // RFC 7526 Deprecated 6to4 Relay Anycast
        '192.168.0.0/16',  // RFC 1918 Private-Use
        '198.18.0.0/15',   // RFC 2544 Benchmarking
        '198.51.100.0/24', // RFC 5737 TEST-NET-2 Documentation
        '203.0.113.0/24',  // RFC 5737 TEST-NET-3 Documentation
        '224.0.0.0/4',     // RFC 5771 Multicast
        '240.0.0.0/4',     // RFC 1112 Reserved for Future Use (incl. 255.255.255.255/32)
        '::/128',          // RFC 4291 Unspecified
        '::1/128',         // RFC 4291 Loopback
        '::ffff:0:0/96',   // RFC 4291 IPv4-mapped IPv6
        '64:ff9b::/96',    // RFC 6052 IPv4/IPv6 Translation
        '64:ff9b:1::/48',  // RFC 8215 Local-Use IPv4/IPv6 Translation
        '100::/64',        // RFC 6666 Discard-Only
        '2001::/32',       // RFC 4380 Teredo
        '2001:2::/48',     // RFC 5180 Benchmarking
        '2001:db8::/32',   // RFC 3849 Documentation
        'fc00::/7',        // RFC 4193 Unique Local Address
        'fe80::/10',       // RFC 4291 Link-Local Unicast
        'ff00::/8',        // RFC 4291 Multicast
    ];

    /**
     * Check whether an IP address or CIDR network intersects any curated special-purpose / reserved CIDR.
     *
     * @param string $target_ip_or_cidr
     * @param bool   $include_documentation_nets Whether RFC 5737 / RFC 3849 documentation prefixes count as reserved.
     */
    public static function overlaps_special_purpose_cidr(string $target_ip_or_cidr, bool $include_documentation_nets = true): bool {
        $target = trim($target_ip_or_cidr);
        if ($target === '') {
            return true;
        }

        $doc_nets = ['192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24', '2001:db8::/32'];
        foreach (self::SPECIAL_PURPOSE_CIDRS as $reserved) {
            if (!$include_documentation_nets && in_array($reserved, $doc_nets, true)) {
                continue;
            }
            if (self::cidrs_overlap($target, $reserved)) {
                return true;
            }
        }

        $base_ip = str_contains($target, '/') ? explode('/', $target, 2)[0] : $target;
        $base_ip = trim($base_ip);
        if (filter_var($base_ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            if ($include_documentation_nets || !self::ip_in_any_range($base_ip, $doc_nets)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Helper to test an IP against a list of CIDR ranges.
     *
     * @param string             $ip
     * @param array<int, string> $ranges
     */
    private static function ip_in_any_range(string $ip, array $ranges): bool {
        foreach ($ranges as $r) {
            if (self::ip_in_range($ip, $r)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Parse an IP literal or CIDR notation string into binary bytes and bit-mask length.
     *
     * @return array{0: string, 1: int}|null
     */
    private static function parse_cidr_to_binary_and_mask(string $range, bool $unwrap_v4_mapped = true): ?array {
        $range = trim($range);
        if ($range === '') {
            return null;
        }

        $addr = $range;
        $bits = null;
        if (str_contains($range, '/')) {
            $parts = explode('/', $range, 2);
            if (count($parts) !== 2 || !ctype_digit(trim($parts[1]))) {
                return null;
            }
            $addr = trim($parts[0]);
            $bits = (int) trim($parts[1]);
        }

        // Normalize IPv4-mapped IPv6 (::ffff:x.x.x.x) when requested, never collapsing ::ffff:0:0/<=96 to 0.0.0.0/0
        if ($unwrap_v4_mapped && stripos($addr, '::ffff:') === 0 && ($bits === null || $bits > 96)) {
            $mapped = substr($addr, 7);
            if (filter_var($mapped, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                $addr = $mapped;
                if ($bits !== null) {
                    $bits -= 96;
                }
            }
        }

        if (filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $mask = $bits ?? 32;
            if ($mask < 0 || $mask > 32) {
                return null;
            }
            $bin = @inet_pton($addr);
            return is_string($bin) && strlen($bin) === 4 ? [$bin, $mask] : null;
        }

        if (filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            $mask = $bits ?? 128;
            if ($mask < 0 || $mask > 128) {
                return null;
            }
            $bin = @inet_pton($addr);
            return is_string($bin) && strlen($bin) === 16 ? [$bin, $mask] : null;
        }

        return null;
    }
}
