<?php
namespace WebCareProScanner\Content;

if (!defined('ABSPATH')) {
    exit;
}

class URLScanner {

    private $site_host;

    /** @var array<string, bool> */
    private array $detected_staging_ips = [];

    public function __construct() {
        $home = get_option('home');
        $raw_host = $home ? wp_parse_url($home, PHP_URL_HOST) : null;
        $this->site_host = is_string($raw_host) ? strtolower($raw_host) : null;
    }

    /**
     * Extract and analyze external URLs from text.
     *
     * @param string $content
     * @return array List of suspicious URL finding details
     */
    public function scan_urls($content) {
        $findings = [];

        if (empty($content) || !is_string($content)) {
            return $findings;
        }

        // Match all http/https URLs
        if (!preg_match_all('/https?:\/\/[^\s"\'<>]+/i', $content, $matches)) {
            return $findings;
        }

        $urls = array_unique($matches[0]);

        // Pass 1: Identify public IPv4 hosts that serve local WordPress content paths
        // (e.g. /wp-content/uploads/, /wp-content/plugins/, /wp-content/themes/, /wp-includes/).
        // These indicate an unmigrated staging/migration IP rather than an external C2 host.
        foreach ($urls as $url) {
            $parsed = wp_parse_url($url);
            if (!isset($parsed['host'])) {
                continue;
            }
            $host = strtolower($parsed['host']);
            if (str_contains($host, '*')) {
                continue;
            }
            if (!preg_match('/^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$/', $host)) {
                continue;
            }
            if (self::is_benign_or_non_routable_ip($host)) {
                continue;
            }
            $url_path = $parsed['path'] ?? '';
            if (preg_match('#^/(?:wp-content/(?:uploads|plugins|themes)|wp-includes)/#i', $url_path)) {
                $this->detected_staging_ips[$host] = true;
            }
        }

        foreach ($urls as $url) {
            $parsed = wp_parse_url($url);
            if (!isset($parsed['host'])) {
                continue;
            }

            $host = strtolower($parsed['host']);

            // Skip wildcard/template domains (e.g. oEmbed regex patterns like https://*.builder.pikasso.xyz)
            if (str_contains($host, '*')) {
                continue;
            }

            // Ignore local site domain
            if ($this->site_host && ($host === $this->site_host || substr($host, -(strlen($this->site_host) + 1)) === '.' . $this->site_host)) {
                continue;
            }

            // 1. Raw IP address in external URL (ignore loopback, RFC1918, CGNAT, doc examples, and public DNS resolvers)
            if (preg_match('/^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$/', $host)) {
                if (self::is_benign_or_non_routable_ip($host)) {
                    continue;
                }
                $url_path = isset($parsed['path']) ? $parsed['path'] : '';

                // Contextual Disambiguation: Staging / Migration URLs
                // If the IP URL points to standard WordPress media/upload paths (or shares a detected staging IP)
                // and is NOT an executable script or inside a <script src=...> tag, downgrade to low.
                $is_local_wp_path = (bool) preg_match('#^/(?:wp-content/(?:uploads|plugins|themes)|wp-includes)/#i', $url_path);
                $is_executable_path = (bool) preg_match('/\.(?:php|phtml|sh|exe)(?:$|\?)/i', $url_path);
                $is_script_src = (bool) preg_match('/<script\b[^>]*\bsrc\s*=\s*["\']?' . preg_quote($url, '/') . '/i', $content);

                if (($is_local_wp_path || isset($this->detected_staging_ips[$host])) && !$is_executable_path && !$is_script_src) {
                    $findings[] = [
                        'url'        => $url,
                        'type'       => 'ip_based_external_url',
                        'desc'       => "Unmigrated staging IP address in WordPress content URL: {$url}",
                        'severity'   => 'low',
                        'confidence' => 50
                    ];
                } else {
                    $findings[] = [
                        'url'        => $url,
                        'type'       => 'ip_based_external_url',
                        'desc'       => "Suspicious external URL using direct IP address: {$url}",
                        'severity'   => 'high',
                        'confidence' => 85
                    ];
                }
                continue;
            }

            // 2. High-risk or suspicious TLDs often abused in automated SEO injection
            $suspicious_tlds = ['top', 'work', 'xyz', 'click', 'buzz', 'fit', 'gq', 'ml', 'cf', 'tk'];
            $parts = explode('.', $host);
            $tld = end($parts);

            if (in_array($tld, $suspicious_tlds)) {
                $has_suspicious_query = false;
                if (isset($parsed['query']) && $parsed['query'] !== '') {
                    parse_str($parsed['query'], $query_params);
                    if (is_array($query_params) && $query_params !== []) {
                        foreach (array_keys($query_params) as $param_key) {
                            if (!in_array((string) $param_key, ['utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content'], true)) {
                                $has_suspicious_query = true;
                                break;
                            }
                        }
                    } else {
                        $has_suspicious_query = true;
                    }
                }

                // If it has excessive subdomains or non-marketing query params
                if (count($parts) > 3 || $has_suspicious_query) {
                    $findings[] = [
                        'url'        => $url,
                        'type'       => 'suspicious_tld_url',
                        'desc'       => "External link to domain with high-risk TLD (.{$tld}): {$url}",
                        'severity'   => 'medium',
                        'confidence' => 75
                    ];
                }
            }
        }

        return $findings;
    }

    /**
     * Skip loopback, RFC1918, reserved, CGNAT (100.64.0.0/10), and documentation placeholder IPs.
     */
    private static function is_benign_or_non_routable_ip(string $host): bool {
        if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return true;
        }
        if (in_array($host, ['1.2.3.4', '1.1.1.1'], true)) {
            return true;
        }
        $ip_long = ip2long($host);
        if ($ip_long !== false && (($ip_long & 0xFFC00000) === 0x64400000)) {
            return true;
        }
        return false;
    }
}
