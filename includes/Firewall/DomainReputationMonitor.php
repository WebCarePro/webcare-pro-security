<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall;

use WebCareProScanner\Core\PrivacyGate;
use WebCareProScanner\System\AuditLogger;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * DomainReputationMonitor
 *
 * Automated Blacklist & Domain Reputation Early-Warning Sentinel:
 * Routinely inspects DNSBL threat blacklists, SSL certificate lifespan & SAN coverage,
 * and email authentication hygiene (SPF/DMARC) to alert administrators
 * before sites are blocklisted by Google Safe Browsing, mail servers, or browsers.
 */
class DomainReputationMonitor {

    public const OPTION_REPORT  = 'webcareproscan_domain_reputation_report';
    public const CRON_HOOK      = 'webcareproscan_domain_reputation_daily_check';

    // Leading DNSBL blacklists to query against
    private const IP_DNSBLS = [
        'zen.spamhaus.org'        => 'Spamhaus Zen (Spam/Exploits/Direct Botnets)',
        'bl.spamcop.net'          => 'SpamCop Network Defense',
        'b.barracudacentral.org'  => 'Barracuda Reputation Network',
    ];

    private const DOMAIN_DNSBLS = [
        'dbl.spamhaus.org'        => 'Spamhaus Domain Blocklist (DBL)',
        'multi.surbl.org'         => 'SURBL Multi Domain Threat Feed',
    ];

    /**
     * Initialize cron hooks.
     */
    public static function init() {
        if (class_exists('\\WebCareProScanner\\System\\Cron\\CronControlCenter')) {
            add_action(self::CRON_HOOK, static function () {
                \WebCareProScanner\System\Cron\CronControlCenter::invoke_task_handler(self::CRON_HOOK, 'wp_cron');
            });

            add_action('init', static function () {
                $settings = class_exists('\\WebCareProScanner\\System\\SettingsManager')
                    ? \WebCareProScanner\System\SettingsManager::get_settings()
                    : [];
                if (!empty($settings['cron_domain_reputation_enabled'])) {
                    \WebCareProScanner\System\Cron\CronControlCenter::ensure_scheduled(self::CRON_HOOK, DAY_IN_SECONDS, 'daily');
                } elseif (wp_next_scheduled(self::CRON_HOOK)) {
                    wp_clear_scheduled_hook(self::CRON_HOOK);
                }
            }, 20);
            return;
        }

        add_action(self::CRON_HOOK, [__CLASS__, 'run_reputation_audit']);

        add_action('init', static function () {
            $settings = class_exists('\\WebCareProScanner\\System\\SettingsManager')
                ? \WebCareProScanner\System\SettingsManager::get_settings()
                : [];
            if (!empty($settings['cron_domain_reputation_enabled'])) {
                if (!wp_next_scheduled(self::CRON_HOOK)) {
                    wp_schedule_event(time() + DAY_IN_SECONDS, 'daily', self::CRON_HOOK);
                }
            } elseif (wp_next_scheduled(self::CRON_HOOK)) {
                wp_clear_scheduled_hook(self::CRON_HOOK);
            }
        }, 20);
    }

    /**
     * Permission can be withdrawn between resolver calls.
     * @phpstan-impure
     */
    private static function allowed(): bool {
        return PrivacyGate::is_transport_allowed(PrivacyGate::CHANNEL_SITE_DIAGNOSTICS, 'dns-tls');
    }

    private static function skip(string $status, string $message): array {
        return ['success' => false, 'status' => $status, 'issues' => [], 'message' => $message];
    }

    private static function blocked(): array {
        return self::skip('skipped_by_privacy', __('DNS and TLS checks are off in Privacy. You can keep using local protection.', 'webcare-pro-security'));
    }

    /** A status read never schedules or starts a network operation. */
    public static function saved_report(): array {
        if (!PrivacyGate::is_channel_allowed(PrivacyGate::CHANNEL_SITE_DIAGNOSTICS)) {
            return self::blocked();
        }
        $cached = get_option(self::OPTION_REPORT, null);
        if (!is_array($cached) || !is_int($cached['scanned_timestamp'] ?? null)
            || $cached['scanned_timestamp'] <= 0 || $cached['scanned_timestamp'] > time()
            || !in_array($cached['status'] ?? null, ['checked', 'partial'], true)
            || !isset($cached['ssl']['status'], $cached['dns']['status'], $cached['dnsbl']['providers'])
            || ($cached['site'] ?? '') !== wp_hash(home_url('/'), 'auth', 'sha256')) {
            return self::skip('no_report', __('No saved result for this site. You can run a check when ready.', 'webcare-pro-security'));
        }
        unset($cached['site']);
        $cached['stale'] = time() - $cached['scanned_timestamp'] >= 12 * HOUR_IN_SECONDS;
        return $cached;
    }

    public static function run_reputation_audit(bool $force_refresh = false): array {
        if (!PrivacyGate::is_channel_allowed(PrivacyGate::CHANNEL_SITE_DIAGNOSTICS)) {
            return self::blocked();
        }
        if (!$force_refresh) {
            $settings = \WebCareProScanner\System\SettingsManager::get_settings();
            if (empty($settings['cron_domain_reputation_enabled'])) {
                return self::skip('disabled', __('Scheduled domain checks are off.', 'webcare-pro-security'));
            }
            $cached = self::saved_report();
            if (!empty($cached['success']) && !$cached['stale']) {
                return $cached;
            }
        }
        $domain = strtolower((string) wp_parse_url(home_url('/'), PHP_URL_HOST));
        if (!self::valid_name($domain)) {
            return self::skip('unsupported', __('This site has no eligible public hostname.', 'webcare-pro-security'));
        }
        if (!self::allowed()) {
            return self::blocked();
        }
        $ip = gethostbyname($domain);
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_GLOBAL_RANGE)) {
            return self::skip('unavailable', __('No public IPv4 address could be verified. No result was saved.', 'webcare-pro-security'));
        }
        $ssl_info = self::check_ssl_certificate($domain);
        $dns_info = self::check_dns_records($domain);
        $dnsbl_info = self::check_dnsbl_status($domain, $ip, false);
        if (!self::allowed()) {
            return self::blocked();
        }
        $issues = [];
        if ($ssl_info['status'] === 'expired') {
            $issues[] = [
                'type'     => 'ssl_expired',
                'severity' => 'critical',
                'message'  => esc_html__('SSL Certificate has expired! Visitors will see browser security warning screens.', 'webcare-pro-security'),
            ];
        } elseif ($ssl_info['status'] === 'expiring_soon') {
            $issues[] = [
                'type'     => 'ssl_expiring',
                'severity' => 'warning',
                'message'  => sprintf(
                    /* translators: %d: days remaining */
                    esc_html__('SSL Certificate expires in %d days. Ensure automated renewal succeeds.', 'webcare-pro-security'),
                    $ssl_info['days_remaining']
                ),
            ];
        }

        if ($dnsbl_info['total_listed'] > 0) {
            $issues[] = [
                'type'     => 'dnsbl_listed',
                'severity' => 'critical',
                'message'  => sprintf(
                    /* translators: 1: number of listings, 2: comma-separated list names */
                    esc_html__('Review responses from %1$d blocklist services before taking action (%2$s).', 'webcare-pro-security'),
                    $dnsbl_info['total_listed'],
                    implode(', ', $dnsbl_info['listed_names'])
                ),
            ];
        }

        if (($dns_info['status'] ?? '') === 'checked' && !$dns_info['has_dmarc']) {
            $issues[] = [
                'type'     => 'missing_dmarc',
                'severity' => 'warning',
                'message'  => esc_html__('No DMARC record found for this domain. Attackers may spoof outbound emails from your domain.', 'webcare-pro-security'),
            ];
        }

        $complete = in_array($ssl_info['status'], ['healthy', 'expiring_soon', 'expired'], true)
            && ($dns_info['status'] ?? '') === 'checked' && $dnsbl_info['status'] === 'checked';
        $report = [
            'success' => true,
            'scanned_timestamp' => time(),
            'status' => $complete ? 'checked' : 'partial',
            'issues' => $issues,
            'ssl' => array_intersect_key($ssl_info, array_flip(['status', 'valid_to'])),
            'dns' => array_intersect_key($dns_info, array_flip(['status', 'has_spf', 'has_dmarc', 'has_mx'])),
            'dnsbl' => $dnsbl_info,
            'site' => wp_hash(home_url('/'), 'auth', 'sha256'),
        ];
        update_option(self::OPTION_REPORT, $report, false);
        if (get_option(self::OPTION_REPORT) !== $report) {
            return self::skip('unavailable', __('Could not verify the saved check. Refresh to see the previous result.', 'webcare-pro-security'));
        }
        if ($issues) {
            AuditLogger::log('domain_reputation_anomaly', sprintf('Domain diagnostics recorded %d observations.', count($issues)));
        }
        return self::saved_report();
    }

    private static function valid_name(string $domain): bool {
        return str_contains($domain, '.') && !filter_var($domain, FILTER_VALIDATE_IP)
            && filter_var($domain, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)
            && !preg_match('/\.(?:local|localhost|internal|test|invalid|example)$/Di', $domain);
    }

    /**
     * Inspect SSL/TLS certificate on port 443.
     *
     * @param string $domain
     * @return array
     */
    public static function check_ssl_certificate(string $domain): array {
        if (!self::allowed()) {
            return ['status' => 'blocked_privacy'];
        }
        if (!self::valid_name($domain)) {
            return ['status' => 'local_or_ip'];
        }
        $resolved_ip = gethostbyname($domain);
        if (!filter_var($resolved_ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_GLOBAL_RANGE)) {
            return ['status' => 'unreachable'];
        }
        $context = stream_context_create([
            'ssl' => [
                'capture_peer_cert' => true,
                'verify_peer'       => true,
                'verify_peer_name'  => true,
                'peer_name'         => $domain,
                'timeout'           => 6,
            ],
        ]);

        $errno = 0;
        $errstr = '';
        if (!self::allowed()) {
            return ['status' => 'blocked_privacy'];
        }
        $client = @stream_socket_client('ssl://' . $resolved_ip . ':443', $errno, $errstr, 5, STREAM_CLIENT_CONNECT, $context);

        if (!$client) {
            return ['status' => 'unreachable'];
        }
        $params = stream_context_get_params($client);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing network socket stream.
        fclose($client);

        $cert_resource = $params['options']['ssl']['peer_certificate'] ?? null;
        $cert = $cert_resource ? openssl_x509_parse($cert_resource) : false;
        if (!$cert || !isset($cert['validTo_time_t'])) {
            return ['status' => 'no_cert'];
        }
        $now = time();
        $valid_to = $cert['validTo_time_t'];
        $days_left = (int) ceil(($valid_to - $now) / DAY_IN_SECONDS);

        $status = 'healthy';
        if ($days_left <= 0) {
            $status = 'expired';
        } elseif ($days_left <= 21) {
            $status = 'expiring_soon';
        }

        return ['status' => $status, 'days_remaining' => $days_left, 'valid_to' => gmdate('Y-m-d H:i:s', $valid_to)];
    }

    /**
     * Inspect DNS records for SPF, DMARC, and MX.
     *
     * @param string $domain
     * @return array
     */
    public static function check_dns_records(string $domain): array {
        $missing = ['has_spf' => false, 'has_dmarc' => false, 'has_mx' => false];
        if (!self::allowed()) {
            return ['status' => 'blocked_privacy'] + $missing;
        }
        if (!self::valid_name($domain) || !function_exists('dns_get_record')) {
            return ['status' => 'unavailable'] + $missing;
        }
        $txt = @dns_get_record($domain, DNS_TXT);
        $dmarc = self::allowed() ? @dns_get_record('_dmarc.' . $domain, DNS_TXT) : false;
        $mx = self::allowed() ? @dns_get_record($domain, DNS_MX) : false;
        if (!is_array($txt) || !is_array($dmarc) || !is_array($mx)) {
            return ['status' => 'unavailable'] + $missing;
        }
        $has = static function (array $records, string $prefix): bool {
            foreach ($records as $record) {
                if (str_starts_with($record['txt'] ?? ($record['entries'][0] ?? ''), $prefix)) {
                    return true;
                }
            }
            return false;
        };
        return [
            'status' => 'checked', 'has_spf' => $has($txt, 'v=spf1'),
            'has_dmarc' => $has($dmarc, 'v=DMARC1'), 'has_mx' => !empty($mx),
        ];
    }

    /**
     * Check IP and Domain against prominent DNSBL blacklists.
     *
     * @param string $domain
     * @param string $ip
     * @param bool   $is_local
     * @return array
     */
    public static function check_dnsbl_status(string $domain, string $ip, bool $is_local): array {
        $empty = ['total_checked' => 0, 'total_listed' => 0, 'providers' => [], 'listed_names' => []];
        if (!self::allowed()) {
            return ['status' => 'blocked_privacy'] + $empty;
        }
        if ($is_local || !self::valid_name($domain) || !function_exists('dns_get_record')
            || !filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_GLOBAL_RANGE)) {
            return ['status' => 'unavailable'] + $empty;
        }

        $providers = [];
        $names = [];
        $checked = 0;
        $reversed = implode('.', array_reverse(explode('.', $ip)));
        foreach (self::IP_DNSBLS + self::DOMAIN_DNSBLS as $host => $name) {
            if (!self::allowed()) {
                return ['status' => 'blocked_privacy'] + $empty;
            }
            $subject = isset(self::IP_DNSBLS[$host]) ? $reversed : $domain;
            $answers = @dns_get_record($subject . '.' . $host, DNS_A);
            $state = 'unavailable';
            if ($answers === []) {
                $state = 'no_record';
            } elseif (is_array($answers)) {
                foreach ($answers as $answer) {
                    if (str_starts_with($answer['ip'] ?? '', '127.0.0.')) {
                        $state = 'response';
                        $names[] = $name;
                        break;
                    }
                }
            }
            if ($state !== 'unavailable') {
                ++$checked;
            }
            $providers[] = ['name' => $name, 'status' => $state];
        }
        return [
            'total_checked' => $checked, 'total_listed' => count($names), 'listed_names' => $names,
            'status' => $checked === count($providers) ? 'checked' : 'partial', 'providers' => $providers,
        ];
    }
}
