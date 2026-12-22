<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall;

use WebCareProScanner\System\SettingsManager;
use WebCareProScanner\System\AuditLogger;
use WebCareProScanner\Security\SecretVault;
use WebCareProScanner\Firewall\Core\ClientIpResolver;

if (!defined('ABSPATH')) {
    exit;
}

/** Builds signed data for the optional, independently provisioned host launcher. */
class MicroWafCompiler {

    const COMPILED_DIR_REL = 'webcare-waf';
    const COMPILED_FILE_NAME = 'micro-waf-policy.dat';
    const FAIL2BAN_LOG_REL = 'waf-logs/fail2ban.log';
    const FAIL2BAN_LOG_MAX_BYTES = 10485760;
    const OPTION_STATUS = 'webcareproscan_micro_waf_status';
    const CAF_COMPILED_FILE_NAME = 'webcare-caf-compiled-rules.json';
    const CAF_COMPILED_SIG_FILE_NAME = 'webcare-caf-compiled-rules.sig';
    const OPTION_CAF_HMAC = 'webcareproscan_caf_compiled_hmac';

    /** Always resolve the same site-specific path, including during read-only recovery. */
    public static function get_compiled_dir(): string {
        if (defined('WEBCARE_WAF_STORAGE_DIR') && is_string(WEBCARE_WAF_STORAGE_DIR) && WEBCARE_WAF_STORAGE_DIR !== '') {
            return wp_normalize_path(untrailingslashit(WEBCARE_WAF_STORAGE_DIR));
        }
        return self::get_recommended_storage_dir();
    }

    /**
     * Key the origin proof and session bindings independently of WordPress authentication.
     */
    public static function get_preload_auth_key(): string {
        $master_key = SecretVault::get_key();
        $preload_salt = function_exists('get_option') ? (string) get_option('webcareproscan_preload_auth_salt', '') : '';
        $ctx_label    = $preload_salt !== '' ? 'webcare_preload_auth_token_v3|' . $preload_salt : 'webcare_preload_auth_token_v3';
        return hash_hmac('sha256', $ctx_label, $master_key);
    }

    /** An explicit address can constrain recovery, never override the observed visitor. */
    public static function verified_visitor(?string $expected = null): string {
        $ip = ClientIpResolver::get_client_ip();
        if (!ClientIpResolver::is_client_identity_verified() || ClientIpResolver::is_trusted_proxy($ip)
            || !filter_var($ip, FILTER_VALIDATE_IP) || ($expected !== null && trim($expected) !== $ip)) {
            return '';
        }
        return $ip;
    }

    /**
     * Get dedicated CAF compilation HMAC key.
     */
    public static function get_caf_auth_key(): string {
        $master_key = SecretVault::get_key();
        return hash_hmac('sha256', 'webcare_caf_compiled_rules_v3', $master_key);
    }

    /**
     * Get the absolute path to the signed Micro-WAF policy.
     *
     * @return string
     */
    public static function get_compiled_file_path(): string {
        return trailingslashit(self::get_compiled_dir()) . self::COMPILED_FILE_NAME;
    }

    /**
     * Get the absolute path to the compiled CAF data rules.
     */
    public static function get_caf_compiled_file_path(): string {
        return trailingslashit(self::get_compiled_dir()) . self::CAF_COMPILED_FILE_NAME;
    }

    /**
     * Get the absolute path to the compiled CAF data rules cryptographic signature.
     */
    public static function get_caf_compiled_sig_path(): string {
        return trailingslashit(self::get_compiled_dir()) . self::CAF_COMPILED_SIG_FILE_NAME;
    }

    /**
     * Get the absolute path to the Fail2ban / CrowdSec log file.
     *
     * @return string
     */
    public static function get_fail2ban_log_path(): string {
        return wp_normalize_path(trailingslashit(self::get_compiled_dir()) . self::FAIL2BAN_LOG_REL);
    }

    public static function is_active_in_runtime(): bool {
        return defined('WEBCAREPRO_PRELOAD_WAF_ACTIVE') && WEBCAREPRO_PRELOAD_WAF_ACTIVE
            && !defined('WEBCAREPRO_PRELOAD_ERROR');
    }

    public static function has_policy(): bool {
        $path = self::get_compiled_file_path();
        return is_file($path) && !is_link($path);
    }

    /**
     * Resolve target filesystem UID/GID matching the active site / PHP-FPM execution owner.
     * Returns null when already running unprivileged (PHP-FPM / cPanel user already owns files)
     * or when no non-root owner can be safely determined.
     *
     * @param string $path Target file or directory path.
     * @return array{uid: int, gid: int}|null
     */
    public static function resolve_runtime_file_owner(string $path = ''): ?array {
        if (DIRECTORY_SEPARATOR === '\\') {
            return null;
        }
        // Unprivileged PHP-FPM / per-pool workers already own newly created files
        if (function_exists('posix_geteuid') && posix_geteuid() !== 0) {
            return null;
        }

        if (defined('WEBCARE_WAF_FILE_OWNER') && is_string(WEBCARE_WAF_FILE_OWNER) && WEBCARE_WAF_FILE_OWNER !== '' && function_exists('posix_getpwnam')) {
            $explicit = @posix_getpwnam(WEBCARE_WAF_FILE_OWNER);
            if (is_array($explicit) && isset($explicit['uid'], $explicit['gid']) && (int) $explicit['uid'] > 0) {
                return ['uid' => (int) $explicit['uid'], 'gid' => (int) $explicit['gid']];
            }
        }

        $candidates = array_filter([
            $path !== '' ? dirname($path) : '',
            defined('WP_CONTENT_DIR') ? WP_CONTENT_DIR : '',
            defined('ABSPATH') ? rtrim(ABSPATH, '/\\') . '/wp-config.php' : '',
            defined('ABSPATH') ? rtrim(ABSPATH, '/\\') . '/index.php' : '',
            defined('ABSPATH') ? rtrim(ABSPATH, '/\\') : '',
        ]);

        foreach ($candidates as $ref) {
            if (!file_exists($ref)) {
                continue;
            }
            $uid = @fileowner($ref);
            $gid = @filegroup($ref);
            if (is_int($uid) && $uid > 0 && is_int($gid) && $gid >= 0) {
                return ['uid' => $uid, 'gid' => $gid];
            }
        }

        if (function_exists('posix_getpwnam')) {
            foreach (['www-data', 'nginx', 'apache', 'httpd', 'nobody'] as $fallback_user) {
                $info = @posix_getpwnam($fallback_user);
                if (is_array($info) && isset($info['uid'], $info['gid']) && (int) $info['uid'] > 0) {
                    return ['uid' => (int) $info['uid'], 'gid' => (int) $info['gid']];
                }
            }
        }

        return null;
    }

    /**
     * Align directory/file ownership to the site's PHP execution owner only when running as root.
     */
    public static function align_web_ownership(string $path): void {
        if (!file_exists($path)) {
            return;
        }
        $owner = self::resolve_runtime_file_owner($path);
        if ($owner === null) {
            return;
        }
        // phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chown, WordPress.WP.AlternativeFunctions.file_system_operations_chgrp
        @chown($path, $owner['uid']);
        @chgrp($path, $owner['gid']);
        // phpcs:enable
    }

    public static function is_directive_installed(): bool {
        if (!self::is_active_in_runtime() || !defined('WEBCAREPRO_PRELOAD_POLICY_DIGEST') || !self::has_policy()) {
            return false;
        }
        $status = get_option(self::OPTION_STATUS, []);
        return hash_equals((string) ($status['policy_digest'] ?? ''), WEBCAREPRO_PRELOAD_POLICY_DIGEST)
            && !get_option('webcareproscan_preload_stale', false);
    }

    public static function compile_script(): bool {
        return self::refresh_if_installed();
    }

    public static function refresh_if_installed(): bool {
        return !self::has_policy() || !empty(self::compile()['success']);
    }

    public static function compile(): array {
        if (function_exists('is_multisite') && is_multisite()) {
            return ['success' => false, 'message' => __('Preload policies require a single site.', 'webcare-pro-security')];
        }
        $res = self::compile_internal();
        if (empty($res['success']) && self::has_policy()) {
            NextGen\RuntimeSqlRaspEngine::update_internal_option('webcareproscan_preload_stale', [
                'time'   => time(),
                'reason' => (string) ($res['message'] ?? __('Preload Micro-WAF recompilation failed.', 'webcare-pro-security')),
            ], false);
        }
        return $res;
    }

    private static function compile_internal(): array {
        $dir = self::get_compiled_dir();
        $uploads = wp_upload_dir(null, false);
        if (!empty($uploads['error']) || empty($uploads['basedir'])
            || \WebCareProScanner\Filesystem\PathValidator::is_inside_root($dir, (string) $uploads['basedir'])
        ) {
            return ['success' => false, 'message' => __('Verify a private preload location outside uploads first.', 'webcare-pro-security')];
        }
        if (!self::is_storage_outside_docroot($dir)) {
            return [
                'success' => false,
                'code'    => 'storage_inside_docroot',
                'message' => sprintf(
                    /* translators: 1: current resolved storage directory path, 2: recommended private storage directory path */
                    __('Micro-WAF compilation refused: storage directory (%1$s) resolves inside the public web root. Define WEBCARE_WAF_STORAGE_DIR outside your document root (e.g. %2$s) before compiling.', 'webcare-pro-security'),
                    $dir,
                    self::get_recommended_storage_dir()
                ),
            ];
        }

        if (is_dir($dir) && !wp_is_writable($dir)) {
            return ['success' => false, 'message' => __('The policy folder is read-only. Ask your host to allow private storage.', 'webcare-pro-security')];
        }
        if (!is_dir($dir) && !wp_mkdir_p($dir)) {
            return ['success' => false, 'message' => __('Could not create a private policy folder.', 'webcare-pro-security')];
        }
        $resolved_dir = @realpath($dir) ?: $dir;
        if ($resolved_dir !== $dir || !self::is_storage_outside_docroot($resolved_dir)) {
            return [
                'success' => false,
                'code'    => 'storage_inside_docroot',
                'message' => sprintf(
                    /* translators: %s: resolved storage directory path */
                    __('Micro-WAF compilation refused: resolved path (%s) points inside the public web root.', 'webcare-pro-security'),
                    $resolved_dir
                ),
            ];
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($dir, 0750);
        self::align_web_ownership($dir);

        clearstatcache(true, $dir);
        if (!is_dir($dir) || !wp_is_writable($dir) || (fileperms($dir) & 0027) !== 0) {
            return [
                'success' => false,
                'message' => sprintf(
                    /* translators: %s: storage directory path */
                    __('Micro-WAF storage directory (%s) is not writable by PHP.', 'webcare-pro-security'),
                    $dir
                ),
            ];
        }

        $compiled_file = self::get_compiled_file_path();
        $fail2ban_log = self::get_fail2ban_log_path();
        $fail2ban_dir = dirname($fail2ban_log);
        if ((!is_dir($fail2ban_dir) && !wp_mkdir_p($fail2ban_dir)) || realpath($fail2ban_dir) !== $fail2ban_dir
            || is_link($fail2ban_log) || is_link($compiled_file) || !self::can_replace_policy($compiled_file)) {
            return ['success' => false, 'message' => __('Cannot verify the existing policy or log location. Ask your host to check the private folder.', 'webcare-pro-security')];
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($fail2ban_dir, 0750);
        self::align_web_ownership($fail2ban_dir);

        // 1. Gather active IP blocklists (exclude temporary operational bans so runtime CommerceSessionGuard & temp-allow work accurately)
        $blocked_ips = [];
        $settings = SettingsManager::get_settings();
        $raw_blocked_text = !empty($settings['waf_blocked_ips']) ? (string) $settings['waf_blocked_ips'] : '';
        if (!empty($raw_blocked_text)) {
            $lines = explode("\n", $raw_blocked_text);
            foreach ($lines as $line) {
                $clean_line = trim((string) preg_replace('/\s+#.*$/', '', trim($line)));
                if ($clean_line === '' || str_starts_with($clean_line, '#')) {
                    continue;
                }
                $is_valid_ip_or_cidr = (bool) filter_var($clean_line, FILTER_VALIDATE_IP);
                if (!$is_valid_ip_or_cidr && str_contains($clean_line, '/')) {
                    [$b_sub, $b_mask] = explode('/', $clean_line, 2);
                    $is_valid_ip_or_cidr = (bool) filter_var($b_sub, FILTER_VALIDATE_IP) && ctype_digit($b_mask);
                }
                if (!$is_valid_ip_or_cidr) {
                    continue;
                }
                $ip = $clean_line;
                $meta = class_exists(FirewallEngine::class) ? FirewallEngine::get_ip_block_meta($ip) : null;
                $include_in_preload = true;
                if (is_array($meta)) {
                    $source = (string) ($meta['source'] ?? '');
                    $include_in_preload = ($source === 'manual_admin' && empty($meta['expires_at']));
                }
                if ($include_in_preload) {
                    $blocked_ips[] = $ip;
                }
            }
        }

        // Add curated botnet seed CIDRs from ThreatIntelService if enabled
        if (!empty($settings['waf_block_threat_intel_ips']) && class_exists('\\WebCareProScanner\\Firewall\\ThreatIntelService')) {
            $seed_ips = array_keys(\WebCareProScanner\Firewall\ThreatIntelService::get_seed_blacklisted_ips());
            $blocked_ips = array_unique(array_merge($blocked_ips, $seed_ips));
        }

        // 2. High-confidence zero-false-positive attack signatures for early drop
        $compiled_signatures = [
            'SQLI-CORE' => [
                'pattern' => '/(?:(?:^|[^a-z_]|[\d.eE])union\s+(?:all\s+)?select\b|\bselect\b.{1,40}\bfrom\b.{1,40}\b[a-z0-9_]+_users\b|' . \WebCareProScanner\Firewall\Core\IngressSignaturePatterns::SQL_DELAY . '|\binformation_schema\b|;\s*(?:(?:drop|alter|truncate)\s+(?:table|database|procedure|function|trigger|view)|delete\s+from|insert\s+into|update\s+[a-z0-9_]+\s+set)\b)/i',
                'desc'    => 'High-Confidence SQL Injection Probe',
            ],
            'RCE-EXEC' => [
                'pattern' => '/(?:\b(?:passthru|shell_exec|exec|proc_open|popen)\s*\(|' . \WebCareProScanner\Firewall\Core\IngressSignaturePatterns::PHP_SYSTEM . '|(?:eval|assert)\s*\(\s*(?:\$|_GET|_POST|_COOKIE|_REQUEST))/i',
                'desc'    => 'Remote Code Execution / Webshell Ingress',
            ],
            'LFI-PATH' => [
                'pattern' => '~(?:\.\.[\\\/]){2,}|(?:\/etc\/(?:passwd|shadow|hosts)|\bwindows[\\\/]win\.ini\b|php:\/\/(?:filter|input)|phar:\/\/|compress\.(?:zlib|bzip2):\/\/)~i',
                'desc'    => 'Path Traversal / Local File Inclusion Probe',
            ],
            'RECON-DOT' => [
                'pattern' => '/(?:\/\.env(?:\.local|\.prod|\.bak)?|\/\.git(?:\/|$)|\/wp-config\.php\.(?:bak|old|swp|save))/i',
                'desc'    => 'Sensitive File & Repository Reconnaissance',
            ],
        ];

        // 3. Provision Ed25519 asymmetric bypass keypair (private signing key NEVER compiled into preload)
        $bypass_kp        = self::get_or_create_bypass_keypair(false);
        $bypass_kid       = is_array($bypass_kp) ? (string) $bypass_kp['kid'] : '';
        $bypass_pk_hex    = is_array($bypass_kp) ? (string) $bypass_kp['pk_hex'] : '';
        $site_host_raw    = function_exists('home_url') ? (string) wp_parse_url((string) home_url(), PHP_URL_HOST) : '';
        $bypass_site_host = strtolower(trim($site_host_raw));

        // 4. Compile CAF (Context-Adaptive Firewall) Phase 1 Rules
        if (!self::compile_caf_data_artifact()) {
            return ['success' => false, 'message' => __('Could not save the authenticated firewall rules.', 'webcare-pro-security')];
        }

        $trusted_proxies = [];
        if (class_exists('\\WebCareProScanner\\Firewall\\FirewallEngine') && method_exists('\\WebCareProScanner\\Firewall\\FirewallEngine', 'get_configured_trusted_proxies')) {
            foreach (FirewallEngine::get_configured_trusted_proxies() as $proxy_entry) {
                $proxy_entry = trim((string) $proxy_entry);
                if ($proxy_entry === '') {
                    continue;
                }
                if (filter_var($proxy_entry, FILTER_VALIDATE_IP)) {
                    $trusted_proxies[] = $proxy_entry;
                } elseif (str_contains($proxy_entry, '/')) {
                    list($p_sub, $p_mask) = explode('/', $proxy_entry, 2);
                    if (filter_var($p_sub, FILTER_VALIDATE_IP) && ctype_digit((string) $p_mask)) {
                        $trusted_proxies[] = $proxy_entry;
                    }
                }
            }
        }

        $learning_until = !empty($settings['waf_enabled']) && ($settings['waf_mode'] ?? '') === 'learning'
            ? (int) ($settings['waf_learning_until'] ?? 0) : 0;
        $waf_preload_enforced = !empty($settings['waf_enabled']) && (($settings['waf_mode'] ?? 'enabled') === 'enabled');
        $wl_require_admin     = isset($settings['waf_whitelist_require_admin']) ? !empty($settings['waf_whitelist_require_admin']) : true;

        $whitelisted_ips = [];
        $raw_wl_ips = !empty($settings['waf_whitelisted_ips']) ? (string) $settings['waf_whitelisted_ips'] : '';
        if ($raw_wl_ips !== '') {
            $allow_meta = FirewallEngine::get_all_whitelist_meta();
            foreach (explode("\n", str_replace("\r", '', $raw_wl_ips)) as $wl_line) {
                $wl_ip = trim((string) preg_replace('/\s+#.*$/', '', trim($wl_line)));
                if ($wl_ip === '' || str_starts_with($wl_ip, '#')) {
                    continue;
                }
                $is_valid_wl = (bool) filter_var($wl_ip, FILTER_VALIDATE_IP);
                if (!$is_valid_wl && str_contains($wl_ip, '/')) {
                    [$w_sub, $w_mask] = explode('/', $wl_ip, 2);
                    $is_valid_wl = (bool) filter_var($w_sub, FILTER_VALIDATE_IP) && ctype_digit($w_mask);
                }
                if ($is_valid_wl) {
                    // Leave expiring and scoped decisions to WordPress, where the rule is known.
                    $key = ClientIpResolver::canonical_address($wl_ip) ?: $wl_ip;
                    $entry = $allow_meta[$key] ?? [];
                    if (($entry['scope'] ?? 'global') === 'global' && empty($entry['expires_at']) && empty($entry['endpoint'])) {
                        $whitelisted_ips[] = $key;
                    }
                }
            }
        }

        $whitelisted_urls = [];
        $raw_wl_urls = !empty($settings['waf_whitelisted_urls']) ? (string) $settings['waf_whitelisted_urls'] : '';
        if ($raw_wl_urls !== '') {
            foreach (explode("\n", str_replace("\r", '', $raw_wl_urls)) as $u_line) {
                $u_clean = trim((string) preg_replace('/\s+#.*$/', '', trim($u_line)));
                if ($u_clean !== '' && !str_starts_with($u_clean, '#')) {
                    $u_path = (string) wp_parse_url($u_clean, PHP_URL_PATH);
                    $whitelisted_urls[] = strtolower($u_path !== '' ? $u_path : $u_clean);
                }
            }
        }

        $auth_salt = self::get_preload_auth_key();
        $cf_trust_mode = (string) ($settings['waf_cloudflare_proxy_trust_mode'] ?? 'disabled');
        $cf_origin_secret = (string) ($settings['waf_cloudflare_origin_secret'] ?? '');
        $cf_secret_hmac = $cf_origin_secret !== '' ? hash_hmac('sha256', $cf_origin_secret, $auth_salt) : '';

        $policy = [
            'fail2ban_log' => $fail2ban_log,
            'rings_dir' => \WebCareProScanner\Vault\VaultLocator::getRingsDir(),
            'blocked_ips' => array_values($blocked_ips),
            'whitelisted_ips' => array_values(array_unique($whitelisted_ips)),
            'whitelisted_urls' => array_values(array_unique($whitelisted_urls)),
            'wl_require_admin' => $wl_require_admin,
            'enforced' => $waf_preload_enforced,
            'learning_until' => $learning_until,
            'cf_mtls_sha256' => ClientIpTrust::certificatePin(),
            'proxy_header' => $settings['trusted_proxy_header'] ?? 'disabled',
            'cf_trust_mode' => $cf_trust_mode,
            'cf_secret_hmac' => $cf_secret_hmac,
            'trusted_proxies' => array_values(array_unique($trusted_proxies)),
            'cf_cidrs' => ClientIpTrust::getCloudflareCidrs(),
            'signatures' => $compiled_signatures,
            'auth_key' => $auth_salt,
            'session_cookie' => defined('LOGGED_IN_COOKIE') ? LOGGED_IN_COOKIE : '',
            'grant_public_key' => PreloadAdminGrants::public_key(),
            'bypass_kid' => $bypass_kid,
            'bypass_pk' => $bypass_pk_hex,
            'bypass_host' => $bypass_site_host,
            'nonce_dir' => $dir . '/.bypass-nonces',
            'commit_dir' => $dir . '/.bypass-commits',
            'safe_mode' => Core\WafVaultManager::get_safe_mode_marker_path(),
            'allow_path' => Core\WafVaultManager::get_preload_allow_path(),
            'modular' => CustomRules\ModularFirewallSynthesizer::get_compiled_preload_rules(),
            'caf_data' => self::get_caf_compiled_file_path(),
            'caf_sig' => self::get_caf_compiled_sig_path(),
            'caf_key' => self::get_caf_auth_key(),
            'block_uploads' => !array_key_exists('waf_block_malicious_uploads', $settings) || !empty($settings['waf_block_malicious_uploads']),
            'non_raster' => '~' . Core\IngressSignaturePatterns::SVG_NON_RASTER_DATA . '~i',
        ];
        $receipt = PreloadPolicy::publish($policy);
        if (!$receipt) {
            return ['success' => false, 'message' => __('Could not publish the signed policy. Check private storage, permissions and policy size.', 'webcare-pro-security')];
        }
        NextGen\RuntimeSqlRaspEngine::delete_internal_option('webcareproscan_preload_stale');
        $status_data = $receipt + [
            'compiled_at'       => time(),
            'compiled_at_gmt'   => gmdate('Y-m-d H:i:s'),
            'file_path'         => $compiled_file,
            'file_size'         => filesize($compiled_file),
            'blocked_ips_count' => count($blocked_ips),
            'signatures_count'  => count($compiled_signatures),
            'fail2ban_log'      => $fail2ban_log,
        ];
        NextGen\RuntimeSqlRaspEngine::update_internal_option(self::OPTION_STATUS, $status_data, false);

        return [
            'success'     => true,
            'message'     => __('Signed policy saved. Check the next request to confirm that your host loaded it.', 'webcare-pro-security'),
            'status_data' => $status_data,
            'status'      => self::get_status(),
        ];
    }

    /** Only remove the private data file. The host retains its launcher and any previous chain. */
    private static function can_replace_policy(string $path): bool {
        if (is_link($path)) {
            return false;
        }
        if (!file_exists($path)) {
            return true;
        }
        $stat = @stat($path);
        if (!$stat || !is_file($path) || $stat['nlink'] !== 1 || $stat['size'] > 1048576 || !is_readable($path)) {
            return false;
        }
        $status = get_option(self::OPTION_STATUS, []);
        return (($status['file_path'] ?? '') === $path && !empty($status['artifact_digest'])
            && hash_equals((string) $status['artifact_digest'], (string) hash_file('sha256', $path)))
            || PreloadPolicy::owns($path);
    }

    public static function uninstall_preload(): array {
        $path = self::get_compiled_file_path();
        if ((file_exists($path) && (realpath($path) !== $path || !self::is_storage_outside_docroot(dirname($path)))) || !self::can_replace_policy($path)) {
            return ['success' => false, 'message' => __('Cannot verify the policy path. Ask your host to disable the launcher.', 'webcare-pro-security')];
        }
        if (is_file($path)) {
            PreloadAdminGrants::discard();
            wp_delete_file($path);
            clearstatcache(true, $path);
        }
        if (file_exists($path)) {
            return ['success' => false, 'message' => __('The policy is still present. Ask your host to remove it before deactivation.', 'webcare-pro-security')];
        }
        delete_option(self::OPTION_STATUS);
        delete_option('webcareproscan_preload_stale');
        return ['success' => true, 'message' => __('Policy removed. The host launcher will pass requests through.', 'webcare-pro-security')];
    }

    /**
     * Get overall Micro-WAF status telemetry.
     *
     * @return array
     */
    public static function get_status(): array {
        $compiled_file = self::get_compiled_file_path();
        $is_compiled = self::has_policy() && self::can_replace_policy($compiled_file);
        $saved_status = get_option(self::OPTION_STATUS, []);
        $is_active = $is_compiled && self::is_directive_installed();
        $target_info = ['target' => 'host', 'server_type' => 'host'];
        if ($is_active && is_array($saved_status) && empty($saved_status['runtime_observed']) && function_exists('update_option')) {
            $saved_status['runtime_observed'] = true;
            if (class_exists('\\WebCareProScanner\\Firewall\\NextGen\\RuntimeSqlRaspEngine')) {
                \WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::update_internal_option(self::OPTION_STATUS, $saved_status, false);
            } else {
                update_option(self::OPTION_STATUS, $saved_status, false);
            }
        }
        $bypass_token       = (string) get_option('webcareproscan_micro_waf_bypass_token', '');
        $is_outside_docroot = self::is_storage_outside_docroot();
        $recommended_dir    = self::get_recommended_storage_dir();
        $fail2ban_log_path = self::get_fail2ban_log_path();

        $recent_drops = [];
        $log_exists   = is_file($fail2ban_log_path) && realpath($fail2ban_log_path) === $fail2ban_log_path;
        $log_size     = ($log_exists && is_readable($fail2ban_log_path)) ? ((int) @filesize($fail2ban_log_path)) : 0;
        if ($log_exists && is_readable($fail2ban_log_path)) {
            $tail_lines   = \WebCareProScanner\Core\StreamIoHelper::read_last_lines($fail2ban_log_path, 15, 65536);
            $recent_drops = array_reverse($tail_lines);
        }

        $file_size = ($is_compiled && is_readable($compiled_file)) ? ((int) @filesize($compiled_file)) : 0;
        $compiled_mtime = ($is_compiled && is_readable($compiled_file)) ? @filemtime($compiled_file) : false;
        $compiled_time = !empty($saved_status['compiled_at'])
            ? ((int) $saved_status['compiled_at'] * 1000)
            : ($compiled_mtime ? ((int) $compiled_mtime * 1000) : null);

        $total_ips = !empty($saved_status['blocked_ips_count']) ? (int) $saved_status['blocked_ips_count'] : 0;
        $total_patterns = (int) ($saved_status['signatures_count'] ?? 0);

        return [
            // Canonical keys expected by ServerSecurityTab.tsx
            'installed'              => $is_active,
            'is_installed'           => $is_active,
            'compiled_exists' => $is_compiled,
            'method' => 'host',
            'public_key' => $is_compiled ? (string) ($saved_status['public_key'] ?? '') : '',
            'compiled_size'       => $file_size,
            'compiled_time'       => $compiled_time,
            'stats'               => [
                'total_ips'      => $total_ips,
                'total_patterns' => $total_patterns,
            ],
            'fail2ban_log'        => [
                'exists'       => $log_exists,
                'size'         => $log_size,
                'path'         => $fail2ban_log_path,
                'recent_drops' => count($recent_drops),
                'recent_lines' => $recent_drops,
            ],

            // Legacy keys for backward compatibility with SetupWizard
            'is_compiled'         => $is_compiled,
            'is_active'           => $is_active,
            'is_paused'           => PreloadPolicy::is_paused() || is_file(self::get_compiled_dir() . '/.killswitch'),
            'auto_prepend_ini'    => (string) ini_get('auto_prepend_file'),
            'compiled_file'       => $compiled_file,
            'file_size_bytes'     => $file_size,
            'target_info'         => $target_info,
            'saved_status'        => $saved_status,
            'bypass_configured'               => $bypass_token !== '',
            'storage_outside_docroot'         => $is_outside_docroot,
            'recommended_storage_dir'         => $recommended_dir,
            'above_docroot_wp_config_snippet' => self::get_above_docroot_wp_config_snippet(),
            'preload_stale'                   => (bool) get_option('webcareproscan_preload_stale', false),
            'fail2ban_log_path'   => $fail2ban_log_path,
            'recent_drops'        => $recent_drops,
            'recent_drop_count'   => count($recent_drops),
        ];
    }

    /**
     * Write authenticated, data-only JSON for the optional preload.
     */
    public static function compile_caf_data_artifact(): bool {
        $caf_file = self::get_caf_compiled_file_path();
        $sig_file = self::get_caf_compiled_sig_path();

        if (!self::is_storage_outside_docroot(dirname($caf_file)) || realpath(dirname($caf_file)) !== dirname($caf_file)
            || is_link($caf_file) || is_link($sig_file)) {
            return false;
        }
        $snapshot = null;
        $active_profile = 'balanced';
        $lock_dormant = true;
        $conflict_exemptions = [];
        $scoped_patches = [];

        if (class_exists('\\WebCareProScanner\\Firewall\\CAF\\AdaptiveFirewallAdvisor')) {
            $advisor = new \WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor();
            $snapshot = $advisor->get_stack_snapshot();
            $matrix   = $advisor->get_recommendations_matrix($snapshot);

            $active_profile      = (string) ($matrix['current_profile'] ?? 'balanced');
            $lock_dormant        = !empty($matrix['lock_dormant_surface']);
            $conflict_exemptions = (array) ($matrix['conflict_exemptions'] ?? []);
            $scoped_patches      = array_column((array) ($matrix['must_enable_patches'] ?? []), 'id');
        }

        $inactive_plugin_slugs = $snapshot ? array_keys($snapshot->inactive_plugins) : [];
        $inactive_theme_slugs  = $snapshot ? array_keys($snapshot->inactive_themes) : [];
        $exempt_ns             = !empty($conflict_exemptions['rest_exempt_namespaces']) && is_array($conflict_exemptions['rest_exempt_namespaces'])
            ? $conflict_exemptions['rest_exempt_namespaces']
            : [];
        $base_ns               = $snapshot && !empty($snapshot->rest_namespaces) ? $snapshot->rest_namespaces : ['wp/v2', 'oembed/1.0'];
        $active_rest_namespaces= array_values(array_unique(array_merge(
            $base_ns,
            $exempt_ns,
            ['webcare-pro-security/v1', 'wp/v2', 'oembed/1.0']
        )));
        $snapshot_hash         = $snapshot ? $snapshot->snapshot_hash : '';

        // Extract registered nopriv AJAX actions from $wp_filter if available
        global $wp_filter;
        $allowed_nopriv_actions = [];
        if (!empty($wp_filter) && is_array($wp_filter)) {
            foreach (array_keys($wp_filter) as $hook_name) {
                if (is_string($hook_name) && str_starts_with($hook_name, 'wp_ajax_nopriv_')) {
                    $allowed_nopriv_actions[] = substr($hook_name, 15);
                }
            }
        }

        // Merge standard Core guest AJAX safe-passes + ecosystem-specific guest actions (CAF 2.0)
        $default_guest_ajax = ['heartbeat', 'webcare_flush_cf_ban_queue', 'webcare_scan_bg_tick', 'webcare_ast_bg_tick'];
        $has_woo = false;
        if ($snapshot && is_array($snapshot->detected_ecosystems)) {
            $has_woo = in_array('woocommerce', $snapshot->detected_ecosystems, true);
        } elseif (class_exists('\\WebCareProScanner\\Firewall\\CAF\\AdaptiveFirewallAdvisor')) {
            $has_woo = \WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor::has_ecosystem('woocommerce');
        }

        if ($has_woo) {
            $default_guest_ajax = array_merge($default_guest_ajax, [
                'woocommerce_get_refreshed_fragments',
                'woocommerce_apply_coupon',
                'woocommerce_remove_coupon',
                'woocommerce_update_shipping_method',
                'woocommerce_get_cart_totals',
                'woocommerce_update_order_review',
                'woocommerce_add_to_cart',
                'woocommerce_remove_from_cart',
                'woocommerce_checkout',
                'woocommerce_get_variation',
                'woocommerce_get_customer_location',
            ]);
        }
        if (!empty($conflict_exemptions['woocommerce_ajax_actions']) && is_array($conflict_exemptions['woocommerce_ajax_actions'])) {
            $default_guest_ajax = array_merge($default_guest_ajax, $conflict_exemptions['woocommerce_ajax_actions']);
        }
        if (!empty($conflict_exemptions['community_forum_ajax_actions']) && is_array($conflict_exemptions['community_forum_ajax_actions'])) {
            $default_guest_ajax = array_merge($default_guest_ajax, $conflict_exemptions['community_forum_ajax_actions']);
        }
        $allowed_nopriv_actions = array_values(array_unique(array_merge($allowed_nopriv_actions, $default_guest_ajax)));

        $artifact_data = [
            'version'                => defined('WEBCAREPROSCAN_VERSION') ? WEBCAREPROSCAN_VERSION : '0.0.1',
            'generated_at'           => time(),
            'snapshot_hash'          => $snapshot_hash,
            'active_profile'         => $active_profile,
            'lock_dormant_surface'   => $lock_dormant,
            'inactive_plugin_slugs'  => $inactive_plugin_slugs,
            'inactive_theme_slugs'   => $inactive_theme_slugs,
            'active_rest_namespaces' => $active_rest_namespaces,
            'allowed_nopriv_actions' => $allowed_nopriv_actions,
            'conflict_exemptions'    => $conflict_exemptions,
            'scoped_virtual_patches' => $scoped_patches,
        ];

        $json = wp_json_encode($artifact_data, 0, 64);
        if (!is_string($json) || strlen($json) > 1048576) {
            return false;
        }

        $temp_file = $caf_file . '.tmp.' . bin2hex(random_bytes(8));
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
        if (@file_put_contents($temp_file, $json, LOCK_EX) !== strlen($json)) {
            wp_delete_file($temp_file);
            return false;
        }

        // phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod, WordPress.WP.AlternativeFunctions.rename_rename, WordPress.WP.AlternativeFunctions.unlink_unlink
        if (!@chmod($temp_file, 0600) || !@rename($temp_file, $caf_file)) {
            if (function_exists('wp_delete_file')) {
                wp_delete_file($temp_file);
            } else {
                @unlink($temp_file);
            }
            return false;
        }
        // phpcs:enable

        // When running as root CLI, align ownership to the detected PHP-FPM execution owner
        self::align_web_ownership($caf_file);

        // A detached MAC authenticates the JSON bytes without loading any executable artifact.
        $hmac = hash_hmac('sha256', $json, self::get_caf_auth_key());
        $sig_temp = $sig_file . '.tmp.' . bin2hex(random_bytes(8));
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Private same-directory staging.
        if (@file_put_contents($sig_temp, $hmac, LOCK_EX) !== strlen($hmac)
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Restrict to the site account before publishing.
            || !@chmod($sig_temp, 0600)
            // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomically replace the detached MAC.
            || !@rename($sig_temp, $sig_file)
        ) {
            wp_delete_file($sig_temp);
            return false;
        }
        self::align_web_ownership($sig_file);
        if (class_exists('\\WebCareProScanner\\Firewall\\NextGen\\RuntimeSqlRaspEngine')) {
            \WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::update_internal_option(self::OPTION_CAF_HMAC, $hmac, false);
        } else {
            update_option(self::OPTION_CAF_HMAC, $hmac, false);
        }

        return true;
    }

    /**
     * Determine whether the compiled Micro-WAF storage directory resides outside public ABSPATH docroot.
     */
    public static function is_storage_outside_docroot(?string $dir = null): bool {
        $target_dir = ($dir !== null && $dir !== '') ? $dir : self::get_compiled_dir();
        $real_dir   = @realpath($target_dir) ?: $target_dir;
        $norm_dir   = rtrim(str_replace('\\', '/', $real_dir), '/');
        if ($norm_dir === '' || !str_starts_with($norm_dir, '/') || str_contains($norm_dir . '/', '/../')) {
            return false;
        }

        // Verify strictly outside BOTH ABSPATH and actual server DOCUMENT_ROOT
        $roots = [];
        if (defined('ABSPATH')) {
            $real_abspath = @realpath((string) ABSPATH) ?: (string) ABSPATH;
            $roots[] = rtrim(str_replace('\\', '/', $real_abspath), '/');
        }
        if (!empty($_SERVER['DOCUMENT_ROOT']) && is_string($_SERVER['DOCUMENT_ROOT'])) {
            $raw_docroot = sanitize_text_field(wp_unslash($_SERVER['DOCUMENT_ROOT']));
            $real_docroot = @realpath($raw_docroot) ?: $raw_docroot;
            if ($real_docroot !== '') {
                $roots[] = rtrim(str_replace('\\', '/', $real_docroot), '/');
            }
        }
        if (empty($roots)) {
            return false;
        }

        foreach (array_unique($roots) as $root) {
            if ($root === '' || $norm_dir === $root || str_starts_with($norm_dir . '/', $root . '/') || str_starts_with($root . '/', $norm_dir . '/')) {
                return false;
            }
        }
        return true;
    }

    /**
     * Load or mint an emergency preload bypass identity without ever storing a signing secret in compiled files.
     *
     * Uses Ed25519 asymmetric keys (libsodium) when available (`kid:pk_hex`), or falls back to
     * SHA-256 per-token preimage commitments (`kid:commit`) with DB-only HMAC key when libsodium is absent.
     *
     * @param bool $force_rotate When true, generates a fresh identity and invalidates all prior tokens/commits.
     * @return array{mode:string,kid:string,pk_hex:string,sk_hex:string}
     */
    public static function get_or_create_bypass_keypair(bool $force_rotate = false): array {
        $has_sodium = function_exists('sodium_crypto_sign_keypair')
            && function_exists('sodium_crypto_sign_secretkey')
            && function_exists('sodium_crypto_sign_publickey')
            && function_exists('sodium_crypto_sign_detached')
            && function_exists('sodium_crypto_sign_verify_detached');

        if ($force_rotate) {
            $commit_dir = wp_normalize_path(self::get_compiled_dir() . '/.bypass-commits');
            if (is_dir($commit_dir)) {
                foreach ((glob($commit_dir . '/*.commit*') ?: []) as $cfile) {
                    if (function_exists('wp_delete_file')) {
                        wp_delete_file($cfile);
                    } else {
                        // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
                        @unlink($cfile);
                    }
                }
            }
        }

        if (!$force_rotate && function_exists('get_option')) {
            $pub_raw = (string) get_option('webcareproscan_micro_waf_bypass_token', '');
            $sk_raw  = (string) get_option('webcareproscan_micro_waf_bypass_sk', '');

            if ($pub_raw !== '' && str_contains($pub_raw, ':') && $sk_raw !== '') {
                [$kid, $pub_val] = explode(':', $pub_raw, 2);
                $sk_plain = class_exists(SecretVault::class) && method_exists(SecretVault::class, 'decrypt')
                    ? (string) SecretVault::decrypt($sk_raw)
                    : $sk_raw;
                if ($has_sodium && preg_match('/^[a-f0-9]{16}$/', $kid) && preg_match('/^[a-f0-9]{64}$/', $pub_val) && preg_match('/^[a-f0-9]{128}$/', $sk_plain)) {
                    return [
                        'mode'   => 'ed25519',
                        'kid'    => $kid,
                        'pk_hex' => $pub_val,
                        'sk_hex' => $sk_plain,
                    ];
                }
                if (!$has_sodium && preg_match('/^[a-f0-9]{16}$/', $kid) && $pub_val === 'commit' && preg_match('/^[a-f0-9]{64}$/', $sk_plain)) {
                    return [
                        'mode'   => 'sha256_commit',
                        'kid'    => $kid,
                        'pk_hex' => '',
                        'sk_hex' => $sk_plain,
                    ];
                }
            }
        }

        $kid = bin2hex(random_bytes(8));
        if ($has_sodium) {
            $kp     = sodium_crypto_sign_keypair();
            $pk_hex = bin2hex(sodium_crypto_sign_publickey($kp));
            $sk_hex = bin2hex(sodium_crypto_sign_secretkey($kp));
            $mode   = 'ed25519';
            $pub_opt = $kid . ':' . $pk_hex;
        } else {
            $pk_hex = '';
            $sk_hex = bin2hex(random_bytes(32));
            $mode   = 'sha256_commit';
            $pub_opt = $kid . ':commit';
        }

        if (function_exists('update_option')) {
            $sk_stored = class_exists(SecretVault::class) && method_exists(SecretVault::class, 'encrypt')
                ? (string) SecretVault::encrypt($sk_hex)
                : $sk_hex;
            NextGen\RuntimeSqlRaspEngine::update_internal_option('webcareproscan_micro_waf_bypass_token', $pub_opt, false);
            NextGen\RuntimeSqlRaspEngine::update_internal_option('webcareproscan_micro_waf_bypass_sk', $sk_stored, false);
        }

        return [
            'mode'   => $mode,
            'kid'    => $kid,
            'pk_hex' => $pk_hex,
            'sk_hex' => $sk_hex,
        ];
    }

    /**
     * Resolve recommended above-docroot directory path for WEBCARE_WAF_STORAGE_DIR hardening.
     */
    public static function get_recommended_storage_dir(): string {
        $abspath_clean = defined('ABSPATH') ? rtrim(str_replace('\\', '/', ABSPATH), '/') : '/var/www/html';
        $suffix = '-' . substr(hash('sha256', $abspath_clean), 0, 16);
        $parent = str_replace('\\', '/', dirname($abspath_clean));
        if ($parent === '' || $parent === '.' || $parent === '/') {
            return '/var/webcare-waf' . $suffix;
        }
        return rtrim($parent, '/') . '/webcare-waf' . $suffix;
    }

    /**
     * Build copy-ready wp-config.php constant snippet to relocate Preload Micro-WAF artifacts above docroot.
     */
    public static function get_above_docroot_wp_config_snippet(): string {
        $path = self::get_recommended_storage_dir();
        return "define( 'WEBCARE_WAF_STORAGE_DIR', '" . addslashes($path) . "' );";
    }

    /**
     * Explicitly mint a short-lived, IP-bound emergency WAF bypass token and URL for administrators.
     * Never called automatically on read-only status checks.
     *
     * @param string|null $ip  Optional expected visitor IP.
     * @param int         $ttl Token lifetime in seconds (clamped 60..3600, default 900).
     * @return array<string, mixed>
     */
    public static function generate_ephemeral_bypass_url(?string $ip = null, int $ttl = 900): array {
        $target_ip = self::verified_visitor($ip);
        if ($target_ip === '') {
            return [
                'success' => false,
                'message' => __('Your visitor address could not be verified. Check proxy settings or use the host recovery controls.', 'webcare-pro-security'),
            ];
        }
        $ttl = max(60, min(3600, $ttl));
        $before_pub = (string) get_option('webcareproscan_micro_waf_bypass_token', '');
        $kp = self::get_or_create_bypass_keypair(false);
        if (!is_array($kp)) {
            return [
                'success' => false,
                'message' => __('Libsodium Ed25519 support is required to mint signed WAF bypass tokens.', 'webcare-pro-security'),
            ];
        }

        $after_pub  = (string) get_option('webcareproscan_micro_waf_bypass_token', '');
        $recompiled = false;
        if ($before_pub !== $after_pub) {
            if (self::has_policy()) {
                $recompiled = !empty(self::compile()['success']);
                if (!$recompiled) {
                    return ['success' => false, 'message' => __('Refresh the policy before creating a recovery link.', 'webcare-pro-security')];
                }
            }
        }

        $signed_token = class_exists('\\WebCareProScanner\\Firewall\\FirewallEngine')
            ? \WebCareProScanner\Firewall\FirewallEngine::generate_waf_bypass_token($target_ip, $ttl)
            : '';

        if ($signed_token === '') {
            return [
                'success' => false,
                'message' => __('Unable to mint signed WAF bypass token.', 'webcare-pro-security'),
            ];
        }

        $base_url = function_exists('home_url') ? home_url('/') : '/';
        $bypass_url = function_exists('add_query_arg')
            ? add_query_arg(['webcare_waf_bypass' => $signed_token], $base_url)
            : rtrim($base_url, '/') . '/?webcare_waf_bypass=' . rawurlencode($signed_token);

        if (class_exists('\\WebCareProScanner\\System\\AuditLogger')) {
            \WebCareProScanner\System\AuditLogger::log_operational('micro_waf_bypass_minted', [
                'bound_ip'   => $target_ip,
                'ttl_sec'    => $ttl,
                'expires_at' => gmdate('c', time() + $ttl),
                'recompiled' => $recompiled,
            ]);
        }

        return [
            'success'      => true,
            'signed_token' => $signed_token,
            'bypass_url'   => $bypass_url,
            'header_name'  => 'X-WebCare-Waf-Bypass',
            'bound_ip'     => $target_ip,
            'expires_in'   => $ttl,
            'expires_at'   => gmdate('c', time() + $ttl),
        ];
    }

    /**
     * Rotate recovery credentials and the binding key for administrator exemptions.
     *
     * @return array<string, mixed>
     */
    public static function rotate_bypass_secrets(): array {
        $new_kp           = self::get_or_create_bypass_keypair(true);
        $new_preload_salt = bin2hex(random_bytes(32));

        if ($new_kp === null) {
            NextGen\RuntimeSqlRaspEngine::update_internal_option('webcareproscan_micro_waf_bypass_token', '', false);
            NextGen\RuntimeSqlRaspEngine::update_internal_option('webcareproscan_micro_waf_bypass_sk', '', false);
        }
        NextGen\RuntimeSqlRaspEngine::update_internal_option('webcareproscan_preload_auth_salt', $new_preload_salt, false);

        $recompiled = false;
        if (self::has_policy()) {
            $compile_res = self::compile();
            $recompiled = !empty($compile_res['success']);
            if (!$recompiled) {
                return [
                    'success' => false,
                    'message' => (string) ($compile_res['message'] ?? __('Rotated secrets in database, but Micro-WAF recompilation failed.', 'webcare-pro-security')),
                    'status'  => self::get_status(),
                ];
            }
        }

        PreloadAdminGrants::discard();

        if (class_exists('\\WebCareProScanner\\System\\AuditLogger')) {
            \WebCareProScanner\System\AuditLogger::log_operational('micro_waf_secrets_rotated', [
                'recompiled' => $recompiled,
                'rotated_at' => gmdate('c'),
            ]);
        }

        return [
            'success'    => true,
            'recompiled' => $recompiled,
            'message'    => __('Preload Micro-WAF bypass and signing secrets rotated cleanly. Previous tokens are now void.', 'webcare-pro-security'),
            'status'     => self::get_status(),
        ];
    }

    /**
     * AST Token Validator: Verifies that code contains strictly data array tokens and zero function calls.
     */
    public static function assert_strictly_data_tokens(string $code): bool {
        $allowed_tokens = [
            T_OPEN_TAG,
            T_RETURN,
            T_ARRAY,
            T_CONSTANT_ENCAPSED_STRING,
            T_LNUMBER,
            T_DNUMBER,
            T_DOUBLE_ARROW,
            T_WHITESPACE,
            T_COMMENT,
            T_DOC_COMMENT,
            T_STRING,
            T_BOOLEAN_OR,
            T_EXIT,
        ];

        $tokens = token_get_all($code);
        foreach ($tokens as $token) {
            if (is_array($token)) {
                if (!in_array($token[0], $allowed_tokens, true)) {
                    return false;
                }
                // Disallow arbitrary functions or constants (only allow true, false, null, defined, exit)
                if ($token[0] === T_STRING && !in_array(strtolower($token[1]), ['true', 'false', 'null', 'array', 'defined', 'exit'], true)) {
                    return false;
                }
            } else {
                // Single character tokens allowed: ()[],;
                if (!in_array($token, ['(', ')', '[', ']', ',', ';'], true)) {
                    return false;
                }
            }
        }

        return true;
    }

}
