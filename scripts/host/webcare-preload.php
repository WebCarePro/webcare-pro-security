<?php
declare(strict_types=1);

/**
 * WebCare Pro optional host launcher. Provision a fixed, read-only copy outside the site.
 * Configuration comes only from the PHP process environment, never request headers or WordPress.
 * See scripts/host/README.md for installation, recovery and removal.
 */
if (PHP_SAPI !== 'cli' && realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__) {
    http_response_code(403);
    exit;
}

(static function (): void {
    $path = getenv('WEBCARE_PRELOAD_POLICY', true);
    $public = getenv('WEBCARE_PRELOAD_PUBLIC_KEY', true);
    if (defined('WEBCAREPRO_PRELOAD_POLICY_DIGEST') || defined('WEBCAREPRO_PRELOAD_WAF_ACTIVE')
        || !$path || !$public || !function_exists('sodium_crypto_sign_verify_detached')
        || (defined('WEBCARE_DISABLE_MICRO_WAF') && WEBCARE_DISABLE_MICRO_WAF)
        || (defined('WEBCARE_CAF_DISABLE_PRELOAD') && WEBCARE_CAF_DISABLE_PRELOAD)
        || file_exists(__DIR__ . '/.killswitch') || file_exists(dirname($path) . '/.killswitch')
        || is_file(dirname($path) . '/.webcare-preload-paused')
        || !preg_match('/\A[0-9a-f]{64}\z/', $public)
        || !str_starts_with($path, '/') || basename($path) !== 'micro-waf-policy.dat'
        || @realpath($path) !== $path || !is_file($path)) {
        return;
    }
    $policy = (static function () use ($path, $public): ?array {
        $handle = @fopen($path, 'rb');
        if (!$handle) {
            return null;
        }
        try {
            $stat = fstat($handle);
            if (!$stat || ($stat['mode'] & 0170777) !== 0100600 || $stat['nlink'] !== 1
                || $stat['size'] <= 64 || $stat['size'] > 1048576) {
                return null;
            }
            $limit = ini_parse_quantity((string) ini_get('memory_limit'));
            $limit = $limit > 0 ? $limit : 536870912;
            if (memory_get_usage(true) + 4194304 + 48 * $stat['size'] >= $limit * 0.65) {
                return null;
            }
            $signature = fread($handle, 64);
            $json = stream_get_contents($handle, 1048576 - 64 + 1);
        } finally {
            fclose($handle);
        }
        if (!is_string($signature) || strlen($signature) !== 64 || !is_string($json)
            || strlen($json) !== $stat['size'] - 64
            || !sodium_crypto_sign_verify_detached($signature, $json, hex2bin($public))) {
            return null;
        }
        $data = json_decode($json, true, 32);
        if (!is_array($data) || ($data['schema'] ?? null) !== 1 || ($data['path'] ?? '') !== $path) {
            return null;
        }
        define('WEBCAREPRO_PRELOAD_POLICY_DIGEST', hash('sha256', $json));
        return $data;
    })();
    if ($policy === null) {
        return;
    }
    define('WEBCAREPRO_PRELOAD_WAF_ACTIVE', true);
    define('WEBCAREPRO_PRELOAD_RINGS_DIR', $policy['rings_dir']);

    if (!function_exists('webcare_micro_waf_append_ring')) {
        function webcare_micro_waf_append_ring(string $rings_dir, string $ip, string $rule_id, string $desc): void {
            if ($rings_dir === '') {
                return;
            }
            if (is_link($rings_dir)) { return; }
            if (!@is_dir($rings_dir) && !@mkdir($rings_dir, 0750, true) && !@is_dir($rings_dir)) {
                return;
            }
            $guard = "WebCare Pro Security private data v1----------------------\n";
            $guard_len = 59;
            $shard = abs((int) @getmypid()) % 8;
            $file = rtrim($rings_dir, '/\\') . '/waf-' . $shard . '.ring';
            $uri = isset($_SERVER['REQUEST_URI']) ? str_replace(["\r", "\n"], '', explode('?', substr((string) $_SERVER['REQUEST_URI'], 0, 200), 2)[0]) : '/';
            $method = isset($_SERVER['REQUEST_METHOD']) ? str_replace(["\r", "\n"], '', substr((string) $_SERVER['REQUEST_METHOD'], 0, 10)) : 'GET';

            $now_gmt = gmdate('Y-m-d H:i:s');
            $row = [
                'incident_id'      => 'PRE-' . strtoupper(substr(hash('sha256', $ip . '|' . $rule_id . '|' . microtime(true)), 0, 10)),
                'ip_address'       => $ip,
                'request_uri'      => $uri,
                'request_method'   => $method,
                'http_status_code' => 403,
                'http_referer'     => '',
                'rule_id'          => $rule_id,
                'rule_category'    => 'Preload Micro-WAF',
                'rule_description' => substr(str_replace(["\r", "\n"], ' ', $desc), 0, 220),
                'payload_sample'   => '',
                'user_agent'       => '',
                'action_taken'     => 'blocked',
                'created_at'       => $now_gmt,
                'created_at_gmt'   => $now_gmt,
            ];
            $json = json_encode($row, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            if (!is_string($json) || $json === '') {
                return;
            }
            $payload = str_replace(["\r", "\n"], ' ', $json) . "\n";
            if (is_link($file) || is_link($file . '.lock')) { return; }
            $lock = @fopen($file . '.lock', 'cb');
            if ($lock === false) { return; }
            @chmod($file . '.lock', 0600);
            $fp = null;
            try {
                if (!@flock($lock, LOCK_EX | LOCK_NB)) { return; }
                $fp = @fopen($file, 'cb+');
                if ($fp === false || !@flock($fp, LOCK_EX)) { return; }
                @chmod($file, 0600);
                $st = @fstat($fp);
                $sz = is_array($st) ? (int) ($st['size'] ?? 0) : 0;
                if ($sz < $guard_len) {
                    @ftruncate($fp, 0);
                    @rewind($fp);
                    @fwrite($fp, $guard);
                    $sz = $guard_len;
                }
                if (($sz + strlen($payload)) > 2097152) {
                    $prev = rtrim($rings_dir, '/\\') . '/waf-' . $shard . '.prev.ring';
                    if (is_file($prev) || !@fflush($fp)) { return; }
                    @fclose($fp);
                    $fp = null;
                    if (!@rename($file, $prev)) { return; }
                    $fp2 = @fopen($file, 'cb');
                    if ($fp2 !== false) {
                        if (@flock($fp2, LOCK_EX)) {
                            @chmod($file, 0600);
                            @ftruncate($fp2, 0);
                            @rewind($fp2);
                            @fwrite($fp2, $guard . $payload);
                            @fflush($fp2);
                            @flock($fp2, LOCK_UN);
                        }
                        @fclose($fp2);
                    }
                    return;
                }
                @fseek($fp, 0, SEEK_END);
                @fwrite($fp, $payload);
                @fflush($fp);
            } finally {
                if (is_resource($fp)) {
                    @flock($fp, LOCK_UN);
                    @fclose($fp);
                }
                @fclose($lock);
            }
        }
    }

    if (!function_exists('webcare_micro_waf_append_log')) {
        function webcare_micro_waf_append_log(string $fail2ban_log, string $log_entry): void {
            if ($fail2ban_log === '' || is_link($fail2ban_log) || realpath(dirname($fail2ban_log)) !== dirname($fail2ban_log)) {
                return;
            }
            clearstatcache(true, $fail2ban_log);
            if (@file_exists($fail2ban_log) && (int) @filesize($fail2ban_log) >= 10485760) {
                $rotated = $fail2ban_log . '.1';
                if (!@rename($fail2ban_log, $rotated)) {
                    return;
                }
            }
            $out = @fopen($fail2ban_log, 'ab');
            if (!$out) { return; }
            try {
                if (@flock($out, LOCK_EX | LOCK_NB) && @chmod($fail2ban_log, 0600)) {
                    @fwrite($out, $log_entry);
                }
            } finally {
                fclose($out);
            }
        }
    }

    if (!function_exists('webcare_micro_waf_block')) {
        function webcare_micro_waf_block(string $ip, string $rule_id, string $desc, string $fail2ban_log): void {
        // Log in Linux Fail2ban / CrowdSec compatible format (strip CRLF to prevent log injection)
        $timestamp = gmdate('Y-m-d H:i:s');
        $uri = isset($_SERVER['REQUEST_URI']) ? str_replace(["\r", "\n"], '', explode('?', substr((string) $_SERVER['REQUEST_URI'], 0, 200), 2)[0]) : '/';
        $method = isset($_SERVER['REQUEST_METHOD']) ? str_replace(["\r", "\n"], '', substr($_SERVER['REQUEST_METHOD'], 0, 10)) : 'GET';
        $log_entry = sprintf("[%s] [WEBCARE-MICRO-WAF] [BLOCKED] IP: %s | Rule: %s | URI: %s | Method: %s\n", $timestamp, $ip, $rule_id, $uri, $method);
        webcare_micro_waf_append_ring(WEBCAREPRO_PRELOAD_RINGS_DIR, $ip, $rule_id, $desc);
        webcare_micro_waf_append_log($fail2ban_log, $log_entry);

        $is_wc_ajax = !empty($_GET['wc-ajax']) || str_contains($uri, 'wc-ajax=');
        $is_json_or_ajax = $is_wc_ajax || str_contains($uri, '/wp-json/') || str_contains($uri, 'admin-ajax.php') || str_contains((string) ($_SERVER['HTTP_ACCEPT'] ?? ''), 'application/json');
        // Respond with HTTP 403 Forbidden
        if (!headers_sent()) {
            http_response_code(403);
            header('HTTP/1.1 403 Forbidden');
            header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0, private');
            header('Pragma: no-cache');
            header('X-LiteSpeed-Cache-Control: no-cache');
            header($is_json_or_ajax ? 'Content-Type: application/json; charset=UTF-8' : 'Content-Type: text/html; charset=UTF-8');
            header('X-WebCare-Defense: Preload-Micro-WAF-Active');
            header('Connection: close');
        }

        if ($is_wc_ajax) {
            echo json_encode(['result' => 'failure', 'messages' => '<div class="woocommerce-error" role="alert">Access Denied (403)</div>', 'reload' => false, 'refresh' => false, 'rule_id' => $rule_id]);
            exit;
        }

        if ($is_json_or_ajax) {
            echo json_encode(['code' => 'webcare_preload_waf_blocked', 'message' => 'Access Denied (403)', 'rule_id' => $rule_id]);
            exit;
        }

        echo '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>403 Forbidden - WebCare Micro-WAF</title>';
        echo '</head><body><main>';
        echo '<h1>Access Denied (403)</h1>';
        echo '<p>Your request was intercepted by the WebCare Zero-Latency Preload Micro-WAF due to a verified security policy violation.</p>';
        echo '<div class="meta"><strong>Client IP:</strong> ' . htmlspecialchars($ip, ENT_QUOTES, 'UTF-8') . '<br><strong>Trigger:</strong> ' . htmlspecialchars($rule_id, ENT_QUOTES, 'UTF-8') . '<br><strong>Timestamp:</strong> ' . htmlspecialchars($timestamp, ENT_QUOTES, 'UTF-8') . ' UTC</div>';
        echo '<p>If you believe this is an error, please contact the site administrator.</p>';
        echo '<div class="footer">Protected by WebCare Pro Security &bull; Zero-Resource Preload Shield</div>';
        echo '</main></body></html>';
            exit;
        }
    }

    try {
        (static function() use ($policy) {
            $fail2ban_log = $policy['fail2ban_log'];
            $blocked_ips = $policy['blocked_ips'];
            $whitelisted_ips = $policy['whitelisted_ips'];
            $whitelisted_urls = $policy['whitelisted_urls'];
            $wl_require_admin = $policy['wl_require_admin'];
            $waf_preload_enforced = $policy['enforced'] || ($policy['learning_until'] > 0 && time() >= $policy['learning_until']);
            $cf_trust_mode = $policy['cf_trust_mode'];
            $cf_secret_hmac = $policy['cf_secret_hmac'];
            $trusted_proxies = $policy['trusted_proxies'];
            $signatures  = $policy['signatures'];

            // 1. Resolve real client IP (Cloudflare Edge + custom trusted proxy CIDRs)
            $webcare_match_ip_list = static function (string $target_ip, array $rules): bool {
                $target_ip = trim($target_ip);
                if (stripos($target_ip, '::ffff:') === 0) {
                    $mapped = substr($target_ip, 7);
                    if (filter_var($mapped, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                        $target_ip = $mapped;
                    }
                }
                if ($target_ip === '' || empty($rules) || !filter_var($target_ip, FILTER_VALIDATE_IP)) {
                    return false;
                }
                $ip_bin = @inet_pton($target_ip);
                foreach ($rules as $rule) {
                    $rule = trim($rule);
                    if (stripos($rule, '::ffff:') === 0) {
                        $mapped_r = substr($rule, 7);
                        if (filter_var($mapped_r, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                            $rule = $mapped_r;
                        }
                    }
                    if ($target_ip === $rule) {
                        return true;
                    }
                    if (strpos($rule, '/') === false || $ip_bin === false) {
                        continue;
                    }
                    list($subnet, $mask_raw) = explode('/', $rule, 2);
                    $subnet = trim($subnet);
                    if (stripos($subnet, '::ffff:') === 0) {
                        $mapped_s = substr($subnet, 7);
                        if (filter_var($mapped_s, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                            $subnet = $mapped_s;
                        }
                    }
                    $sub_bin = @inet_pton($subnet);
                    if ($sub_bin === false || strlen($ip_bin) !== strlen($sub_bin) || !ctype_digit((string) $mask_raw)) {
                        continue;
                    }
                    $bits = (int) $mask_raw;
                    $max_bits = strlen($ip_bin) * 8;
                    if ($bits < 0 || $bits > $max_bits) {
                        continue;
                    }
                    $full_bytes = intdiv($bits, 8);
                    $rem_bits   = $bits % 8;
                    $matched    = ($full_bytes === 0 || substr($ip_bin, 0, $full_bytes) === substr($sub_bin, 0, $full_bytes));
                    if ($matched && $rem_bits > 0) {
                        $mask_byte = (0xff << (8 - $rem_bits)) & 0xff;
                        $matched   = ((ord($ip_bin[$full_bytes]) & $mask_byte) === (ord($sub_bin[$full_bytes]) & $mask_byte));
                    }
                    if ($matched) {
                        return true;
                    }
                }
                return false;
            };
            $raw_peer = $_SERVER['REMOTE_ADDR'] ?? '';
            $raw_peer = is_string($raw_peer) && strlen($raw_peer) <= 64 && filter_var($raw_peer, FILTER_VALIDATE_IP)
                ? (string) inet_ntop((string) inet_pton($raw_peer)) : '';
            if (stripos($raw_peer, '::ffff:') === 0) {
                $mapped_v4 = substr($raw_peer, 7);
                if (filter_var($mapped_v4, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                    $raw_peer = $mapped_v4;
                }
            }
            if ($raw_peer === '0.0.0.0' || $raw_peer === '::') {
                $raw_peer = '';
            }
            $ip = $raw_peer;
            $cf_cidrs = $policy['cf_cidrs'];
            $is_cf_ip = $webcare_match_ip_list($raw_peer, $cf_cidrs);
            $is_custom_proxy = !$is_cf_ip && $webcare_match_ip_list($raw_peer, $trusted_proxies);
            $is_local_proxy = $raw_peer !== '' && !$is_cf_ip && !$is_custom_proxy && (defined('WEBCARE_TRUST_LOCAL_PROXY') && WEBCARE_TRUST_LOCAL_PROXY && ($raw_peer === '127.0.0.1' || $raw_peer === '::1' || filter_var($raw_peer, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false));
            $pre_cf_trusted = false;
            $cf_selected = $is_cf_ip && in_array($cf_trust_mode, ['enabled', 'auto_detected'], true);
            if ($cf_selected && $cf_secret_hmac !== '') {
                $pre_in_secret = '';
                foreach (['HTTP_X_WEBCARE_ORIGIN_SECRET', 'HTTP_X_ORIGIN_SECRET', 'HTTP_CF_ORIGIN_SECRET'] as $pre_sk) {
                    if (isset($_SERVER[$pre_sk]) && is_string($_SERVER[$pre_sk]) && $_SERVER[$pre_sk] !== '') {
                        $pre_in_secret = $_SERVER[$pre_sk];
                        break;
                    }
                }
                $pre_s_len = strlen($pre_in_secret);
                $pre_cf_trusted = $pre_s_len > 0 && $pre_s_len <= 512 && !preg_match('/[\x00-\x1F\x7F]/', $pre_in_secret)
                    && hash_equals($cf_secret_hmac, hash_hmac('sha256', $pre_in_secret, $policy['auth_key']));
            } elseif ($cf_selected && !empty($policy['cf_mtls_sha256']) && ($_SERVER['SSL_CLIENT_VERIFY'] ?? '') === 'SUCCESS') {
                $cert = $_SERVER['SSL_CLIENT_CERT'] ?? '';
                if (is_string($cert) && $cert !== '' && strlen($cert) <= 16384) {
                    $fingerprint = openssl_x509_fingerprint($cert, 'sha256');
                    $pre_cf_trusted = is_string($fingerprint) && hash_equals($policy['cf_mtls_sha256'], $fingerprint);
                }
            }
            $visitor_address = static function (mixed $raw): string {
                if (!is_string($raw) || strlen($raw) > 64 || preg_match('/[\x00-\x1F\x7F]/', $raw)) {
                    return '';
                }
                $value = trim($raw);
                if (stripos($value, '::ffff:') === 0 && filter_var(substr($value, 7), FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                    $value = substr($value, 7);
                }
                if (!filter_var($value, FILTER_VALIDATE_IP)) {
                    return '';
                }
                $value = (string) inet_ntop((string) inet_pton($value));
                return $value === '::1' || $value === '::' || $value === '0.0.0.0' || str_starts_with($value, '127.') ? '' : $value;
            };
            $pre_cf_verified = false;
            $resolved_proxy_client = '';
            if ($pre_cf_trusted) {
                $visitor = $visitor_address($_SERVER['HTTP_CF_CONNECTING_IP'] ?? null);
                if ($visitor !== '') {
                    $pre_cf_verified = true;
                    $ip = $visitor;
                }
            } elseif (!$is_cf_ip && ($is_custom_proxy || $is_local_proxy)) {
                $source = $policy['proxy_header'] ?? 'disabled';
                $chain = $_SERVER['HTTP_X_FORWARDED_FOR'] ?? '';
                $candidates = [];
                if ($source === 'x_real_ip') {
                    $candidates = [$_SERVER['HTTP_X_REAL_IP'] ?? ''];
                } elseif ($source === 'x_forwarded_for' && is_string($chain) && strlen($chain) <= 2048 && preg_match('/^[0-9a-fA-F:., ]+$/D', $chain) === 1 && substr_count($chain, ',') < 32) {
                    $candidates = array_reverse(explode(',', $chain));
                }
                foreach ($candidates as $candidate) {
                    $cand = $visitor_address($candidate);
                    if ($cand === '' || $webcare_match_ip_list($cand, $cf_cidrs)) {
                        break;
                    }
                    if ($webcare_match_ip_list($cand, $trusted_proxies)
                        || (defined('WEBCARE_TRUST_LOCAL_PROXY') && WEBCARE_TRUST_LOCAL_PROXY
                            && !filter_var($cand, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE))) {
                        continue;
                    }
                    $ip = $resolved_proxy_client = $cand;
                    break;
                }
            }
            $pre_has_fwd = !empty($_SERVER['HTTP_CF_CONNECTING_IP']) || !empty($_SERVER['HTTP_X_FORWARDED_FOR']) || !empty($_SERVER['HTTP_X_REAL_IP']) || !empty($_SERVER['HTTP_FORWARDED']) || !empty($_SERVER['HTTP_X_FORWARDED']) || !empty($_SERVER['HTTP_VIA']);
            $pre_is_local_or_priv = ($raw_peer === '127.0.0.1' || $raw_peer === '::1' || filter_var($raw_peer, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false);
            $ip_is_trusted_proxy = $webcare_match_ip_list($ip, $cf_cidrs) || $webcare_match_ip_list($ip, $trusted_proxies);
            $unverified_peer = $raw_peer === '' || $ip_is_trusted_proxy || ($is_cf_ip && !$pre_cf_verified)
                || (($is_custom_proxy || $is_local_proxy) && $resolved_proxy_client === '')
                || (!$is_cf_ip && !$is_custom_proxy && !$is_local_proxy && $pre_is_local_or_priv && $pre_has_fwd);

            // Emergency Ed25519 asymmetric / SHA-256 single-use bypass verification (NO signing secret ever compiled here)
            $bypass_candidate = '';
            if (isset($_GET['webcare_waf_bypass']) && is_string($_GET['webcare_waf_bypass'])) {
                $bypass_candidate = trim((string) $_GET['webcare_waf_bypass']);
            } elseif (isset($_SERVER['HTTP_X_WEBCARE_WAF_BYPASS']) && is_string($_SERVER['HTTP_X_WEBCARE_WAF_BYPASS'])) {
                $bypass_candidate = trim((string) $_SERVER['HTTP_X_WEBCARE_WAF_BYPASS']);
            }
            $b_comp_kid    = $policy['bypass_kid'];
            $b_comp_pk     = $policy['bypass_pk'];
            $b_comp_host   = $policy['bypass_host'];
            $b_nonce_dir   = $policy['nonce_dir'];
            $b_commit_dir  = $policy['commit_dir'];
            if (!$unverified_peer && $bypass_candidate !== '' && $b_comp_kid !== '') {
                $b_parts = explode('.', $bypass_candidate);
                if (count($b_parts) === 5) {
                    list($b_ts, $b_exp, $b_kid, $b_nonce, $b_sig_hex) = $b_parts;
                    $b_now = time();
                    $b_req_host = strtolower(trim((string) ($_SERVER['HTTP_HOST'] ?? ''))); if (strpos($b_req_host, ':') !== false && $b_req_host[0] !== '[') { $b_req_host = explode(':', $b_req_host, 2)[0]; }
                    $b_host_ok = ($b_comp_host === '' || ($b_req_host !== '' && hash_equals($b_comp_host, $b_req_host)));
                    if (
                        $b_host_ok
                        && ctype_digit($b_ts) && ctype_digit($b_exp)
                        && (int) $b_ts <= $b_now + 60 && $b_now <= (int) $b_exp && abs($b_now - (int) $b_ts) <= 3600
                        && hash_equals($b_comp_kid, $b_kid)
                        && preg_match('/^[a-f0-9]{16,32}$/', $b_nonce)
                        && preg_match('/^[a-f0-9]{64,128}$/', $b_sig_hex)
                    ) {
                        if ($b_comp_pk !== '' && function_exists('sodium_crypto_sign_verify_detached') && strlen($b_sig_hex) === 128) {
                            $b_pk_bin  = @hex2bin($b_comp_pk);
                            $b_sig_bin = @hex2bin($b_sig_hex);
                            if (is_string($b_pk_bin) && strlen($b_pk_bin) === SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES && is_string($b_sig_bin) && strlen($b_sig_bin) === SODIUM_CRYPTO_SIGN_BYTES) {
                                $b_msg_ip = "wcp_bypass_v2|{$b_kid}|{$b_ts}|{$b_exp}|{$b_nonce}|{$b_comp_host}|{$ip}";
                                $b_valid = @sodium_crypto_sign_verify_detached($b_sig_bin, $b_msg_ip, $b_pk_bin);
                                if ($b_valid) {
                                    if (!is_dir($b_nonce_dir)) { @mkdir($b_nonce_dir, 0700, true); }
                                    $b_nonce_file = $b_nonce_dir . '/' . $b_kid . '_' . $b_nonce . '.used';
                                    $b_fh = @fopen($b_nonce_file, 'x');
                                    if ($b_fh !== false) {
                                        @fwrite($b_fh, (string) $b_exp);
                                        @fclose($b_fh);
                                        @chmod($b_nonce_file, 0600);
                                        return;
                                    }
                                }
                            }
                        } elseif ($b_comp_pk === '') {
                            $b_cfile = $b_commit_dir . '/' . $b_kid . '_' . $b_nonce . '.commit';
                            if (is_file($b_cfile) && is_readable($b_cfile)) {
                                $b_claimed = $b_cfile . '.consumed';
                                if (@rename($b_cfile, $b_claimed)) {
                                    $b_cdata = @explode("\n", trim((string) @file_get_contents($b_claimed, false, null, 0, 1024)), 2);
                                    @unlink($b_claimed);
                                    if (count($b_cdata) === 2 && ctype_digit($b_cdata[1]) && $b_now <= (int) $b_cdata[1]) {
                                        $b_expected_c = hash('sha256', 'wcp_bypass_commit|' . $bypass_candidate . '|' . $ip);
                                        $b_ok = hash_equals($b_expected_c, $b_cdata[0]);
                                        if ($b_ok) { return; }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if (!$waf_preload_enforced) {
                return;
            }

            // WordPress signs a short-lived record only after verifying a live administrator session.
            // No independent bearer cookie or shared proxy address can grant an exemption.
            $mod_is_admin_user = false;
            $cookie_name = $policy['session_cookie'] ?? '';
            $cookie = $cookie_name !== '' ? ($_COOKIE[$cookie_name] ?? '') : '';
            if (!$unverified_peer && is_string($cookie) && $cookie !== '' && strlen($cookie) <= 4096) {
                $grant_until = (static function () use ($policy, $cookie, $ip): int {
                    $file = $policy['path'] . '.grants';
                    $public = $policy['grant_public_key'] ?? '';
                    if (!preg_match('/^[0-9a-f]{64}$/D', $public) || !is_file($file) || realpath($file) !== $file) {
                        return 0;
                    }
                    $stream = @fopen($file, 'rb');
                    if (!$stream) {
                        return 0;
                    }
                    try {
                        if (!flock($stream, LOCK_SH | LOCK_NB)) {
                            return 0;
                        }
                        $stat = fstat($stream);
                        if (!$stat || ($stat['mode'] & 0170777) !== 0100600 || $stat['nlink'] !== 1
                            || $stat['size'] <= 64 || $stat['size'] > 32768) {
                            return 0;
                        }
                        $bytes = stream_get_contents($stream, 32768);
                        if (!is_string($bytes) || strlen($bytes) !== $stat['size']
                            || !sodium_crypto_sign_verify_detached(substr($bytes, 0, 64), substr($bytes, 64), hex2bin($public))) {
                            return 0;
                        }
                        $rows = json_decode(substr($bytes, 64), true, 4);
                        $binding = hash_hmac('sha256', 'cookie|' . $ip . '|' . $cookie, $policy['auth_key']);
                        $until = $rows[$binding][2] ?? 0;
                        return is_int($until) && $until <= time() + 900 ? $until : 0;
                    } finally {
                        fclose($stream);
                    }
                })();
                if ($grant_until > time()) {
                    $mod_is_admin_user = true;
                    define('WEBCAREPRO_PRELOAD_ADMIN_UNTIL', $grant_until);
                }
            }
            if (!$unverified_peer && !empty($whitelisted_ips) && $webcare_match_ip_list($ip, $whitelisted_ips) && (!$wl_require_admin || $mod_is_admin_user)) {
                return;
            }

            // 2. Fast IP & CIDR match (exempt authenticated preload admins and unverified Cloudflare/trusted proxies)
            $ip_blocked = !$mod_is_admin_user && !$unverified_peer && $webcare_match_ip_list($ip, $blocked_ips);

            if ($ip_blocked) {
                webcare_micro_waf_block($ip, 'IP-BLOCKLIST', 'Connecting IP is present in WebCare Blacklist / Threat Intel', $fail2ban_log);
            }

            // 3. Inspect URI and Query String & Global URL Allowlist parity
            $uri = isset($_SERVER['REQUEST_URI']) ? (string) $_SERVER['REQUEST_URI'] : '';
            $query = isset($_SERVER['QUERY_STRING']) ? (string) $_SERVER['QUERY_STRING'] : '';
            $mod_raw_method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper(trim((string) $_SERVER['REQUEST_METHOD'])) : 'GET';
            $mod_override_raw = '';
            foreach (['HTTP_X_HTTP_METHOD_OVERRIDE', 'HTTP_X_METHOD_OVERRIDE', 'HTTP_X_HTTP_METHOD'] as $ov_hdr) {
                if (!empty($_SERVER[$ov_hdr]) && is_string($_SERVER[$ov_hdr])) {
                    $mod_override_raw = strtoupper(trim((string) $_SERVER[$ov_hdr]));
                    break;
                }
            }
            if ($mod_override_raw === '' && isset($_GET['_method']) && is_string($_GET['_method'])) {
                $mod_override_raw = strtoupper(trim((string) $_GET['_method']));
            }
            if ($mod_override_raw === '' && isset($_POST['_method']) && is_string($_POST['_method'])) {
                $mod_override_raw = strtoupper(trim((string) $_POST['_method']));
            }
            $mod_valid_verbs = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'TRACE', 'TRACK', 'CONNECT', 'DEBUG'];
            $mod_req_method = ($mod_override_raw !== '' && in_array($mod_override_raw, $mod_valid_verbs, true)) ? $mod_override_raw : $mod_raw_method;
            $request_path_candidates = [];
            $normalize_preload_path = static function ($value): string {
                $clean_val = str_replace(["\0", "\r", "\n"], '', (string) $value);
                $path = @parse_url($clean_val, PHP_URL_PATH);
                if (!is_string($path) || $path === '') { $path = $clean_val; }
                for ($i = 0; $i < 3; $i++) { $decoded = rawurldecode($path); if ($decoded === $path) { break; } $path = $decoded; }
                if (strpos($path, '&') !== false && strpos($path, ';') !== false) { $path = html_entity_decode($path, ENT_QUOTES | ENT_HTML5, 'UTF-8'); }
                $path = str_replace(["\0", "\r", "\n"], '', $path);
                $path = strtolower((string) preg_replace('#/+#', '/', $path));
                $stack = []; foreach (explode('/', $path) as $segment) { if ($segment === '' || $segment === '.') { continue; } if ($segment === '..') { array_pop($stack); } else { $stack[] = $segment; } }
                return '/' . implode('/', $stack);
            };
            // The preload runs before WordPress magic-quotes processing, so normalize raw query input without stripslashes; runtime wp_unslash() removes WordPress-added slashes first.
            $normalize_preload_rest_route = static function ($value): string {
                $route = str_replace(["\0", "\r", "\n"], '', (string) $value);
                for ($i = 0; $i < 3; $i++) { $decoded = rawurldecode($route); if ($decoded === $route) { break; } $route = $decoded; }
                if (strpos($route, '&') !== false && strpos($route, ';') !== false) { $route = html_entity_decode($route, ENT_QUOTES | ENT_HTML5, 'UTF-8'); }
                $route = str_replace(["\0", "\r", "\n"], '', $route);
                $route = (string) preg_replace('#/+#', '/', $route);
                return '/' . trim($route, '/');
            };
            foreach ([$uri, (string) ($_SERVER['PATH_INFO'] ?? ''), (string) ($_SERVER['PHP_SELF'] ?? '')] as $path_candidate) { $normalized_candidate = $normalize_preload_path($path_candidate); if ($normalized_candidate !== '/' && !in_array($normalized_candidate, $request_path_candidates, true)) { $request_path_candidates[] = $normalized_candidate; } }
            $raw_clean_path = $request_path_candidates[0] ?? $normalize_preload_path($uri);
            foreach ($request_path_candidates as $candidate_path) { if (preg_match('#(?:/wp-json/|admin-ajax\.php|admin-post\.php|xmlrpc\.php|/wp-admin/)#', $candidate_path)) { $raw_clean_path = $candidate_path; break; } }
            $mod_clean_uri = (string) $raw_clean_path;
            $mod_clean_uri_lc = strtolower($mod_clean_uri);
            $preload_body_text = '';
            $preload_body_budget = 65536;
            $preload_body_truncated = false;
            $preload_json_fields = [];
            // Direct-access PHP scripts (outside WordPress front controller / wp-admin) require admin auth to bypass preload inspection
            $is_direct_script_target = (bool) preg_match('/\.(?:php[3-8]?|phtml)$/i', $mod_clean_uri) && !preg_match('#(?:^/index\.php|/wp-admin/|wp-login\.php|wp-cron\.php|xmlrpc\.php)#i', $mod_clean_uri);
            $auth_bypass_body = $mod_is_admin_user;
            // Authenticated sessions defer POST/JSON body inspection to post-boot WordPress runtime WAF where editor capabilities are known
            if (!$auth_bypass_body && (in_array($mod_raw_method, ['POST', 'PUT', 'PATCH', 'DELETE'], true) || in_array($mod_req_method, ['POST', 'PUT', 'PATCH', 'DELETE'], true))) {
                $post_fields_seen = 0;
                $collect_preload_post = static function ($value, int $depth = 0) use (&$collect_preload_post, &$preload_body_text, &$preload_body_budget, &$post_fields_seen, &$preload_body_truncated): void {
                    if ($post_fields_seen >= 256 || $depth > 24) { $preload_body_truncated = true; return; }
                    if (is_array($value)) { foreach ($value as $key => $child) { if ($post_fields_seen >= 256) { $preload_body_truncated = true; break; } if ($preload_body_budget <= 0) { $preload_body_truncated = true; break; } $key_text = substr((string) $key, 0, max(0, $preload_body_budget - 1)); $key_piece = ' ' . $key_text; $preload_body_text .= $key_piece; $preload_body_budget -= strlen($key_piece); $post_fields_seen++; $collect_preload_post($child, $depth + 1); } return; }
                    if (is_scalar($value)) { if ($preload_body_budget <= 0) { $preload_body_truncated = true; return; } if (strlen((string) $value) >= $preload_body_budget) { $preload_body_truncated = true; } $value_text = substr((string) $value, 0, max(0, $preload_body_budget - 1)); $value_piece = ' ' . $value_text; $preload_body_text .= $value_piece; $preload_body_budget -= strlen($value_piece); $post_fields_seen++; }
                };
                if (is_array($_POST)) { $collect_preload_post($_POST); }
                $preload_content_type = strtolower((string) ($_SERVER['CONTENT_TYPE'] ?? ''));
                $is_multipart = str_contains($preload_content_type, 'multipart/form-data');
                $should_read_input = (!$is_multipart && empty($_POST)) || ($preload_content_type === '') || preg_match('#(?:application/(?:[a-z0-9.+-]+\+)?json|application/(?:[a-z0-9.+-]+\+)?xml|application/x-www-form-urlencoded|text/xml|text/plain)\b#i', $preload_content_type);
                if ($should_read_input) {
                    $raw_stream = @file_get_contents('php://input', false, null, 0, $preload_body_budget + 1);
                    if (is_string($raw_stream)) {
                        if (strlen($raw_stream) > $preload_body_budget) {
                            $preload_body_truncated = true;
                            $raw_stream = substr($raw_stream, 0, $preload_body_budget);
                        }
                        if ($raw_stream !== '' && $preload_body_budget > 0 && str_contains($preload_content_type, 'json') && !$preload_body_truncated) {
                            if (json_validate($raw_stream, 32)) {
                                $structured = json_decode($raw_stream, true, 32);
                                if (is_array($structured)) {
                                    $preload_json_fields = $structured;
                                }
                                $collect_preload_post($structured);
                                if ($preload_body_truncated) {
                                    // Keep one bounded representation. Runtime will check the body independently.
                                    $preload_body_text = $raw_stream;
                                }
                            } else {
                                $preload_body_truncated = true;
                                $preload_body_text = $raw_stream;
                            }
                        } elseif ($raw_stream !== '' && $preload_body_budget > 0) {
                            $stream_piece = substr($raw_stream, 0, $preload_body_budget);
                            $preload_body_text .= ' ' . $stream_piece;
                            $preload_body_budget -= strlen($stream_piece);
                        }
                    } else {
                        $preload_body_truncated = true;
                    }
                }
                if ($preload_body_truncated && !defined('WEBCAREPROSCAN_PRELOAD_BODY_INCOMPLETE')) { define('WEBCAREPROSCAN_PRELOAD_BODY_INCOMPLETE', true); }
                if ($preload_body_truncated && $is_direct_script_target && !$mod_is_admin_user) {
                    webcare_micro_waf_block($ip, 'PRELOAD-BODY-TRUNCATED', 'Unauthenticated payload exceeding preload inspection budget on direct script target', $fail2ban_log);
                }
            }
            $raw_target = $uri . ' ' . $query . ' ' . implode(' ', $request_path_candidates) . $preload_body_text;
            $target_text = urldecode($raw_target);
            if (strpos($target_text, '%') !== false) {
                $target_text .= ' ' . urldecode($target_text);
            }
            if (strpos($target_text, '\\u') !== false) {
                $target_text .= ' ' . (string) preg_replace_callback('/\\\\u([0-9a-fA-F]{4})/', static function (array $m): string { return html_entity_decode('&#x' . $m[1] . ';', ENT_QUOTES, 'UTF-8'); }, $target_text);
            }
            $mod_rest_q = isset($_GET['rest_route']) && is_string($_GET['rest_route']) ? $normalize_preload_rest_route($_GET['rest_route']) : '';
            $mod_rest_q_match = strtolower($mod_rest_q);
            $url_whitelisted = false;
            if (!empty($whitelisted_urls)) {
                $wl_req_path = strtolower((string) $mod_clean_uri);
                foreach ($whitelisted_urls as $wl_u) {
                    $wl_trim = rtrim($wl_u, '/');
                    if (strtolower($uri) === $wl_u || $wl_req_path === $wl_u || ($wl_trim !== '' && ($wl_req_path === $wl_trim || strpos($wl_req_path, $wl_trim . '/') === 0))) {
                        $url_whitelisted = true;
                        break;
                    }
                }
            }

            $mod_rescue_paused = false;
            $rp_file = $policy['safe_mode'];
            if (file_exists($rp_file) && (int) trim((string) @file_get_contents($rp_file, false, null, 0, 64)) > time()) {
                $mod_rescue_paused = true;
            }
            $mod_trusted = [];
            $ra_file = $policy['allow_path'];
            if (file_exists($ra_file)) {
                $mod_trusted = json_decode((string) @file_get_contents($ra_file, false, null, 0, 262145), true, 32) ?: [];
            }
            $mod_rules = $policy['modular'];
            $vis_exempt_ids = [];
            $vis_allow_all_custom = false;
            if (!$mod_rescue_paused && !empty($mod_rules['visual_rules_enforced'])) {
                $trusted_visual = is_array($mod_trusted['rule_ids'] ?? null) ? $mod_trusted['rule_ids'] : [];
                $vis_q_pos = strpos($uri, '?');
                $vis_query = $vis_q_pos === false ? '' : substr($uri, $vis_q_pos + 1);
                $vis_rest  = $mod_rest_q_match !== '' ? '/' . ltrim($mod_rest_q_match, '/') : ((($rp = strpos($mod_clean_uri, '/wp-json')) !== false) ? '/' . ltrim(substr($mod_clean_uri, $rp + 8), '/') : '');
                $vis_ajax  = isset($_REQUEST['action']) && is_string($_REQUEST['action']) ? strtolower(trim((string) $_REQUEST['action'])) : '';
                $vis_ua    = (string) ($_SERVER['HTTP_USER_AGENT'] ?? '');
                $vis_ref   = (string) ($_SERVER['HTTP_REFERER'] ?? '');
                $vis_ck    = (string) ($_SERVER['HTTP_COOKIE'] ?? '');
                $vis_cc    = $pre_cf_verified ? strtoupper((string) ($_SERVER['HTTP_CF_IPCOUNTRY'] ?? '')) : '';
                // Only host-provided metadata bound to the verified visitor may select an ASN rule.
                $asn = $_SERVER['WEBCAREPROSCAN_VERIFIED_ASN'] ?? null;
                $vis_asn = !$unverified_peer && ($_SERVER['WEBCAREPROSCAN_VERIFIED_ASN_IP'] ?? '') === $ip
                    && is_string($asn) && preg_match('/^[1-9][0-9]{0,9}$/D', $asn) === 1 && (int) $asn <= 4294967295 ? $asn : '';
                $vis_exts  = [];
                if (!empty($_FILES) && is_array($_FILES)) {
                    foreach ($_FILES as $vf) {
                        if (isset($vf['name'])) {
                            $fnames = is_array($vf['name']) ? $vf['name'] : [$vf['name']];
                            array_walk_recursive($fnames, static function ($vn) use (&$vis_exts) {
                                if (is_string($vn) && $vn !== '') {
                                    $ve = strtolower(pathinfo($vn, PATHINFO_EXTENSION));
                                    if ($ve !== '') { $vis_exts[] = $ve; }
                                }
                            });
                        }
                    }
                }
                $vis_match_op = static function(string $s, string $op, string $w): bool {
                    $sl = strtolower($s); $wl = strtolower(trim($w));
                    if ($op === 'eq') return $sl === $wl;
                    if ($op === 'ne') return $sl !== $wl;
                    if ($op === 'contains') return $wl !== '' && strpos($sl, $wl) !== false;
                    if ($op === 'not_contains') return $wl === '' || strpos($sl, $wl) === false;
                    if ($op === 'starts_with') return $wl !== '' && strpos($sl, $wl) === 0;
                    if ($op === 'ends_with') return $wl !== '' && substr($sl, -strlen($wl)) === $wl;
                    if ($op === 'matches_regex') {
                        if ($w === '' || strlen($w) > 256 || preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', $w) === 1) { return false; }
                        if (preg_match('/(\\\\+)$/', $w, $_rm) === 1 && (strlen($_rm[1]) % 2) === 1) { return false; }
                        if (preg_match('/(?<!\\\\)(?:\\\\\\\\)*\\\\(?:[1-9]|g\{|k[<{`\x27])/', $w) === 1 || preg_match('/\(\?(?:R|0|[+-]?\d+|&[A-Za-z_][A-Za-z0-9_]*)\)/', $w) === 1) { return false; }
                        if (preg_match('/\((?:[^()]|\([^()]*\))*[*+|](?:[^()]|\([^()]*\))*\)\s*[*+?{]/', $w) === 1) { return false; }
                        $_rx = '~' . (string) preg_replace('/(?<!\\\\)((?:\\\\\\\\)*)~/', '$1\\~', $w) . '~i';
                        $_subj = strlen($s) > 16384 ? substr($s, 0, 16384) : $s;
                        $_prev_bt = ini_get('pcre.backtrack_limit');
                        @ini_set('pcre.backtrack_limit', '10000');
                        try { return @preg_match($_rx, $_subj) === 1; } finally { if ($_prev_bt !== false) { @ini_set('pcre.backtrack_limit', (string) $_prev_bt); } }
                    }
                    if ($op === 'in' || $op === 'not_in') {
                        $arr = array_map('strtolower', array_filter(preg_split('/[\s,{}]+/', $w, -1, PREG_SPLIT_NO_EMPTY) ?: []));
                        $in  = in_array($sl, $arr, true);
                        return $op === 'in' ? $in : !$in;
                    }
                    return false;
                };
                $vis_cidr_fn = static function(string $cip, string $cidr): bool {
                    $cip = trim($cip);
                    if (stripos($cip, '::ffff:') === 0) {
                        $m_c = substr($cip, 7);
                        if (filter_var($m_c, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) { $cip = $m_c; }
                    }
                    $cidr = trim($cidr);
                    if (strpos($cidr, '/') === false) {
                        if (stripos($cidr, '::ffff:') === 0) {
                            $m_sub = substr($cidr, 7);
                            if (filter_var($m_sub, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) { $cidr = $m_sub; }
                        }
                        return strtolower($cip) === strtolower($cidr);
                    }
                    [$sub, $bits_raw] = explode('/', $cidr, 2);
                    if (!ctype_digit((string) $bits_raw)) { return false; }
                    $sub = trim($sub);
                    if (stripos($sub, '::ffff:') === 0) {
                        $m_sub2 = substr($sub, 7);
                        if (filter_var($m_sub2, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) { $sub = $m_sub2; }
                    }
                    $ib = @inet_pton($cip); $sb = @inet_pton($sub);
                    if ($ib === false || $sb === false || strlen($ib) !== strlen($sb)) return false;
                    $b = (int) $bits_raw;
                    $max_b = strlen($ib) * 8;
                    if ($b < 0 || $b > $max_b) return false;
                    $f = intdiv($b, 8); $r = $b % 8;
                    if ($f > 0 && substr($ib, 0, $f) !== substr($sb, 0, $f)) return false;
                    if ($r > 0) { $m = (~((1 << (8 - $r)) - 1)) & 0xFF; if ((ord($ib[$f]) & $m) !== (ord($sb[$f]) & $m)) return false; }
                    return true;
                };
                // Rule-Precedence Model (Block-overrides-Allow):
                // Partition rules so explicit administrator Block rules execute ahead of Allow rules,
                // ensuring Allow rules can never suppress or bypass subsequent Block rules.
                $v_block_ban_rules = [];
                $v_block_rules = [];
                $v_allow_rules = [];
                foreach ($mod_rules['visual_rules_enforced'] as $v_r) {
                    $v_act_norm = strtolower(trim((string) ($v_r['action_type'] ?? 'block')));
                    if ($v_act_norm === 'allow') {
                        $v_allow_rules[] = $v_r;
                    } elseif ($v_act_norm === 'block_and_ban' || !empty($v_r['sync_cloudflare'])) {
                        $v_block_ban_rules[] = $v_r;
                    } elseif ($v_act_norm === 'block') {
                        $v_block_rules[] = $v_r;
                    }
                }
                $v_block_rules = array_merge($v_block_ban_rules, $v_block_rules);
                $v_sorted_rules = array_merge($v_block_rules, $v_allow_rules);
                foreach ($v_sorted_rules as $v_rule) {
                    $v_id = (string) ($v_rule['rule_id'] ?? 'MOD-CUSTOM');
                    if (in_array($v_id, $trusted_visual, true) || in_array($v_id, $vis_exempt_ids, true)) continue;
                    $v_action  = strtolower(trim((string) ($v_rule['action_type'] ?? 'block')));
                    if (!in_array($v_action, ['block', 'block_and_ban', 'allow'], true)) { continue; }
                    if ($mod_is_admin_user && $v_action !== 'allow') {
                        continue;
                    }
                    $v_gl      = strtoupper((string) ($v_rule['group_logic'] ?? 'OR')) === 'AND' ? 'AND' : 'OR';
                    $v_grps    = (array) ($v_rule['conditions'] ?? []);
                    $v_matched = ($v_gl === 'AND' && !empty($v_grps));
                    foreach ($v_grps as $v_grp) {
                        $v_rules_in = (array) ($v_grp['rules'] ?? []);
                        if (empty($v_rules_in)) continue;
                        $v_op  = strtoupper((string) ($v_grp['logic'] ?? 'AND')) === 'OR' ? 'OR' : 'AND';
                        $v_all = ($v_op === 'AND');
                        foreach ($v_rules_in as $vc) {
                            $vf = (string) ($vc['field'] ?? ''); $vk = (string) ($vc['key'] ?? ''); $vo = (string) ($vc['op'] ?? 'eq'); $vw = (string) ($vc['value'] ?? '');
                            $vc_ok = false;
                            if ($vf === 'http.headers') {
                                $hk = 'HTTP_' . strtoupper(str_replace('-', '_', $vk));
                                $ex = ($vk !== '' && isset($_SERVER[$hk]));
                                $vc_ok = ($vo === 'exists') ? $ex : (($vo === 'not_exists') ? !$ex : ($ex && $vis_match_op((string) $_SERVER[$hk], $vo, $vw)));
                            } elseif ($vf === 'http.request.params') {
                                $ex = ($vk !== '' && isset($_REQUEST[$vk]));
                                $vc_ok = ($vo === 'exists') ? $ex : (($vo === 'not_exists') ? !$ex : ($vo === 'is_array' ? ($ex && is_array($_REQUEST[$vk])) : ($ex && $vis_match_op(is_array($_REQUEST[$vk]) ? (string) json_encode($_REQUEST[$vk]) : (string) $_REQUEST[$vk], $vo, $vw))));
                            } elseif ($vf === 'http.upload.extension') {
                                foreach ($vis_exts as $ve) { if ($vis_match_op($ve, $vo, $vw)) { $vc_ok = true; break; } }
                            } elseif ($vf === 'ip.src') {
                                if ($vo === 'eq' || $vo === 'ne') { $vc_ok = ($vo === 'eq') ? (strtolower($ip) === strtolower(trim($vw))) : (strtolower($ip) !== strtolower(trim($vw))); }
                                else { $cs = array_filter(preg_split('/[\s,{}]+/', $vw, -1, PREG_SPLIT_NO_EMPTY) ?: []); $in_c = false; foreach ($cs as $ci) { if ($vis_cidr_fn($ip, $ci)) { $in_c = true; break; } } $vc_ok = ($vo === 'not_in_cidr') ? !$in_c : $in_c; }
                            } elseif ($vf === 'http.request.method') {
                                if ($v_action === 'allow') {
                                    $vc_ok = ($mod_raw_method === $mod_req_method) && $vis_match_op($mod_raw_method, $vo, $vw);
                                } elseif ($mod_raw_method !== $mod_req_method) {
                                    if ($vo === 'ne' || $vo === 'not_in') {
                                        $vc_ok = $vis_match_op($mod_raw_method, $vo, $vw) && $vis_match_op($mod_req_method, $vo, $vw);
                                    } else {
                                        $vc_ok = $vis_match_op($mod_raw_method, $vo, $vw) || $vis_match_op($mod_req_method, $vo, $vw);
                                    }
                                } else {
                                    $vc_ok = $vis_match_op($mod_req_method, $vo, $vw);
                                }
                                if ($v_op === 'OR' && $vc_ok) { $v_all = true; break; }
                                if ($v_op === 'AND' && !$vc_ok) { $v_all = false; break; }
                                continue;
                            } else {
                                $subj = '';
                                if ($vf === 'http.request.uri.path') $subj = $mod_clean_uri;
                                elseif ($vf === 'http.request.uri.query') $subj = $vis_query;
                                elseif ($vf === 'http.user_agent') $subj = $vis_ua;
                                elseif ($vf === 'http.referer') $subj = $vis_ref;
                                elseif ($vf === 'http.cookie') $subj = $vis_ck;
                                elseif ($vf === 'ip.geoip.country') $subj = $vis_cc;
                                elseif ($vf === 'ip.geoip.asnum') $subj = $vis_asn;
                                elseif ($vf === 'wp.ajax.action') $subj = $vis_ajax;
                                elseif ($vf === 'wp.rest.route') $subj = $vis_rest;
                                if (($vf === 'ip.geoip.country' || $vf === 'ip.geoip.asnum') && $subj === '') { $vc_ok = false; }
                                else { $vc_ok = $vis_match_op($subj, $vo, $vw); }
                            }
                            if ($v_op === 'OR' && $vc_ok) { $v_all = true; break; }
                            if ($v_op === 'AND' && !$vc_ok) { $v_all = false; break; }
                        }
                        if ($v_gl === 'AND' && !$v_all) { $v_matched = false; break; }
                        if ($v_gl === 'OR' && $v_all) { $v_matched = true; break; }
                    }
                    if ($v_matched) {
                        if ($v_action === 'allow') {
                            $v_ex = is_array($v_rule['exempt_rules'] ?? null) ? $v_rule['exempt_rules'] : [];
                            $v_clean_ex = [];
                            $v_core_ids = ['SQLI-CORE', 'RCE-EXEC', 'LFI-PATH', 'RECON-DOT', 'WAF-SQLI-INJECTION', 'WAF-PHP-CODE-INJECTION', 'WAF-XSS-ARMOR', 'WAF-LFI-INJECTION'];
                            foreach ($v_ex as $vei) {
                                if (is_string($vei)) {
                                    $vei_c = trim($vei);
                                    if ($vei_c !== '' && !in_array($vei_c, $v_core_ids, true)) { $v_clean_ex[] = $vei_c; }
                                }
                            }
                            if (empty($v_clean_ex)) {
                                $vis_allow_all_custom = true;
                                break;
                            }
                            foreach ($v_clean_ex as $vei) { $vis_exempt_ids[] = $vei;
                            }
                            continue;
                        }
                        $v_reason = 'Blocked on first match by Custom Firewall Rule (' . $v_id . ')';
                        webcare_micro_waf_block($ip, $v_id, $v_reason, $fail2ban_log);
                    }
                }
            }

            // 4. Context-Adaptive Firewall (CAF): Inactive component lockdown & verified artifact validation
            // Whitelisted URLs bypass CAF dormant component heuristics while preserving mandatory exploit signatures (Finding 1.6)
            $caf_data_file = $policy['caf_data'];
            $caf_sig_file  = $policy['caf_sig'];
            if (!$url_whitelisted && !$vis_allow_all_custom && file_exists($caf_data_file) && file_exists($caf_sig_file)) {
                $sig_content = (string) @file_get_contents($caf_sig_file, false, null, 0, 65);
                $raw_json = (string) @file_get_contents($caf_data_file, false, null, 0, 1048577);
                $expected_hmac = hash_hmac('sha256', $raw_json, $policy['caf_key']);
                // Authenticate the same bounded bytes that will be decoded.
                if (strlen($raw_json) <= 1048576 && strlen($sig_content) === 64 && hash_equals($expected_hmac, $sig_content)) {
                    $caf_rules = json_decode($raw_json, true, 64);
                    if (is_array($caf_rules) && !empty($caf_rules['lock_dormant_surface'])) {
                        // 1. Inactive plugins directory probe drop
                        $dormant_plugins = !empty($caf_rules['inactive_plugin_slugs']) && is_array($caf_rules['inactive_plugin_slugs']) ? $caf_rules['inactive_plugin_slugs'] : [];
                        if (!empty($dormant_plugins)) {
                            foreach ($dormant_plugins as $d_slug) {
                                if (strpos($target_text, '/wp-content/plugins/' . $d_slug . '/') !== false) {
                                    webcare_micro_waf_block($ip, 'WAF-CAF-DORMANT-SURFACE', 'Request targets inactive component directory (' . $d_slug . ') under CAF lockdown policy', $fail2ban_log);
                                }
                            }
                        }

                        // REST handlers may be registered dynamically. WordPress resolves namespace availability.
                        // 3. admin-ajax.php probe lockdown against dormant plugin actions (applies to all requests)
                        if (strpos($uri, 'admin-ajax.php') !== false) {
                            $ajax_action = '';
                                if (isset($_GET['action'])) {
                                    $ajax_action = trim((string) $_GET['action']);
                                } elseif (isset($_POST['action'])) {
                                    $ajax_action = trim((string) $_POST['action']);
                                }
                                if (!empty($ajax_action)) {
                                    $allowed_nopriv = !empty($caf_rules['allowed_nopriv_actions']) && is_array($caf_rules['allowed_nopriv_actions']) ? $caf_rules['allowed_nopriv_actions'] : [];
                                    if (!in_array($ajax_action, $allowed_nopriv, true)) {
                                        // Specifically verify if action belongs to a known dormant/deactivated plugin
                                        $is_dormant_action = false;
                                        if (!empty($dormant_plugins)) {
                                            foreach ($dormant_plugins as $d_slug) {
                                                $d_prefix = str_replace('-', '_', $d_slug);
                                                if (str_starts_with($ajax_action, $d_prefix . '_') || str_starts_with($ajax_action, $d_slug . '_')) {
                                                    $is_dormant_action = true;
                                                    break;
                                                }
                                            }
                                        }
                                        if ($is_dormant_action) {
                                            webcare_micro_waf_block($ip, 'WAF-CAF-DORMANT-AJAX-ACTION', 'Probe on dormant plugin AJAX action (' . htmlspecialchars(substr($ajax_action, 0, 40), ENT_QUOTES, 'UTF-8') . ')', $fail2ban_log);
                                        }
                                    }
                                }
                            }
                        }
                    }
            }

            // 5. Modular Intelligence Firewall Pre-Boot Lockdown
            // 5A. Direct script execution lockdown (Unconditionally enforced on 100% of requests, even during rescue pause)
            if (!empty($mod_rules['direct_scripts_blocked'])) {
                $clean_script_uri = ltrim($mod_clean_uri, '/\\');
                foreach ($mod_rules['direct_scripts_blocked'] as $b_script) {
                    if (str_ends_with($clean_script_uri, $b_script)) {
                        webcare_micro_waf_block($ip, 'MOD-ABSPATH-LOCKED', 'Direct HTTP execution of standalone script prohibited by Custom Rules', $fail2ban_log);
                    }
                }
            }
            if (!$mod_rescue_paused) {
                // 5B. Custom rules evaluation: explicit immediate-block rules run even on allowlisted URLs
                if (!$mod_is_admin_user && !empty($mod_rules['custom_rules_enforced'])) {
                    $mod_payload_rx = '/(?:(?:^|[^a-z_]|[\d.eE])union\\s+(?:all\\s+)?select\\b|\\bselect\\b.{1,40}\\bfrom\\b.{1,40}\\bwp_users\\b|sleep\\s*\\(\\s*\\d+\\s*\\)|benchmark\\s*\\(|<script\\b|javascript:|wp_capabilities|(?:(?:"|\'|\\b)(?:role|default_role|user_role|capabilities)\\b[^a-z0-9_]{0,20}\\badministrator\\b)|s:13:"administrator")/i';
                    $trusted_custom = is_array($mod_trusted['rule_ids'] ?? null) ? $mod_trusted['rule_ids'] : [];
                    foreach ($mod_rules['custom_rules_enforced'] as $c_rule) {
                        $c_id = (string) ($c_rule['rule_id'] ?? 'MOD-CUSTOM');
                        if (in_array($c_id, $trusted_custom, true) || in_array($c_id, $vis_exempt_ids, true)) {
                            continue;
                        }
                        $is_immediate_block = (!empty($c_rule['immediate_block']) || ((int) ($c_rule['rate_limit'] ?? 0) <= 0) || !empty($c_rule['block_uploads']));
                        if (!$is_immediate_block && ($url_whitelisted || $vis_allow_all_custom)) {
                            continue;
                        }
                        $c_uri = strtolower(trim((string) ($c_rule['target_uri'] ?? '')));
                        $c_param = strtolower(trim((string) ($c_rule['target_param'] ?? '')));
                        $c_val = strtolower(trim((string) ($c_rule['target_value'] ?? '')));
                        if ($c_uri === '' && $c_param === '') { continue; }
                        $c_rest_norm = ($mod_rest_q_match !== '') ? '/wp-json/' . ltrim($mod_rest_q_match, '/') : '';
                        $c_uri_match = ($c_uri === '') || (stripos($mod_clean_uri, $c_uri) !== false) || ($mod_rest_q_match !== '' && (stripos($mod_rest_q_match, $c_uri) !== false || stripos($c_rest_norm, $c_uri) !== false));
                        $c_methods = is_array($c_rule['methods'] ?? null) ? array_map('strtoupper', $c_rule['methods']) : [];
                        $c_method_match = empty($c_methods) || in_array($mod_req_method, $c_methods, true) || in_array($mod_raw_method, $c_methods, true);
                        $c_param_match = true;
                        if ($c_param !== '') {
                            $c_value = $preload_json_fields[$c_param] ?? $_POST[$c_param] ?? $_GET[$c_param] ?? null;
                            $c_pv = is_scalar($c_value) ? strtolower(trim((string) $c_value)) : '';
                            $c_param_match = ($c_val !== '') ? ($c_pv === $c_val) : ($c_pv !== '');
                        }
                        if ($c_uri_match && $c_method_match && $c_param_match) {
                            $c_hit_reason = '';
                            if (!empty($c_rule['block_uploads']) && !empty($_FILES)) {
                                $c_hit_reason = 'File upload blocked on protected custom endpoint (' . $c_id . ')';
                            } elseif (!empty($c_rule['immediate_block']) || ((int) ($c_rule['rate_limit'] ?? 0) <= 0)) {
                                $c_hit_reason = 'Blocked on first match by Custom Modular Rule (' . $c_id . ')';
                            } elseif (preg_match($mod_payload_rx, $preload_body_text)
                                || preg_match($mod_payload_rx, urldecode(substr($query, 0, 65536)))) {
                                $c_hit_reason = 'Suspicious payload blocked by Custom Modular Rule (' . $c_id . ')';
                            }
                            if ($c_hit_reason !== '') {
                                webcare_micro_waf_block($ip, $c_id, $c_hit_reason, $fail2ban_log);
                            }
                        }
                    }
                }
            }
            // 5C. Modular Heuristics (Gated by URL allowlists and custom allow rules)
            if (!$mod_rescue_paused && !$url_whitelisted && !$vis_allow_all_custom) {
                if (!$mod_is_admin_user && !empty($mod_rules['ajax_actions_enforced']) && strpos($mod_clean_uri_lc, 'admin-ajax.php') !== false) {
                    $ajax_act = isset($_REQUEST['action']) ? strtolower(trim((string) $_REQUEST['action'])) : '';
                    $trusted_ajax = is_array($mod_trusted['ajax_actions'] ?? null) ? $mod_trusted['ajax_actions'] : [];
                    if (!empty($ajax_act) && !in_array($ajax_act, $trusted_ajax, true) && isset($mod_rules['ajax_actions_enforced'][$ajax_act])) {
                        $mod_spec = $mod_rules['ajax_actions_enforced'][$ajax_act];
                        if (!in_array((string) ($mod_spec['rule_id'] ?? ''), $vis_exempt_ids, true) && !empty($mod_spec['block_uploads']) && !empty($_FILES)) {
                            webcare_micro_waf_block($ip, $mod_spec['rule_id'], 'File uploads prohibited on guest AJAX action (' . htmlspecialchars($ajax_act, ENT_QUOTES, 'UTF-8') . ')', $fail2ban_log);
                        }
                    }
                }
                if (!$mod_is_admin_user && !empty($mod_rules['rest_routes_enforced'])) {
                    $rest_q = $mod_rest_q_match;
                    $trusted_routes = is_array($mod_trusted['rest_routes'] ?? null) ? $mod_trusted['rest_routes'] : [];
                    foreach ($mod_rules['rest_routes_enforced'] as $r_route => $r_spec) {
                        $r_rid = (string) ($r_spec['rule_id'] ?? 'MOD-REST-GUARD');
                        if (in_array($r_rid, $vis_exempt_ids, true)) { continue; }
                        $r_route_lc = strtolower(rtrim((string) $r_route, '/'));
                        if ($r_route_lc === '' || in_array($r_route_lc, $trusted_routes, true)) {
                            continue;
                        }
                        $matches_route = (strpos($mod_clean_uri_lc, '/wp-json' . $r_route_lc) !== false) || ($rest_q !== '' && strpos(strtolower($rest_q), $r_route_lc) === 0);
                        if ($matches_route) {
                            $r_methods = is_array($r_spec['methods'] ?? null) ? array_map('strtoupper', $r_spec['methods']) : ['POST', 'PUT', 'DELETE'];
                            if (empty($r_methods) || in_array($mod_req_method, $r_methods, true) || in_array($mod_raw_method, $r_methods, true)) {
                                webcare_micro_waf_block($ip, $r_rid, 'Unauthenticated ' . $mod_req_method . ' request to permissive REST route (' . htmlspecialchars($r_route_lc, ENT_QUOTES, 'UTF-8') . ') blocked by Custom Rules', $fail2ban_log);
                            }
                        }
                    }
                }
            }

            if (!$mod_rescue_paused && !$mod_is_admin_user && !$url_whitelisted && !$vis_allow_all_custom) {
                if ($policy['block_uploads'] && !empty($_FILES) && is_array($_FILES)) {
                    $svg_items = [];
                    $svg_queue = [];
                    foreach ($_FILES as $f_entry) {
                        if (!is_array($f_entry) || !isset($f_entry['name'])) { continue; }
                        $svg_queue[] = ['name' => $f_entry['name'], 'tmp' => $f_entry['tmp_name'] ?? ''];
                    }
                    $svg_seen = 0;
                    while (!empty($svg_queue)) {
                        if ($svg_seen >= 50) {
                            webcare_micro_waf_block($ip, 'WAF-MULTIPART-FILE-COUNT-EXCEEDED', 'Multipart upload exceeds safe pre-boot file inspection limit (50)', $fail2ban_log);
                        }
                        $cur = array_shift($svg_queue);
                        if (is_array($cur['name'])) {
                            $t_arr = is_array($cur['tmp']) ? $cur['tmp'] : [];
                            foreach ($cur['name'] as $ik => $iv) {
                                $svg_queue[] = ['name' => $iv, 'tmp' => $t_arr[$ik] ?? ''];
                            }
                            continue;
                        }
                        $svg_seen++;
                        $svg_items[] = ['name' => (string) $cur['name'], 'tmp' => is_string($cur['tmp']) ? $cur['tmp'] : ''];
                    }
                    foreach ($svg_items as $s_item) {
                        $s_ext = strtolower(pathinfo($s_item['name'], PATHINFO_EXTENSION));
                        if (!in_array($s_ext, ['svg', 'svgz'], true)) { continue; }
                        $s_tmp = $s_item['tmp'];
                        if ($s_tmp === '' || !file_exists($s_tmp) || !is_readable($s_tmp)) { continue; }
                        $s_size = @filesize($s_tmp);
                        if (is_int($s_size) && $s_size > 2097152) {
                            webcare_micro_waf_block($ip, 'WAF-SVG-SIZE-LIMIT-EXCEEDED', 'SVG/SVGZ upload exceeds maximum safe pre-boot inspection budget (2 MiB)', $fail2ban_log);
                        }
                        $raw_svg = (string) @file_get_contents($s_tmp, false, null, 0, 2097153);
                        if (strlen($raw_svg) > 2097152) {
                            webcare_micro_waf_block($ip, 'WAF-SVG-SIZE-LIMIT-EXCEEDED', 'SVG/SVGZ upload exceeds maximum safe pre-boot inspection budget (2 MiB)', $fail2ban_log);
                        }
                        if ($s_ext === 'svgz') {
                            if (!function_exists('gzdecode')) {
                                webcare_micro_waf_block($ip, 'WAF-SVGZ-DECOMPRESSION-BOMB-OR-ERROR', 'SVGZ decompression unavailable at preload perimeter', $fail2ban_log);
                            }
                            $decoded_svgz = @gzdecode($raw_svg, 5242880);
                            if (!is_string($decoded_svgz) || $decoded_svgz === '') {
                                webcare_micro_waf_block($ip, 'WAF-SVGZ-DECOMPRESSION-BOMB-OR-ERROR', 'Corrupt SVGZ archive or decompression bomb detected in upload', $fail2ban_log);
                            }
                            $raw_svg = $decoded_svgz;
                        }
                        $svg_decoded = html_entity_decode($raw_svg, ENT_QUOTES | ENT_HTML5, 'UTF-8');
                        $svg_buf = ($svg_decoded !== $raw_svg) ? ($raw_svg . "\n" . $svg_decoded) : $raw_svg;
                        if (preg_match($policy['non_raster'], $svg_buf)) { webcare_micro_waf_block($ip, 'WAF-SVG-UNSUPPORTED-EMBED', 'Unsupported SVG data image', $fail2ban_log); }
                        if (stripos($svg_buf, '__HALT_COMPILER()') !== false || preg_match('/(<\\?php|<\\?=\\s*|<script\\b|javascript\\s*:|vbscript\\s*:|\\bon[a-z][a-z0-9_-]*\\s*=|<(?:handler|foreignObject|iframe|embed|object|animate|animateTransform|set)\\b|<use\\b[^>]*\\b(?:href|xlink:href)\\s*=\\s*[\x27\x22]?\\s*(?:data:|javascript:|vbscript:))/i', $svg_buf)) {
                            webcare_micro_waf_block($ip, 'WAF-POLYGLOT-UPLOAD-TRAP', 'Malicious SVG/SVGZ XSS or PHP/Phar polyglot upload intercepted', $fail2ban_log);
                        }
                    }
                }

                $mod_ua_lc = strtolower((string) ($_SERVER['HTTP_USER_AGENT'] ?? ''));
                if ($mod_ua_lc !== '') {
                    $claimed_crawl_ua = false;
                    foreach (['googlebot', 'adsbot-google', 'mediapartners-google', 'apis-google', 'google-inspectiontool', 'googleother', 'storebot-google', 'bingbot', 'adidxbot', 'applebot', 'slurp', 'duckduckbot', 'yandex', 'baiduspider', 'oai-searchbot', 'perplexitybot', 'claude-searchbot', 'ahrefsbot', 'semrushbot', 'siteauditbot', 'dotbot', 'rogerbot', 'mj12bot', 'seokicks', 'screaming frog', 'sitebulb'] as $c_sig) {
                        if (strpos($mod_ua_lc, $c_sig) !== false) {
                            $claimed_crawl_ua = true;
                            break;
                        }
                    }
                    if ($claimed_crawl_ua) {
                        $ro_method = in_array($mod_raw_method, ['GET', 'HEAD', 'OPTIONS'], true) && in_array($mod_req_method, ['GET', 'HEAD', 'OPTIONS'], true);
                        $crawl_rest_q = $mod_rest_q_match;
                        $is_form_tok_rest = (in_array($mod_raw_method, ['GET', 'POST'], true) && in_array($mod_req_method, ['GET', 'POST'], true) && strpos($mod_clean_uri_lc, '..') === false) && (
                            rtrim($mod_clean_uri_lc, '/') === '/wp-json/webcare-pro-security/v1/form-token'
                            || str_ends_with(rtrim($mod_clean_uri_lc, '/'), '/wp-json/webcare-pro-security/v1/form-token')
                            || ($crawl_rest_q !== '' && '/' . trim(strtolower($crawl_rest_q), '/') === '/webcare-pro-security/v1/form-token')
                        );
                        $q_act_lc = isset($_GET['action']) && is_string($_GET['action']) ? strtolower(trim($_GET['action'])) : '';
                        $p_act_lc = isset($_POST['action']) && is_string($_POST['action']) ? strtolower(trim($_POST['action'])) : '';
                        $has_bad_act_type = (isset($_GET['action']) && !is_string($_GET['action'])) || (isset($_POST['action']) && !is_string($_POST['action']));
                        $is_form_tok_ajax = !$has_bad_act_type && $mod_raw_method === 'POST' && $mod_req_method === 'POST'
                            && strpos($mod_clean_uri_lc, '..') === false
                            && ($mod_clean_uri_lc === '/wp-admin/admin-ajax.php' || str_ends_with($mod_clean_uri_lc, '/wp-admin/admin-ajax.php'))
                            && ($q_act_lc === '' || $p_act_lc === '' || $q_act_lc === $p_act_lc)
                            && (($p_act_lc !== '' ? $p_act_lc : $q_act_lc) === 'webcare_form_token');
                        $is_crawler_forbidden = !($is_form_tok_rest || $is_form_tok_ajax) && (!$ro_method
                            || $mod_clean_uri_lc === '/wp-admin'
                            || strpos($mod_clean_uri_lc, '/wp-admin/') !== false
                            || (bool) preg_match('#/(?:wp-login|wp-register|wp-signup|wp-activate|xmlrpc|wp-comments-post|wp-trackback)\\.php$#i', $mod_clean_uri_lc)
                            || (strpos($mod_clean_uri_lc, '/checkout') !== false && (!$ro_method || $query !== ''))
                            || (strpos($mod_clean_uri_lc, '/cart') !== false && (!$ro_method || $query !== ''))
                            || (strpos($mod_clean_uri_lc, '/my-account') !== false && (!$ro_method || $query !== ''))
                            || (bool) preg_match('/(?:^|&)(?:action=(?:register|lostpassword|retrievepassword|resetpass|rp|login|logout)|wc-ajax=|add-to-cart=|remove_item=)/i', $query));
                        if ($is_crawler_forbidden) {
                            webcare_micro_waf_block($ip, 'BOT-CRAWLER-MUTATION-BLOCKED', 'Crawler restricted to read-only public URLs; state-mutating or login/checkout request blocked', $fail2ban_log);
                        }
                    }
                }
            }

            foreach ($signatures as $rule_id => $sig) {
                if ($rule_id === 'RECON-DOT' && str_starts_with($mod_clean_uri, '/wp-json/webcare-pro-security/v1/') && strpos($mod_clean_uri, '..') === false) { continue; }
                if (preg_match($sig['pattern'], $target_text)) {
                    webcare_micro_waf_block($ip, $rule_id, $sig['desc'], $fail2ban_log);
                }
            }
        })();
    } catch (\Throwable $e) {
        // Do not expose local paths or request data in the server log.
        define('WEBCAREPRO_PRELOAD_ERROR', true);
    }

})();

// The host owns this chain independently of the plugin and its policy, including during recovery.
$webcareHostChain = getenv('WEBCARE_PRELOAD_CHAIN', true);
if ($webcareHostChain && str_starts_with($webcareHostChain, '/') && str_ends_with($webcareHostChain, '.php')
    && realpath($webcareHostChain) === $webcareHostChain && $webcareHostChain !== __FILE__
    && is_file($webcareHostChain) && is_readable($webcareHostChain)) {
    require_once $webcareHostChain;
}
unset($webcareHostChain);
