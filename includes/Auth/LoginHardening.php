<?php
declare(strict_types=1);

namespace WebCareProScanner\Auth;

use WebCareProScanner\Firewall\AdaptiveRateLimiter;
use WebCareProScanner\Firewall\BotReconDefense;
use WebCareProScanner\Firewall\Core\ClientIpResolver;
use WebCareProScanner\Firewall\FirewallEngine;
use WebCareProScanner\Security\SecretVault;
use WebCareProScanner\System\SettingsManager;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Login Hardening & Brute Force Defense Service
 *
 * Intercepts failed login attempts, tracks client IP frequency,
 * enforces automatic lockouts, and blocks brute-force credentials stuffing.
 */
class LoginHardening {

    const OPTION_LOCKOUTS            = 'webcareproscan_login_lockouts';
    const TRANSIENT_FAIL_PREFIX      = 'webcareproscan_lgn_fail_';
    const TRANSIENT_LOCKOUT_PREFIX   = 'webcareproscan_lgn_lock_';
    const TRANSIENT_IP_USERS_PREFIX  = 'webcareproscan_lgn_ipusers_';
    const TRANSIENT_USER_SPRAY_IP    = 'webcareproscan_lgn_uspray_';
    const TRANSIENT_USER_POW_ACTIVE  = 'webcareproscan_lgn_upow_';
    const TRANSIENT_IP_POW_ACTIVE    = 'webcareproscan_lgn_ippow_';

    /**
     * Initialize login hardening hooks
     */
    public static function init() {
        // Run lockout and spray PoW before wp_authenticate_username_password (priority 20) to stop brute-force CPU & credential oracles.
        add_filter('authenticate', [__CLASS__, 'check_ip_lockout'], 5, 3);
        add_filter('authenticate', [__CLASS__, 'check_distributed_spray_pow'], 6, 3);

        // Record failed attempt with failure context ($error)
        add_action('wp_login_failed', [__CLASS__, 'record_failed_attempt'], 10, 2);

        // Reset failed attempt count on successful login
        add_action('wp_login', [__CLASS__, 'record_successful_login'], 10, 2);

        // Real-time Rogue Admin & Elevated Privilege Monitor
        add_action('user_register', [__CLASS__, 'on_user_registered']);
        add_action('set_user_role', [__CLASS__, 'on_user_role_changed'], 10, 3);

        // Administrator Password Reset & Profile Password Change Monitor
        add_action('password_reset', [__CLASS__, 'on_password_reset'], 10, 2);
        add_action('profile_update', [__CLASS__, 'on_profile_update'], 10, 2);
    }

    /**
     * Check if client IP is currently locked out
     */
    public static function check_ip_lockout($user, $username, $password) {
        $settings = SettingsManager::get_settings();
        if (empty($settings['login_hardening_enabled']) || $user instanceof \WP_User || !is_string($username) || trim($username) === '') {
            return $user;
        }

        $ip = FirewallEngine::get_client_ip();

        // Unverified Cloudflare edge peer IPs must NEVER become shared visitor lockout identities.
        if (class_exists(ClientIpResolver::class) && ClientIpResolver::is_unverified_cloudflare_peer($ip)) {
            return $user;
        }

        // Check user IP whitelist
        if (!empty($settings['waf_whitelisted_ips']) && FirewallEngine::is_ip_whitelisted($ip, $settings['waf_whitelisted_ips'])) {
            return $user;
        }

        // Check per-IP atomic transient first (avoids option-row race/bloat under brute-force floods)
        $now      = time();
        $lock_key = self::TRANSIENT_LOCKOUT_PREFIX . md5(self::lockout_scope($ip, $username));
        $lockout  = get_transient($lock_key);

        if (is_array($lockout) && !empty($lockout['expires_at'])) {
            if ((int) $lockout['expires_at'] > $now) {
                $remaining_mins = max(1, (int) ceil(((int) $lockout['expires_at'] - $now) / 60));

                return new \WP_Error(
                    'webcareproscan_ip_locked',
                    sprintf(
                        /* translators: 1: IP address, 2: remaining minutes */
                        __('<strong>Access Blocked:</strong> Too many failed login attempts from your IP (%1$s). You are temporarily locked out for security. Please try again in %2$d minute(s).', 'webcare-pro-security'),
                        esc_html($ip),
                        $remaining_mins
                    )
                );
            } else {
                // Lockout expired, clean up
                delete_transient($lock_key);
            }
        }

        return $user;
    }

    private static function lockout_scope(string $ip, string $username): string {
        return $ip . '|' . strtolower(trim($username));
    }

    /**
     * Identify pre-password form/CAPTCHA validation errors (empty fields, reCAPTCHA, Turnstile, hCaptcha)
     * that must not increment brute-force password failure counters or lock out shoppers.
     */
    public static function is_non_credential_validation_error(mixed $error): bool {
        if (!($error instanceof \WP_Error)) {
            return false;
        }

        $codes = array_map('strtolower', array_map('strval', $error->get_error_codes()));
        foreach (['incorrect_password', 'invalid_username', 'invalid_email', 'authentication_failed', 'invalidcombo'] as $cred_code) {
            if (in_array($cred_code, $codes, true)) {
                return false;
            }
        }

        foreach ($codes as $code) {
            if ($code === 'empty_username' || $code === 'empty_password') {
                return true;
            }
            if (preg_match('/(?:captcha|recaptcha|turnstile|hcaptcha|cf_turnstile)/i', $code) === 1) {
                return true;
            }
        }

        $message = (string) $error->get_error_message();
        return $message !== '' && preg_match('/\b(?:recaptcha|turnstile|hcaptcha|captcha)\b/i', $message) === 1;
    }

    /**
     * Record a failed login attempt
     *
     * @param string                $username The attempted username or email.
     * @param \WP_Error|mixed|null  $error    The authentication failure error object if passed by core/plugins.
     */
    public static function record_failed_attempt(string $username, $error = null) {
        // Short-circuit honeypot username blocks before running WP password check or logging WAF-AUTH-FAILED
        if (class_exists('\\WebCareProScanner\\Firewall\\FirewallEngine') && !empty(\WebCareProScanner\Firewall\FirewallEngine::$honeypot_auth_blocked)) {
            \WebCareProScanner\Firewall\FirewallEngine::$honeypot_auth_blocked = false;
            return;
        }

        if ($error instanceof \WP_Error && $error->get_error_code() === 'webcare_honeypot_username') {
            return;
        }

        if (self::is_non_credential_validation_error($error)) {
            return;
        }
        if (trim($username) === '' || ($error instanceof \WP_Error && $error->get_error_code() === 'webcareproscan_ip_locked')) {
            return;
        }

        $settings = SettingsManager::get_settings();
        if (empty($settings['login_hardening_enabled'])) {
            return;
        }

        $ip = FirewallEngine::get_client_ip();

        // Unverified Cloudflare edge peer IPs must NEVER trigger per-IP lockouts across unrelated visitors.
        if (class_exists(ClientIpResolver::class) && ClientIpResolver::is_unverified_cloudflare_peer($ip)) {
            if (!empty($settings['login_spray_defense_enabled'] ?? true) && trim($username) !== '') {
                self::record_spray_correlation($ip, $username, $settings);
            }
            return;
        }

        // Check if IP is whitelisted (whitelisted IPs bypass login brute force lockouts with telemetry)
        if (!empty($settings['waf_whitelisted_ips']) && FirewallEngine::is_ip_whitelisted($ip, $settings['waf_whitelisted_ips'])) {
            $log_telemetry = isset($settings['waf_whitelist_log_telemetry']) ? !empty($settings['waf_whitelist_log_telemetry']) : true;
            if ($log_telemetry) {
                $attempts = AdaptiveRateLimiter::increment_counter_atomic('login_fail', $ip, 3600, 1);
                if ($attempts === null) {
                    return;
                }
                $max_retries = (int) ($settings['login_max_retries'] ?? 5);
                if ($attempts >= $max_retries) {
                    FirewallEngine::log_incident([
                        'id'          => 'WAF-LOGIN-BRUTEFORCE-BYPASS',
                        'name'        => 'Login Brute Force Threshold Exceeded (Bypassed)',
                        'category'    => 'Brute Force & Auth Armor',
                        'description' => sprintf('Failed login threshold exceeded (%d attempts for user "%s") [Bypassed via IP Whitelist].', $attempts, esc_html($username)),
                        'payload'     => "User: {$username} Attempts: {$attempts} IP: {$ip}",
                    ], 'bypassed');
                }
            }
            return;
        }

        $max_retries      = max(2, (int) ($settings['login_max_retries'] ?? 5));
        $lockout_duration = (int) ($settings['login_lockout_duration'] ?? 15); // in minutes
        $lockout_seconds  = max(60, $lockout_duration * 60);

        $scope = self::lockout_scope($ip, $username);
        $attempts = AdaptiveRateLimiter::increment_counter_atomic('login_fail', $scope, 3600, 1);
        if ($attempts === null) {
            return;
        }

        // Determine specific failure diagnosis (wrong password vs non-existent account)
        $reason_label = __('Unknown failure reason', 'webcare-pro-security');
        $error_code   = '';
        if ($error instanceof \WP_Error) {
            $error_code = (string) $error->get_error_code();
            switch ($error_code) {
                case 'incorrect_password':
                    $reason_label = __('Incorrect password (account exists)', 'webcare-pro-security');
                    break;
                case 'invalid_username':
                    $reason_label = __('Unknown username (account does not exist)', 'webcare-pro-security');
                    break;
                case 'invalid_email':
                    $reason_label = __('Unknown email address (account does not exist)', 'webcare-pro-security');
                    break;
                case 'empty_password':
                    $reason_label = __('Empty password submitted', 'webcare-pro-security');
                    break;
                case 'empty_username':
                    $reason_label = __('Empty username submitted', 'webcare-pro-security');
                    break;
                default:
                    $custom_msg   = sanitize_text_field($error->get_error_message());
                    $reason_label = !empty($custom_msg) ? $custom_msg : $error_code;
                    break;
            }
        } else {
            // Fallback user existence check when caller does not provide WP_Error
            $is_email_addr = function_exists('is_email') ? (bool) is_email($username) : (filter_var($username, FILTER_VALIDATE_EMAIL) !== false);
            $user_exists   = function_exists('get_user_by')
                ? (bool) get_user_by($is_email_addr ? 'email' : 'login', $username)
                : false;
            if ($user_exists) {
                $reason_label = __('Incorrect credentials (account exists)', 'webcare-pro-security');
            } else {
                $reason_label = __('Unknown identity (account does not exist)', 'webcare-pro-security');
            }
        }

        // Record global cross-IP authentication failure AFTER $reason_label is resolved
        if (class_exists('\\WebCareProScanner\\Firewall\\DistributedVelocityShield')) {
            \WebCareProScanner\Firewall\DistributedVelocityShield::record_auth_failure($ip, $username, $reason_label);
        }

        // Correlate per-IP unique usernames and cross-IP distributed spray targeting this username
        $spray_res = ['ip_pow' => false, 'net_pow' => false, 'username_pow' => false];
        if (!empty($settings['login_spray_defense_enabled'] ?? true) && trim($username) !== '') {
            $spray_res = self::record_spray_correlation($ip, $username, $settings);
        }

        // Action taken: failed attempt monitored vs locked out threshold
        $action_taken = ($attempts >= $max_retries) ? 'blocked' : 'failed';

        // Stream individual failed login attempt to WAF Forensic Incident Log
        if (class_exists('\\WebCareProScanner\\Firewall\\FirewallEngine')) {
            \WebCareProScanner\Firewall\FirewallEngine::log_incident([
                'id'               => 'WAF-AUTH-FAILED',
                'name'             => 'Failed Authentication Attempt',
                'category'         => 'authentication',
                'description'      => sprintf(
                    /* translators: 1: attempted username, 2: attempt count, 3: specific failure reason */
                    __('Failed authentication for "%1$s" (attempt %2$d): %3$s.', 'webcare-pro-security'),
                    sanitize_user($username),
                    $attempts,
                    $reason_label
                ),
                'payload'          => sprintf('User: %s (Attempt %d) | Reason: %s', $username, $attempts, $reason_label),
                'username'         => sanitize_user($username),
                'is_authenticated' => false,
            ], $action_taken);
        }

        if ($attempts >= $max_retries) {
            // Store per-IP lockout in dedicated key with TTL AND bounded summary index
            $now = time();
            $lock_entry = [
                'ip'          => $ip,
                'attempts'    => $attempts,
                'username'    => sanitize_user($username),
                'blocked_at'  => gmdate('Y-m-d H:i:s', $now),
                'expires_at'  => $now + $lockout_seconds,
                'user_agent'  => isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '',
            ];

            set_transient(self::TRANSIENT_LOCKOUT_PREFIX . md5($scope), $lock_entry, $lockout_seconds);

            $lockouts = (array) get_option(self::OPTION_LOCKOUTS, []);
            $lockouts[$scope] = $lock_entry;
            if (count($lockouts) > 500) {
                $lockouts = array_slice($lockouts, -500, 500, true);
            }

            \WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::update_internal_option(self::OPTION_LOCKOUTS, $lockouts, false);
            AdaptiveRateLimiter::delete_counter_atomic('login_fail', $scope);

            // Log security incident to WAF Forensic incident log
            if (class_exists('\\WebCareProScanner\\Firewall\\FirewallEngine')) {
                \WebCareProScanner\Firewall\FirewallEngine::log_incident([
                    'id'          => 'WAF-LOGIN-BRUTEFORCE',
                    'name'        => 'Login Brute-Force Rate Limiter',
                    'category'    => 'Brute Force & Auth Armor',
                    'description' => sprintf(
                        /* translators: 1: IP address, 2: attempt count, 3: username */
                        __('IP %1$s locked out for %2$d failed login attempts targeting user "%3$s".', 'webcare-pro-security'),
                        $ip,
                        $attempts,
                        sanitize_user($username)
                    ),
                    'payload'     => "User: {$username} Attempts: {$attempts} IP: {$ip}",
                ], 'blocked');
            }

            // Trigger audit log if available (internal audit log file)
            if (class_exists('\\WebCareProScanner\\System\\AuditLogger')) {
                \WebCareProScanner\System\AuditLogger::log_event(
                    'login_lockout',
                    sprintf(
                        /* translators: 1: IP address, 2: attempt count, 3: username */
                        __('IP %1$s temporarily locked out after %2$d failed login attempts for user "%3$s".', 'webcare-pro-security'),
                        $ip,
                        $attempts,
                        $username
                    )
                );
            }

            // Trigger granular notification via NotificationDispatcher
            if (class_exists('\\WebCareProScanner\\Notifications\\NotificationDispatcher')) {
                \WebCareProScanner\Notifications\NotificationDispatcher::trigger('auth_bruteforce_lockout', [
                    'severity' => 'high',
                    'message'  => sprintf(
                        /* translators: 1: attacker IP, 2: attempt count, 3: username */
                        __('Brute-force defense locked out IP "%1$s" after %2$d consecutive login failures targeting username "%3$s".', 'webcare-pro-security'),
                        $ip,
                        $attempts,
                        $username
                    ),
                    'details'  => [
                        'attacker_ip'      => $ip,
                        'target_username'  => $username,
                        'failed_attempts'  => $attempts,
                        'lockout_duration' => $lockout_duration . ' minutes',
                    ],
                ]);
            }

            // Keep single-account failed logins scoped to the authentication lockout layer so mistyping a password
            // never locks a customer out of the entire storefront via Cloudflare Edge IP bans.
            // Escalate to sitewide Cloudflare Edge ban ONLY on multi-username credential stuffing / XML-RPC abuse.
            $is_active_shopper = class_exists('\\WebCareProScanner\\Firewall\\Core\\CommerceSessionGuard') && \WebCareProScanner\Firewall\Core\CommerceSessionGuard::has_active_shopper_session();
            $is_spray_or_xmlrpc = !empty($spray_res['ip_pow']) || (defined('XMLRPC_REQUEST') && XMLRPC_REQUEST);
            if (!$is_active_shopper && $is_spray_or_xmlrpc && !empty($settings['cloudflare_auto_sync_bans']) && class_exists('\\WebCareProScanner\\Firewall\\FirewallEngine')) {
                $incident_id = 'WEBCARE-' . strtoupper(substr(md5($ip . microtime(true)), 0, 8));
                \WebCareProScanner\Firewall\FirewallEngine::add_blocked_ip(
                    $ip,
                    sprintf('Brute Force Lockout: %d failed logins targeting "%s"', (int) $attempts, sanitize_user((string) $username, true)),
                    max(300, ((int) $lockout_duration) * 60),
                    'WAF-AUTH-BRUTE-FORCE',
                    'Login Brute-Force Lockout',
                    'Identity Defense',
                    $incident_id
                );

                if (class_exists('\\WebCareProScanner\\Notifications\\NotificationDispatcher')) {
                    \WebCareProScanner\Notifications\NotificationDispatcher::trigger('auth_cf_edge_ban_synced', [
                        'severity' => 'info',
                        'message'  => sprintf(
                            /* translators: %s: banned IP address */
                            __('Attacker IP "%s" was escalated and synchronized to Cloudflare Edge IP Access Rules.', 'webcare-pro-security'),
                            $ip
                        ),
                        'details'  => [
                            'banned_ip' => $ip,
                            'reason'    => "Brute force lockout ({$attempts} attempts)",
                        ],
                    ]);
                }
            }
        }
    }

    /**
     * Reset attempt counter on valid login and record successful authentication in WAF logs
     */
    public static function record_successful_login(string $user_login, $user) {
        $ip = FirewallEngine::get_client_ip();
        $scope = self::lockout_scope($ip, $user_login);
        delete_transient(self::TRANSIENT_LOCKOUT_PREFIX . md5($scope));
        AdaptiveRateLimiter::delete_counter_atomic('login_fail', $scope);

        // Stream successful login to WAF Forensic Incident Log
        if (class_exists('\\WebCareProScanner\\Firewall\\FirewallEngine')) {
            $user_obj = ($user instanceof \WP_User) ? $user : get_user_by('login', $user_login);
            $roles = ($user_obj instanceof \WP_User) ? (array) $user_obj->roles : [];
            $role_label = !empty($roles) ? reset($roles) : 'user';
            $user_id = ($user_obj instanceof \WP_User) ? (int) $user_obj->ID : 0;

            \WebCareProScanner\Firewall\FirewallEngine::log_incident([
                'id'               => 'WAF-AUTH-SUCCESS',
                'name'             => 'Successful User Authentication',
                'category'         => 'authentication',
                'description'      => sprintf(
                    /* translators: 1: username, 2: role */
                    __('User "%1$s" (%2$s) authenticated successfully.', 'webcare-pro-security'),
                    sanitize_user($user_login),
                    sanitize_key($role_label)
                ),
                'payload'          => sprintf('User: %s Role: %s ID: %d', $user_login, $role_label, $user_id),
                'username'         => sanitize_user($user_login),
                'user_role'        => sanitize_key($role_label),
                'user_id'          => $user_id,
                'is_authenticated' => true,
            ], 'allowed');

            // Granular Alert: If an administrator authenticated, trigger immediate notification
            if (in_array('administrator', $roles, true) && class_exists('\\WebCareProScanner\\Notifications\\NotificationDispatcher')) {
                $user_agent = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : 'Unknown';
                \WebCareProScanner\Notifications\NotificationDispatcher::trigger('auth_admin_login', [
                    'severity' => 'info',
                    'message'  => sprintf(
                        /* translators: 1: admin username, 2: client IP address */
                        __('Administrator user "%1$s" logged in successfully from IP %2$s.', 'webcare-pro-security'),
                        sanitize_user($user_login),
                        $ip
                    ),
                    'details'  => [
                        'username'     => sanitize_user($user_login),
                        'role'         => 'Administrator',
                        'user_id'      => $user_id,
                        'ip_address'   => $ip,
                        'user_agent'   => substr($user_agent, 0, 160),
                        'login_time'   => current_time('mysql'),
                    ],
                ]);
            }
        }
    }

    /**
     * Get list of currently locked out IPs
     */
    public static function get_locked_ips(): array {
        $lockouts = get_option(self::OPTION_LOCKOUTS, []);
        if (!is_array($lockouts)) {
            return [];
        }

        // Clean expired lockouts
        $now     = time();
        $cleaned = [];
        $changed = false;

        foreach ($lockouts as $ip => $data) {
            if (isset($data['expires_at']) && $data['expires_at'] > $now) {
                $cleaned[$ip] = $data;
            } else {
                $changed = true;
            }
        }

        if ($changed) {
            \WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::update_internal_option(self::OPTION_LOCKOUTS, $cleaned, false);
        }

        $by_ip = [];
        foreach ($cleaned as $key => $entry) {
            $ip = (string) ($entry['ip'] ?? $key);
            if (($by_ip[$ip]['expires_at'] ?? 0) < $entry['expires_at']) {
                $by_ip[$ip] = $entry;
            }
        }
        return $by_ip;
    }

    /**
     * Unlock a specific IP address
     */
    public static function unlock_ip(string $ip): bool {
        $ip = trim($ip);
        delete_transient(self::TRANSIENT_LOCKOUT_PREFIX . md5($ip));
        delete_transient(self::TRANSIENT_FAIL_PREFIX . md5($ip));
        AdaptiveRateLimiter::delete_counter_atomic('login_fail', $ip);
        $lockouts = get_option(self::OPTION_LOCKOUTS, []);
        if (is_array($lockouts)) {
            foreach ($lockouts as $scope => $entry) {
                if (($entry['ip'] ?? $scope) === $ip) {
                    delete_transient(self::TRANSIENT_LOCKOUT_PREFIX . md5($scope));
                    AdaptiveRateLimiter::delete_counter_atomic('login_fail', $scope);
                    unset($lockouts[$scope]);
                }
            }
            \WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::update_internal_option(self::OPTION_LOCKOUTS, $lockouts, false);
            return true;
        }
        return true;
    }

    /**
     * Unlock all locked IPs
     */
    public static function clear_all_lockouts(): bool {
        foreach (array_keys((array) get_option(self::OPTION_LOCKOUTS, [])) as $scope) {
            delete_transient(self::TRANSIENT_LOCKOUT_PREFIX . md5((string) $scope));
        }
        update_option(self::OPTION_LOCKOUTS, [], false);
        return true;
    }

    /**
     * Get lockout statistics
     */
    public static function get_stats(): array {
        $locked = self::get_locked_ips();
        return [
            'total_locked' => count($locked),
            'locked_ips'   => array_values($locked),
        ];
    }

    /**
     * Hook: Detect newly registered Administrator accounts
     */
    public static function on_user_registered($user_id): void {
        $user = get_userdata($user_id);
        if ($user && in_array('administrator', (array) $user->roles, true)) {
            if (class_exists('\\WebCareProScanner\\Notifications\\NotificationDispatcher')) {
                \WebCareProScanner\Notifications\NotificationDispatcher::trigger('auth_rogue_admin_created', [
                    'severity' => 'critical',
                    'message'  => sprintf(
                        /* translators: 1: username, 2: email */
                        __('A new user account with Administrator privileges was registered: "%1$s" (%2$s).', 'webcare-pro-security'),
                        $user->user_login,
                        $user->user_email
                    ),
                    'details'  => [
                        'user_id'    => $user_id,
                        'user_login' => $user->user_login,
                        'user_email' => $user->user_email,
                        'created_at' => current_time('mysql'),
                        'ip_address' => FirewallEngine::get_client_ip(),
                    ],
                ]);
            }
        }
    }

    /**
     * Hook: Detect user privilege escalation to Administrator
     */
    public static function on_user_role_changed($user_id, $role, $old_roles): void {
        if ($role === 'administrator' && !in_array('administrator', (array) $old_roles, true)) {
            if (class_exists('\\WebCareProScanner\\Notifications\\NotificationDispatcher')) {
                $user = get_userdata($user_id);
                \WebCareProScanner\Notifications\NotificationDispatcher::trigger('auth_rogue_admin_created', [
                    'severity' => 'critical',
                    'message'  => sprintf(
                        /* translators: %s: username */
                        __('Existing user "%s" was promoted to Administrator role.', 'webcare-pro-security'),
                        $user ? $user->user_login : 'user #' . $user_id
                    ),
                    'details'  => [
                        'user_id'    => $user_id,
                        'user_login' => $user ? $user->user_login : 'user_' . $user_id,
                        'old_roles'  => implode(', ', (array) $old_roles),
                        'new_role'   => $role,
                        'promoted_at'=> current_time('mysql'),
                        'ip_address' => FirewallEngine::get_client_ip(),
                    ],
                ]);
            }
        }
    }

    /**
     * Hook: Detect password resets initiated via recovery link or WP-CLI/REST
     *
     * @param \WP_User|mixed $user
     * @param string $new_pass
     */
    public static function on_password_reset($user, $new_pass = ''): void {
        if (!($user instanceof \WP_User)) {
            return;
        }

        $is_admin = in_array('administrator', (array) $user->roles, true);
        if (!$is_admin) {
            return;
        }

        if (class_exists('\\WebCareProScanner\\Notifications\\NotificationDispatcher')) {
            $ip = FirewallEngine::get_client_ip();
            $user_agent = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : 'Unknown';

            \WebCareProScanner\Notifications\NotificationDispatcher::trigger('auth_admin_password_reset', [
                'severity' => 'high',
                'message'  => sprintf(
                    /* translators: 1: admin username, 2: client IP address */
                    __('Administrator password was successfully reset for user "%1$s" from IP %2$s.', 'webcare-pro-security'),
                    $user->user_login,
                    $ip
                ),
                'details'  => [
                    'admin_user' => $user->user_login,
                    'user_email' => $user->user_email,
                    'user_id'    => $user->ID,
                    'action'     => 'Password Reset (Recovery Flow)',
                    'ip_address' => $ip,
                    'user_agent' => substr($user_agent, 0, 160),
                    'reset_at'   => current_time('mysql'),
                ],
            ]);
        }
    }

    /**
     * Hook: Detect password changes made directly inside wp-admin user profile edit screen
     *
     * @param int $user_id
     * @param \WP_User|null $old_user_data
     */
    public static function on_profile_update(int $user_id, $old_user_data = null): void {
        $user = get_userdata($user_id);
        if (!$user || !in_array('administrator', (array) $user->roles, true)) {
            return;
        }

        // Check if user_pass hash changed between updates
        if ($old_user_data && isset($old_user_data->user_pass) && $old_user_data->user_pass !== $user->user_pass) {
            if (class_exists('\\WebCareProScanner\\Notifications\\NotificationDispatcher')) {
                $ip = FirewallEngine::get_client_ip();
                $current_user = wp_get_current_user();
                $editor_name = ($current_user && $current_user->ID) ? $current_user->user_login : 'system/external';
                $user_agent = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : 'Unknown';

                \WebCareProScanner\Notifications\NotificationDispatcher::trigger('auth_admin_password_reset', [
                    'severity' => 'high',
                    'message'  => sprintf(
                        /* translators: 1: admin username, 2: editor username, 3: client IP address */
                        __('Administrator password for "%1$s" was updated by "%2$s" from IP %3$s.', 'webcare-pro-security'),
                        $user->user_login,
                        $editor_name,
                        $ip
                    ),
                    'details'  => [
                        'admin_user' => $user->user_login,
                        'user_email' => $user->user_email,
                        'user_id'    => $user->ID,
                        'updated_by' => $editor_name,
                        'action'     => 'Profile Password Update',
                        'ip_address' => $ip,
                        'user_agent' => substr($user_agent, 0, 160),
                        'updated_at' => current_time('mysql'),
                    ],
                ]);
            }
        }
    }

    /**
     * Enforce username-scoped & unique-username stuffing WebCrypto PoW before password hashing.
     * Preserves legitimate owners (who solve PoW via browser) and never locks out accounts globally.
     */
    public static function check_distributed_spray_pow($user, $username, $password) {
        $settings = SettingsManager::get_settings();
        if (empty($settings['login_hardening_enabled']) || empty($settings['login_spray_defense_enabled'] ?? true)) {
            return $user;
        }

        $raw_user = is_string($username) ? trim($username) : '';
        if ($raw_user === '') {
            return $user;
        }

        $ip = FirewallEngine::get_client_ip();
        if (function_exists('apply_filters') && (bool) apply_filters('webcareproscan_spray_exempt_ip', false, $ip, $raw_user)) {
            return $user;
        }
        if (!empty($settings['waf_whitelisted_ips']) && FirewallEngine::is_ip_whitelisted($ip, $settings['waf_whitelisted_ips'])) {
            return $user;
        }

        $spray_state = self::is_spray_pow_required_for($raw_user, $ip);
        if (empty($spray_state['required'])) {
            return $user;
        }

        $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash((string) $_SERVER['HTTP_USER_AGENT'])) : '';
        if (class_exists(BotReconDefense::class)) {
            if (BotReconDefense::has_valid_clearance_cookie($ip, $ua) || BotReconDefense::verify_and_clear_pow_header($ip, $ua)) {
                return $user;
            }

            // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Interactive WebCrypto PoW login challenge verification
            if (isset($_POST['webcare_pow_challenge'], $_POST['webcare_pow_nonce'])) {
                // phpcs:ignore WordPress.Security.NonceVerification.Missing
                $challenge = sanitize_text_field(wp_unslash((string) $_POST['webcare_pow_challenge']));
                // phpcs:ignore WordPress.Security.NonceVerification.Missing
                $nonce = sanitize_text_field(wp_unslash((string) $_POST['webcare_pow_nonce']));
                if (BotReconDefense::verify_pow_solution($challenge, $nonce, $ip, $ua)) {
                    BotReconDefense::issue_clearance_cookie($ip, $ua);
                    return $user;
                }
            }

            $uri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash((string) $_SERVER['REQUEST_URI'])) : '';
            $is_testing = defined('WEBCAREPROSCAN_TESTING') && WEBCAREPROSCAN_TESTING;
            $is_api     = (defined('XMLRPC_REQUEST') && XMLRPC_REQUEST) || (defined('REST_REQUEST') && REST_REQUEST);
            if (!$is_testing && !$is_api && str_contains($uri, 'wp-login.php')) {
                BotReconDefense::render_webcrypto_challenge($ip, $ua);
            }
        }

        return new \WP_Error(
            'webcareproscan_spray_pow_required',
            esc_html__('Security verification required due to unusual password-spray activity targeting this account. Please complete the browser verification check to sign in.', 'webcare-pro-security'),
            [
                'status' => 429,
                'scope'  => $spray_state['scope'],
            ]
        );
    }

    /**
     * Correlate failed logins across two axes without cross-banning shared NATs or locking out valid owners:
     * 1) Unique usernames attempted per IP / IPv6 /64 subnet (credential-stuffing detection)
     * 2) Distinct source networks failing against a single username (distributed password-spray detection)
     *
     * @param array<string, mixed> $settings
     * @return array{ip_pow: bool, net_pow: bool, username_pow: bool}
     */
    public static function record_spray_correlation(string $ip, string $username, array $settings = []): array {
        if (empty($settings)) {
            $settings = SettingsManager::get_settings();
        }

        $norm_user = strtolower(trim(sanitize_user($username, true)));
        if ($norm_user === '') {
            return ['ip_pow' => false, 'net_pow' => false, 'username_pow' => false];
        }
        if (function_exists('apply_filters') && (bool) apply_filters('webcareproscan_spray_exempt_ip', false, $ip, $norm_user)) {
            return ['ip_pow' => false, 'net_pow' => false, 'username_pow' => false];
        }

        $hmac_key  = self::get_spray_hmac_key();
        $user_hash = substr(hash_hmac('sha256', 'u:' . $norm_user, $hmac_key), 0, 20);
        $ip_hash   = substr(hash_hmac('sha256', 'ip:' . $ip, $hmac_key), 0, 16);
        $net_id    = (str_contains($ip, ':') && class_exists(ClientIpResolver::class))
            ? (ClientIpResolver::get_bucket_ip($ip) ?: $ip)
            : $ip;
        $net_hash  = substr(hash_hmac('sha256', 'net:' . $net_id, $hmac_key), 0, 16);

        $now           = time();
        $ip_window     = 900;  // 15m unique-username stuffing window
        $user_window   = 1800; // 30m distributed spray window
        $unique_thresh = max(3, (int) ($settings['login_spray_unique_users_threshold'] ?? 6));
        $dist_thresh   = max(2, (int) ($settings['login_spray_dist_ips_threshold'] ?? 3));
        $fail_thresh   = max($dist_thresh + 1, (int) ($settings['login_max_retries'] ?? 5));

        if (function_exists('apply_filters')) {
            $filtered = apply_filters('webcareproscan_spray_thresholds', [
                'unique_users' => $unique_thresh,
                'dist_ips'     => $dist_thresh,
                'dist_fails'   => $fail_thresh,
            ], $norm_user, $ip);
            if (is_array($filtered)) {
                $unique_thresh = max(3, (int) ($filtered['unique_users'] ?? $unique_thresh));
                $dist_thresh   = max(2, (int) ($filtered['dist_ips'] ?? $dist_thresh));
                $fail_thresh   = max($dist_thresh + 1, (int) ($filtered['dist_fails'] ?? $fail_thresh));
            }
        }

        $is_unverified_cf = class_exists(ClientIpResolver::class) && ClientIpResolver::is_unverified_cloudflare_peer($ip);
        if ($is_unverified_cf) {
            // Never accumulate shared CF POP IP or /64 spray buckets on unverified Cloudflare traffic.
            return ['ip_pow' => false, 'net_pow' => false, 'username_pow' => false];
        }

        // Axis 1A: Exact IP unique usernames
        $ip_pow = self::track_unique_usernames_bucket(self::TRANSIENT_IP_USERS_PREFIX . $ip_hash, $user_hash, $now, $ip_window, $unique_thresh);
        if ($ip_pow) {
            set_transient(self::TRANSIENT_IP_POW_ACTIVE . $ip_hash, [
                'triggered_at' => $now,
                'scope'        => 'ip',
            ], $ip_window);
        }

        // Axis 1B: Shared IPv6 /64 subnet unique usernames (generous shared-NAT threshold >= 2x)
        $net_pow = false;
        if ($net_hash !== $ip_hash) {
            $subnet_thresh = max($unique_thresh * 2, 12);
            $net_pow = self::track_unique_usernames_bucket(self::TRANSIENT_IP_USERS_PREFIX . $net_hash, $user_hash, $now, $ip_window, $subnet_thresh);
            if ($net_pow) {
                set_transient(self::TRANSIENT_IP_POW_ACTIVE . $net_hash, [
                    'triggered_at' => $now,
                    'scope'        => 'subnet',
                ], $ip_window);
            }
        }

        // Axis 2: Cross-IP failures targeting this specific username (atomic sliding-window shard)
        $dist_res = AdaptiveRateLimiter::record_sliding_member_atomic('login_spray_dist', $user_hash, $net_hash, $user_window, 64);
        if ($dist_res === null) {
            // Fail closed under storage contention by requiring username-scoped PoW challenge.
            $username_pow = true;
            set_transient(self::TRANSIENT_USER_POW_ACTIVE . $user_hash, [
                'activated_at'  => $now,
                'distinct_nets' => $dist_thresh,
                'failures'      => $fail_thresh,
            ], $user_window);
        } else {
            $distinct_nets = (int) ($dist_res['members_count'] ?? 0);
            $total_fails   = (int) ($dist_res['total_hits'] ?? 0);
            $username_pow  = $distinct_nets >= $dist_thresh && $total_fails >= $fail_thresh;
            if ($username_pow) {
                set_transient(self::TRANSIENT_USER_POW_ACTIVE . $user_hash, [
                    'activated_at'  => $now,
                    'distinct_nets' => $distinct_nets,
                    'failures'      => $total_fails,
                ], $user_window);

                if (empty($dist_res['already_logged']) && AdaptiveRateLimiter::mark_sliding_bucket_logged_atomic('login_spray_dist', $user_hash, $user_window) && class_exists(FirewallEngine::class)) {
                    FirewallEngine::log_incident([
                        'id'          => 'WAF-AUTH-DISTRIBUTED-SPRAY',
                        'name'        => 'Distributed Password-Spray Challenge Activated',
                        'category'    => 'Identity Defense',
                        'description' => sprintf(
                            /* translators: 1: distinct source networks, 2: failure count */
                            __('Username-scoped WebCrypto PoW enabled after %1$d distinct networks logged %2$d failed login attempts.', 'webcare-pro-security'),
                            $distinct_nets,
                            $total_fails
                        ),
                        'payload'     => sprintf('UserHash: %s DistinctNets: %d Failures: %d', $user_hash, $distinct_nets, $total_fails),
                    ], 'challenged');
                }
            }
        }

        return [
            'ip_pow'       => $ip_pow,
            'net_pow'      => $net_pow,
            'username_pow' => $username_pow,
        ];
    }

    /**
     * Check whether WebCrypto PoW is currently active for a username or IP/subnet.
     *
     * @return array{required: bool, scope: string}
     */
    public static function is_spray_pow_required_for(string $username, string $ip): array {
        $norm_user = strtolower(trim(sanitize_user($username, true)));
        if ($norm_user === '') {
            return ['required' => false, 'scope' => 'none'];
        }

        $hmac_key  = self::get_spray_hmac_key();
        $user_hash = substr(hash_hmac('sha256', 'u:' . $norm_user, $hmac_key), 0, 20);
        if (is_array(get_transient(self::TRANSIENT_USER_POW_ACTIVE . $user_hash))) {
            return ['required' => true, 'scope' => 'username'];
        }

        $ip_hash = substr(hash_hmac('sha256', 'ip:' . $ip, $hmac_key), 0, 16);
        if (is_array(get_transient(self::TRANSIENT_IP_POW_ACTIVE . $ip_hash))) {
            return ['required' => true, 'scope' => 'ip'];
        }

        $net_id = (str_contains($ip, ':') && class_exists(ClientIpResolver::class))
            ? (ClientIpResolver::get_bucket_ip($ip) ?: $ip)
            : $ip;
        $net_hash = substr(hash_hmac('sha256', 'net:' . $net_id, $hmac_key), 0, 16);
        if ($net_hash !== $ip_hash && is_array(get_transient(self::TRANSIENT_IP_POW_ACTIVE . $net_hash))) {
            return ['required' => true, 'scope' => 'subnet'];
        }

        return ['required' => false, 'scope' => 'none'];
    }

    /**
     * Track unique hashed usernames within an atomic sliding shard bucket.
     * Fails closed (returns true -> triggers PoW challenge) under storage contention.
     */
    private static function track_unique_usernames_bucket(string $transient_key, string $user_hash, int $now, int $window, int $threshold): bool {
        $res = AdaptiveRateLimiter::record_sliding_member_atomic('login_spray_users', $transient_key, $user_hash, $window, 64);
        if ($res === null) {
            return true;
        }
        return ((int) ($res['members_count'] ?? 0)) >= $threshold;
    }

    /**
     * Derive a dedicated HMAC key for privacy-preserving login spray correlation.
     */
    private static function get_spray_hmac_key(): string {
        $master = '';
        if (class_exists(SecretVault::class)) {
            $master = SecretVault::get_key();
        }
        if ($master === '' && function_exists('wp_salt')) {
            $master = (string) wp_salt('nonce');
        }
        return hash_hmac('sha256', 'webcare_login_spray_v1', $master !== '' ? $master : 'webcare_login_spray_fallback');
    }
}
