<?php
declare(strict_types=1);

namespace WebCareProScanner\System;

use WebCareProScanner\Firewall\Core\WafVaultManager;
use WebCareProScanner\Security\EvidenceRedactor;
use WebCareProScanner\Security\SecretVault;

if (!defined('ABSPATH')) {
    exit;
}

class AuditLogger {

    /**
     * Optional custom log directory override for testing and isolated environments.
     *
     * @var string|null
     */
    public static ?string $custom_log_dir = null;

    /**
     * Optional operational log test hook to simulate logging exceptions or inspect calls in unit tests.
     *
     * @var callable|null
     */
    public static $operational_log_hook = null;

    private const int MAX_BYTES = 1048576;

    public function init(): void {
        $this->register_hooks();
    }

    /** Keep two bounded, encrypted segments. Never fall back to a public path or plaintext. */
    private static function append_record(string $record, string $event): bool {
        $dir = self::$custom_log_dir ?? WafVaultManager::require_private_subdir('audit');
        // Only explicit administrator purges may use a bounded encrypted receipt when
        // the default uploads vault cannot provide an isolated audit directory.
        if ($dir === null && self::$custom_log_dir === null && !defined('WEBCARE_WAF_STORAGE_DIR')
            && in_array($event, ['waf_logs_purge_intent', 'waf_logs_purged', 'waf_logs_purge_failed'], true)
            && current_user_can('manage_options') && !\WebCareProScanner\Vault\VaultLocator::isOutsideDocroot()) {
            $cipher = SecretVault::encrypt_secret($record);
            if (!$cipher || !SecretVault::is_encrypted($cipher) || strlen($cipher) > 2048) {
                return false;
            }
            $key = 'webcareproscan_waf_purge_receipts';
            $history = get_option($key, []);
            if (!is_array($history) || !array_is_list($history)) {
                return false;
            }
            $history = array_slice($history, -31);
            $history[] = $cipher;
            return update_option($key, $history, false) && get_option($key) === $history;
        }
        if (!$dir || is_link($dir) || (!is_dir($dir) && !wp_mkdir_p($dir))) {
            return false;
        }
        $cipher = SecretVault::encrypt_secret($record);
        if (!$cipher || !SecretVault::is_encrypted($cipher)) {
            return false;
        }
        $line = $cipher . "\n";
        $file = untrailingslashit($dir) . '/audit.log';
        $lock = $file . '.lock';
        if (is_link($lock) || is_link($file) || is_link($file . '.1')) {
            return false;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Stable lock across rotation.
        $fp = @fopen($lock, 'c');
        if (!$fp) {
            return false;
        }
        try {
            if (!flock($fp, LOCK_EX | LOCK_NB)) {
                return false;
            }
            clearstatcache(true, $file);
            if (is_file($file) && filesize($file) + strlen($line) > self::MAX_BYTES) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic replacement on the same volume.
                if (!@rename($file, $file . '.1')) {
                    return false;
                }
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Encrypted local append under the rotation lock.
            $written = @file_put_contents($file, $line, FILE_APPEND);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Limit the log to its owner.
            return $written === strlen($line) && @chmod($file, 0600);
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Releases the lock on every exit.
            fclose($fp);
        }
    }

    /**
     * Register hooks to monitor critical administrative events.
     */
    private function register_hooks() {
        // Plugin Management
        add_action('activated_plugin', [$this, 'log_plugin_activation'], 10, 2);
        add_action('deactivated_plugin', [$this, 'log_plugin_deactivation'], 10, 2);
        
        // Theme Management
        add_action('switch_theme', [$this, 'log_theme_switch'], 10, 3);
        
        // Core Updates
        add_action('_core_updated_successfully', [$this, 'log_core_update']);
    }

    private function write_log($event_type, $message, bool $skip_activity_bridge = false): bool {
        $raw = is_array($message) ? (string) wp_json_encode($message, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE) : (string) $message;
        $clean = EvidenceRedactor::text(substr($raw, 0, 8192));
        $record = wp_json_encode([
            'at' => gmdate('c'),
            'event' => sanitize_key((string) $event_type),
            'message' => $clean,
        ], JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        $written = is_string($record) && self::append_record($record, (string) $event_type);
        if (!$skip_activity_bridge) {
            self::bridge_to_webcare_activity_logger($event_type, $clean);
        }
        return $written;
    }

    /**
     * Bridge legacy and subsystem audit events into WebCareActivityLogger.
     * Note: Pure WAF packet drops, runtime rate limits, and bot traps are EXCLUDED
     * to keep Plugin Activity & Audit Logs strictly focused on plugin configuration
     * and intentional administrator actions.
     *
     * @param string $event_type
     * @param mixed  $message
     */
    public static function bridge_to_webcare_activity_logger($event_type, $message): void {
        if (!class_exists('\\WebCareProScanner\\System\\WebCareActivityLogger')) {
            return;
        }

        $clean_action = sanitize_key(strtolower((string) $event_type));

        // Filter out transient runtime attacks, automated bot traps, visitor authentication attempts, and WAF drops (handled in WAF logs)
        $traffic_actions = [
            'auth_failed',
            'login_failed',
            'rate_limit_ban',
            'rate_limit_escalated_ban',
            'bot_trapped',
            'bot_trap_triggered',
            'honeytoken_triggered',
            'honeytoken_trapped',
            'ghost_route_triggered',
            'ghost_route_trapped',
            'form_spam_neutralized',
            'waf_block',
            'ip_blocked',
            'waf_incident',
            'route_graduated',
            'learning_mode_route_learned',
            'dvs_file_lock_exhausted',
            'dvs_file_read_lock_exhausted',
            'dlp_inspection_limit_exceeded',
        ];

        foreach ($traffic_actions as $ta) {
            if (str_contains($clean_action, $ta)) {
                return;
            }
        }

        $category = self::map_event_to_category($clean_action);
        $severity = self::map_event_to_severity($clean_action);

        $details = [];
        if (is_array($message)) {
            $details = $message;
            if (!isset($details['description'])) {
                $details['description'] = sprintf('Event %s recorded with structured payload.', $clean_action);
            }
        } else {
            $details = [
                'description' => (string) $message,
                'raw_event'   => (string) $event_type,
            ];
        }

        \WebCareProScanner\System\WebCareActivityLogger::log($clean_action, $category, $severity, $details);
    }

    /**
     * Map audit event action name to valid WebCareActivityLogger category.
     *
     * @param string $action
     * @return string
     */
    private static function map_event_to_category(string $action): string {
        if (str_contains($action, 'vpatch') || str_contains($action, 'virtual_patch') || str_contains($action, 'firewall') || str_contains($action, 'micro_waf') || str_contains($action, 'rate_limit') || str_contains($action, 'honey') || str_contains($action, 'ghost_route') || str_contains($action, 'spam')) {
            return 'firewall';
        }

        if (str_contains($action, 'quarantine') || str_contains($action, 'reinfection')) {
            return 'quarantine';
        }

        if (str_contains($action, 'scan') || str_contains($action, 'monitor') || str_contains($action, 'simulation') || str_contains($action, 'exposure')) {
            return 'scan';
        }

        if (str_contains($action, 'setting') || str_contains($action, 'whitelist') || str_contains($action, 'policy') || str_contains($action, 'containment')) {
            return 'settings';
        }

        if (str_contains($action, 'crash') || str_contains($action, 'safe_mode')) {
            return 'crashguard';
        }

        return 'system';
    }

    /**
     * Map audit event action name to valid WebCareActivityLogger severity level.
     *
     * @param string $action
     * @return string
     */
    private static function map_event_to_severity(string $action): string {
        if (str_contains($action, 'failed') || str_contains($action, 'breach') || str_contains($action, 'quarantine') || str_contains($action, 'blocked') || str_contains($action, 'lockout') || str_contains($action, 'containment')) {
            return \WebCareProScanner\System\ActivityLogs\ActivityEventSchema::SEVERITY_WARNING;
        }

        if (str_contains($action, 'tamper') || str_contains($action, 'compromise') || str_contains($action, 'critical')) {
            return \WebCareProScanner\System\ActivityLogs\ActivityEventSchema::SEVERITY_CRITICAL;
        }

        if (str_contains($action, 'applied') || str_contains($action, 'removed') || str_contains($action, 'updated') || str_contains($action, 'switched') || str_contains($action, 'activated') || str_contains($action, 'deactivated') || str_contains($action, 'created') || str_contains($action, 'deleted')) {
            return \WebCareProScanner\System\ActivityLogs\ActivityEventSchema::SEVERITY_NOTICE;
        }

        return \WebCareProScanner\System\ActivityLogs\ActivityEventSchema::SEVERITY_INFO;
    }

    public function log_user_login($user_login, $user) {
        // Only audit administrator or elevated logins in the plugin Activity Log
        // General subscriber / customer / visitor logins belong to application level logs
        $is_admin = false;
        if ($user instanceof \WP_User) {
            $is_admin = in_array('administrator', (array) $user->roles, true) || is_super_admin($user->ID);
        }
        if ($is_admin) {
            $this->write_log('AUTH_SUCCESS', "Administrator '{$user_login}' logged in successfully.");
        }
    }

    public function log_failed_login($username) {
        $this->write_log('AUTH_FAILED', 'Failed login attempt.', true);
    }

    public function log_plugin_activation($plugin, $network_wide) {
        $scope = $network_wide ? 'network-wide' : 'locally';
        $plugin_name = $plugin;
        if (!function_exists('get_plugin_data')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        $plugin_file = defined('WP_PLUGIN_DIR') ? (WP_PLUGIN_DIR . '/' . $plugin) : '';
        if ($plugin_file && file_exists($plugin_file)) {
            $data = get_plugin_data($plugin_file, false, false);
            if (!empty($data['Name'])) {
                $plugin_name = $data['Name'];
            }
        }
        $this->write_log('PLUGIN_ACTIVATED', "Plugin '{$plugin_name}' was activated $scope.");
    }

    public function log_plugin_deactivation($plugin, $network_wide) {
        $scope = $network_wide ? 'network-wide' : 'locally';
        $plugin_name = $plugin;
        if (!function_exists('get_plugin_data')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        $plugin_file = defined('WP_PLUGIN_DIR') ? (WP_PLUGIN_DIR . '/' . $plugin) : '';
        if ($plugin_file && file_exists($plugin_file)) {
            $data = get_plugin_data($plugin_file, false, false);
            if (!empty($data['Name'])) {
                $plugin_name = $data['Name'];
            }
        }
        $this->write_log('PLUGIN_DEACTIVATED', "Plugin '{$plugin_name}' was deactivated $scope.");
    }

    public function log_theme_switch($new_name, $new_theme, $old_theme) {
        $old_name = $old_theme ? $old_theme->get('Name') : 'Unknown';
        $this->write_log('THEME_SWITCHED', "Theme switched from '{$old_name}' to '{$new_name}'.");
    }

    public function log_user_registered($user_id) {
        $user_info = get_userdata($user_id);
        if ($user_info) {
            // Only audit accounts registered with elevated or administrator capabilities
            // General customer/subscriber registrations belong to WordPress/WooCommerce
            $roles = (array) $user_info->roles;
            $has_elevated = array_intersect($roles, ['administrator', 'editor', 'shop_manager', 'author']);
            if (!empty($has_elevated)) {
                $this->write_log('USER_REGISTERED', "Elevated user account registered: '{$user_info->user_login}' (ID: {$user_id}, Role: " . implode(', ', $roles) . ").");
            }
        }
    }

    public function log_user_deleted($user_id) {
        $this->write_log('USER_DELETED', "User account deleted (ID: {$user_id}).");
    }

    public function log_core_update($wp_version) {
        $this->write_log('CORE_UPDATED', "WordPress core successfully updated to version {$wp_version}.");
    }

    /**
     * Public static helper to log custom administrative and security events.
     *
     * @param string $event_type
     * @param string|array $message
     * @return bool True if log was successfully written to disk
     */
    public static function log_event($event_type, $message): bool {
        if (is_callable(self::$operational_log_hook)) {
            call_user_func(self::$operational_log_hook, (string) $event_type, $message);
        }

        $instance = new self();
        return $instance->write_log($event_type, $message);
    }

    /**
     * Log an operational-only diagnostic event that writes exclusively to the encrypted audit log
     * and NEVER bridges to the administrative activity ledger (WebCareActivityLogger).
     *
     * @param string       $event_type
     * @param array|string $details
     * @return bool True if log was successfully written to disk
     */
    public static function log_operational(string $event_type, array|string $details): bool {
        if (is_callable(self::$operational_log_hook)) {
            call_user_func(self::$operational_log_hook, $event_type, $details);
        }

        $instance = new self();
        return $instance->write_log($event_type, $details, true);
    }

    /**
     * Alias for log_event
     *
     * @param string $event_type
     * @param string|array $message
     * @return bool True if log was successfully written to disk
     */
    public static function log($event_type, $message): bool {
        return self::log_event($event_type, $message);
    }
}

