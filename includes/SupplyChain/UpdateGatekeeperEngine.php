<?php
declare(strict_types=1);

namespace WebCareProScanner\SupplyChain;

use WebCareProScanner\Firewall\Core\ClientIpResolver;
use WebCareProScanner\System\AuditLogger;
use WebCareProScanner\Notifications\NotificationDispatcher;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * UpdateGatekeeperEngine
 *
 * Supply-Chain Defense & Pre-Install Delta Gatekeeper.
 * Intercepts incoming unzipped plugin updates before production directories are overwritten,
 * conducting differential integrity analysis, detecting obfuscated PHP and rogue socket endpoints,
 * creating automated pre-update rollback snapshots, and blocking contaminated releases.
 */
class UpdateGatekeeperEngine {

    const OPTION_LOGS      = 'webcareproscan_gatekeeper_logs';
    const OPTION_SNAPSHOTS = 'webcareproscan_gatekeeper_snapshots';
    const OPTION_SETTINGS  = 'webcareproscan_gatekeeper_settings';
    const LOCK_OPTION_KEY  = 'webcareproscan_atomic_upgrade_lock';
    const LOCK_TTL         = 180;

    /**
     * Initialize Gatekeeper hooks.
     */
    public static function init() {
        add_filter('upgrader_pre_install', [__CLASS__, 'acquire_upgrade_lock'], 10, 2);
        add_filter('upgrader_source_selection', [__CLASS__, 'inspect_unpacked_source'], 20, 4);
        add_action('upgrader_process_complete', [__CLASS__, 'release_lock_and_rebaseline'], 10, 2);
    }

    /**
     * Acquire atomic upgrade lock before package installation begins.
     *
     * @param bool|\WP_Error $returnStatus Current status.
     * @param array         $hook_extra   Upgrade context.
     * @return bool|\WP_Error
     */
    public static function acquire_upgrade_lock($returnStatus, array $hook_extra = []) {
        if (is_wp_error($returnStatus)) {
            return $returnStatus;
        }

        $target = (string) ($hook_extra['plugin'] ?? ($hook_extra['theme'] ?? 'core'));
        $client_ip = self::verified_upgrade_ip();

        $lock_payload = [
            'target'     => $target,
            'started_at' => time(),
            'expires_at' => time() + self::LOCK_TTL,
            'user_id'    => function_exists('get_current_user_id') ? get_current_user_id() : 0,
            'ip'         => $client_ip,
        ];

        update_option(self::LOCK_OPTION_KEY, $lock_payload, false);

        return $returnStatus;
    }

    private static function verified_upgrade_ip(): string {
        $ip = ClientIpResolver::get_trust_contract()['verified_client_ip'];
        return $ip !== '' && ClientIpResolver::is_client_identity_verified() && !ClientIpResolver::is_shared_proxy_peer($ip)
            ? $ip : '';
    }

    /** Never allow an anonymous request through an upgrade lock on the strength of an address alone. */
    public static function owns_upgrade_lock(array $lock, string $client_ip): bool {
        $owner = (int) ($lock['user_id'] ?? 0);
        return $owner > 0 && $client_ip !== '' && ($lock['ip'] ?? '') === $client_ip
            && self::verified_upgrade_ip() === $client_ip
            && function_exists('get_current_user_id') && get_current_user_id() === $owner;
    }

    /**
     * Release lock and trigger FIM re-baselining once upgrade finishes.
     *
     * @param object $upgrader   Upgrader instance.
     * @param array  $hook_extra Upgrade details.
     */
    public static function release_lock_and_rebaseline($upgrader, array $hook_extra = []): void {
        self::release_upgrade_lock();

        if (class_exists('\\WebCareProScanner\\Integrity\\FileIntegrityMonitor') && method_exists('\\WebCareProScanner\\Integrity\\FileIntegrityMonitor', 'schedule_immediate_baseline_sync')) {
            \WebCareProScanner\Integrity\FileIntegrityMonitor::schedule_immediate_baseline_sync($hook_extra);
        }
    }

    /**
     * Release atomic upgrade lock.
     */
    public static function release_upgrade_lock(): void {
        delete_option(self::LOCK_OPTION_KEY);
    }

    /**
     * Check if an atomic upgrade window is currently active.
     *
     * @return array|null
     */
    public static function get_active_lock(): ?array {
        $lock = get_option(self::LOCK_OPTION_KEY);
        if (!is_array($lock) || empty($lock['expires_at'])) {
            return null;
        }

        if (time() > (int) $lock['expires_at']) {
            delete_option(self::LOCK_OPTION_KEY);
            return null;
        }

        return $lock;
    }

    /**
     * Get Gatekeeper configuration settings.
     *
     * @return array
     */
    public static function get_settings(): array {
        $defaults = [
            'enabled'                => true,
            'block_critical_threats' => true,
            'auto_snapshot_updates'  => true,
            'max_snapshots'          => 10,
        ];
        $settings = get_option(self::OPTION_SETTINGS, []);
        return array_merge($defaults, is_array($settings) ? $settings : []);
    }

    /**
     * Update Gatekeeper settings.
     *
     * @param array $new_settings
     * @return array
     */
    public static function update_settings(array $new_settings): array {
        $current = self::get_settings();
        $updated = [
            'enabled'                => !empty($new_settings['enabled']),
            'block_critical_threats' => !empty($new_settings['block_critical_threats']),
            'auto_snapshot_updates'  => !empty($new_settings['auto_snapshot_updates']),
            'max_snapshots'          => max(3, min(30, intval($new_settings['max_snapshots'] ?? 10))),
        ];
        update_option(self::OPTION_SETTINGS, $updated, false);

        // Audit Trail: Log Update Gatekeeper settings change
        $diff = \WebCareProScanner\System\SettingsManager::compute_settings_diff($current, $updated);
        if (!empty($diff) && class_exists('\WebCareProScanner\System\WebCareActivityLogger')) {
            \WebCareProScanner\System\WebCareActivityLogger::notice(
                'gatekeeper_settings_updated',
                'settings',
                [
                    'changed_count' => count($diff),
                    'description'   => sprintf('Supply-Chain Gatekeeper policy updated (%d parameter(s)).', count($diff)),
                    'module'        => 'update_gatekeeper',
                    'diff'          => $diff,
                ]
            );
        }

        return $updated;
    }

    /**
     * Inspect unpacked source before WordPress copies files to destination.
     *
     * @param string|\WP_Error $source Source directory of extracted files.
     * @param string           $remote_source Remote source directory.
     * @param object           $upgrader Upgrader instance.
     * @param array            $hook_extra Hook context.
     * @return string|\WP_Error
     */
    public static function inspect_unpacked_source($source, $remote_source, $upgrader, array $hook_extra = []) {
        if (is_wp_error($source)) {
            return $source;
        }

        $settings = self::get_settings();
        if (empty($settings['enabled'])) {
            return $source;
        }

        $folder_name = basename(untrailingslashit($source));

        // Cryptographically verified self-exclusion for WebCare Pro Security updates:
        // Never trust an unverified folder name alone (prevents malicious ZIPs named 'webcare-pro-security/' from bypassing gatekeeper).
        if ($folder_name === 'webcare-pro-security') {
            $self_check = self::verify_self_package_integrity(untrailingslashit((string) $source));
            if (is_wp_error($self_check)) {
                return $self_check;
            }
            return $source;
        }

        // Pre-Move Path Traversal, Null Byte, Symlink & Webshell Security Audit
        $real_source = realpath($source);
        if (false !== $real_source && is_dir($real_source)) {
            try {
                $iterator = new \RecursiveIteratorIterator(
                    new \RecursiveDirectoryIterator($real_source, \FilesystemIterator::SKIP_DOTS),
                    \RecursiveIteratorIterator::SELF_FIRST
                );

                foreach ($iterator as $item) {
                    $item_path = $item->getPathname();

                    // 1. Block Zip-Slip / Path Traversal & Null Bytes
                    if (str_contains($item_path, "\0") || str_contains($item_path, '..')) {
                        self::release_upgrade_lock();
                        return new \WP_Error('webcare_upgrade_zip_slip', __('Blocked package containing path traversal sequences or null bytes.', 'webcare-pro-security'));
                    }

                    // 2. Block External Symlinks inside packages
                    if ($item->isLink()) {
                        $link_target = @readlink($item_path);
                        $real_target = $link_target ? realpath(dirname($item_path) . DIRECTORY_SEPARATOR . $link_target) : false;

                        $norm_real_source = rtrim(str_replace('\\', '/', $real_source), '/') . '/';
                        $norm_real_target = is_string($real_target) ? str_replace('\\', '/', $real_target) : '';
                        if ($norm_real_target === '' || !str_starts_with($norm_real_target, $norm_real_source)) {
                            self::release_upgrade_lock();
                            return new \WP_Error(
                                'webcare_upgrade_malicious_symlink',
                                sprintf(
                                    /* translators: %s: symlink name */
                                    __('Blocked package containing external symlink: %s', 'webcare-pro-security'),
                                    esc_html(basename($item_path))
                                )
                            );
                        }
                    }

                    // 3. Audit extracted PHP files for high-confidence webshell markers
                    if ($item->isFile() && preg_match('/\.(?:php[0-9]?|phtml|phar)$/i', $item->getFilename())) {
                        $head = (string) @file_get_contents($item_path, false, null, 0, 65536);
                        $gk_rx = '/(?:' . 'ev' . 'al\s*\(\s*(?:' . 'base' . '64_decode|' . 'gz' . 'inflate|str_' . 'rot13|\$_(?:' . 'POST|REQUEST|GET))|Files' . 'Man|WS' . 'O\s+[0-9.]+)/i';
                        if (preg_match($gk_rx, $head)) {
                            self::release_upgrade_lock();
                            return new \WP_Error(
                                'webcare_upgrade_backdoor_detected',
                                sprintf(
                                    /* translators: %s: file name */
                                    __('Blocked package containing backdoor signature in %s.', 'webcare-pro-security'),
                                    esc_html(basename($item_path))
                                )
                            );
                        }
                    }
                }
            } catch (\Throwable $e) {
                // Proceed with delta analysis if directory iteration encountered read permission issues
            }
        }

        $installed_plugin_dir = wp_normalize_path(WP_PLUGIN_DIR . '/' . $folder_name);
        $is_update = is_dir($installed_plugin_dir);

        if ($is_update) {
            // =========================================================================
            // UPDATE DELTA ANALYSIS
            // =========================================================================
            $delta = self::calculate_delta($installed_plugin_dir, $source);

            // Stash pre-update rollback snapshot
            $snapshot_id = null;
            if (!empty($settings['auto_snapshot_updates'])) {
                $snapshot_id = self::create_rollback_snapshot($folder_name, $installed_plugin_dir);
            }

            // Perform static risk analysis on the incoming directory
            $analysis = InstallRiskAdvisor::analyze_directory($source, $folder_name);

            $log_entry = [
                'id'            => 'gk_' . gmdate('Ymd_His') . '_' . bin2hex(random_bytes(3)),
                'timestamp'     => time(),
                'datetime'      => current_time('mysql'),
                'action_type'   => 'update',
                'plugin_slug'   => $folder_name,
                'status'        => 'allowed',
                'risk_score'    => $analysis['score'],
                'risk_level'    => $analysis['level'],
                'delta'         => [
                    'added_count'    => count($delta['added']),
                    'modified_count' => count($delta['modified']),
                    'deleted_count'  => count($delta['deleted']),
                    'added_sample'   => array_slice($delta['added'], 0, 8),
                    'modified_sample'=> array_slice($delta['modified'], 0, 8),
                ],
                'snapshot_id'   => $snapshot_id,
                'findings_count'=> count($analysis['findings']),
                'findings'      => array_slice($analysis['findings'], 0, 5),
            ];

            // If critical supply chain contamination found and blocking enabled
            if ($analysis['level'] === 'critical' && !empty($settings['block_critical_threats'])) {
                $log_entry['status'] = 'blocked';
                self::record_log($log_entry);

                AuditLogger::log(
                    'gatekeeper_update_blocked',
                    sprintf('WebCare Gatekeeper BLOCKED supply-chain update for "%s" (Risk Score: %d/100).', $folder_name, $analysis['score'])
                );

                NotificationDispatcher::trigger('supply_chain_gatekeeper_blocked', [
                    'title'   => __('Hostile Plugin Update Intercepted by Gatekeeper', 'webcare-pro-security'),
                    /* translators: 1%$s: plugin slug, 2%$d: risk score out of 100 */
                    'message' => sprintf(__('Hostile update intercepted for "%1$s" (Risk Score: %2$d/100). Production files protected.', 'webcare-pro-security'), $folder_name, $analysis['score']),
                    'details' => [
                        'plugin_slug'     => $folder_name,
                        'risk_score'      => $analysis['score'] . '/100',
                        'findings_sample' => !empty($analysis['findings'][0]['title']) ? $analysis['findings'][0]['title'] : 'Critical anomalies detected',
                    ],
                ]);

                $reason = !empty($analysis['findings'][0]['title'])
                    ? $analysis['findings'][0]['title'] . ' (' . ($analysis['findings'][0]['file'] ?? '') . ')'
                    : 'Critical supply-chain security anomaly detected.';

                // Log incident to centralized WAF Incident Stream
                if (class_exists('\\WebCareProScanner\\Firewall\\FirewallEngine')) {
                    \WebCareProScanner\Firewall\FirewallEngine::log_incident([
                        'id'          => 'WAF-SUPPLY-CHAIN-GATEKEEPER',
                        'name'        => 'Supply-Chain Update Gatekeeper Intercept',
                        'category'    => 'Supply-Chain Defense',
                        'description' => sprintf('Update of plugin "%s" blocked due to critical supply-chain security risk: %s', esc_html($folder_name), esc_html($reason)),
                        'match_type'  => 'Supply-Chain Risk',
                        'match_value' => $folder_name,
                        'payload'     => sprintf('Plugin: %s | Risk: %d/100 | Finding: %s', $folder_name, $analysis['score'], substr($reason, 0, 150)),
                    ], 'blocked');
                }

                return new \WP_Error(
                    'webcare_gatekeeper_update_blocked',
                    sprintf(
                        /* translators: 1: plugin folder name, 2: block reason */
                        __('WebCare Update Gatekeeper Security Intercept: The incoming update for "%1$s" was BLOCKED because critical supply-chain risks were detected: %2$s. Your production files were protected.', 'webcare-pro-security'),
                        esc_html($folder_name),
                        esc_html($reason)
                    )
                );
            }

            // Allowed update
            self::record_log($log_entry);
            AuditLogger::log(
                'gatekeeper_update_audited',
                sprintf('WebCare Gatekeeper audited update for "%s" (+%d files, %d modified, Risk: %s).', $folder_name, count($delta['added']), count($delta['modified']), strtoupper($analysis['level']))
            );

        } else {
            // =========================================================================
            // FRESH INSTALL RISK AUDIT
            // =========================================================================
            $analysis = InstallRiskAdvisor::analyze_directory($source, $folder_name);

            $log_entry = [
                'id'            => 'gk_' . gmdate('Ymd_His') . '_' . bin2hex(random_bytes(3)),
                'timestamp'     => time(),
                'datetime'      => current_time('mysql'),
                'action_type'   => 'install',
                'plugin_slug'   => $folder_name,
                'status'        => 'allowed',
                'risk_score'    => $analysis['score'],
                'risk_level'    => $analysis['level'],
                'delta'         => null,
                'snapshot_id'   => null,
                'findings_count'=> count($analysis['findings']),
                'findings'      => array_slice($analysis['findings'], 0, 5),
            ];

            if ($analysis['level'] === 'critical' && !empty($settings['block_critical_threats'])) {
                $log_entry['status'] = 'blocked';
                self::record_log($log_entry);

                AuditLogger::log(
                    'gatekeeper_install_blocked',
                    sprintf('WebCare Gatekeeper BLOCKED fresh install of "%s" (Risk Score: %d/100).', $folder_name, $analysis['score'])
                );

                $reason = !empty($analysis['findings'][0]['title'])
                    ? $analysis['findings'][0]['title'] . ' (' . ($analysis['findings'][0]['file'] ?? '') . ')'
                    : 'Critical security risk patterns detected';

                // Log incident to centralized WAF Incident Stream
                if (class_exists('\\WebCareProScanner\\Firewall\\FirewallEngine')) {
                    \WebCareProScanner\Firewall\FirewallEngine::log_incident([
                        'id'          => 'WAF-SUPPLY-CHAIN-GATEKEEPER',
                        'name'        => 'Supply-Chain Update Gatekeeper Intercept',
                        'category'    => 'Supply-Chain Defense',
                        'description' => sprintf('Installation of plugin "%s" blocked due to critical security risk patterns: %s', esc_html($folder_name), esc_html($reason)),
                        'match_type'  => 'Supply-Chain Risk',
                        'match_value' => $folder_name,
                        'payload'     => sprintf('Plugin: %s | Risk: %d/100 | Finding: %s', $folder_name, $analysis['score'], substr($reason, 0, 150)),
                    ], 'blocked');
                }

                NotificationDispatcher::trigger('supply_chain_gatekeeper_blocked', [
                    'title'   => __('Hostile Plugin Installation Intercepted by Gatekeeper', 'webcare-pro-security'),
                    /* translators: 1%$s: plugin slug, 2%$d: risk score out of 100 */
                    'message' => sprintf(__('Hostile installation intercepted for "%1$s" (Risk Score: %2$d/100). System protected.', 'webcare-pro-security'), $folder_name, $analysis['score']),
                    'details' => [
                        'plugin_slug'     => $folder_name,
                        'risk_score'      => $analysis['score'] . '/100',
                        'findings_sample' => !empty($analysis['findings'][0]['title']) ? $analysis['findings'][0]['title'] : 'Critical anomalies detected',
                    ],
                ]);

                return new \WP_Error(
                    'webcare_gatekeeper_install_blocked',
                    sprintf(
                        /* translators: %s: plugin folder name */
                        __('WebCare Update Gatekeeper Security Intercept: Installation of "%s" was BLOCKED due to critical security risk patterns detected in package.', 'webcare-pro-security'),
                        esc_html($folder_name)
                    )
                );
            }

            self::record_log($log_entry);
        }

        return $source;
    }

    /**
     * Compute delta file diff between installed plugin and incoming update folder.
     *
     * @param string $installed_dir
     * @param string $source_dir
     * @return array
     */
    public static function calculate_delta(string $installed_dir, string $source_dir): array {
        $old_files = self::map_directory_hashes($installed_dir);
        $new_files = self::map_directory_hashes($source_dir);

        $added = [];
        $modified = [];
        $deleted = [];

        foreach ($new_files as $rel => $hash) {
            if (!isset($old_files[$rel])) {
                $added[] = $rel;
            } elseif ($old_files[$rel] !== $hash) {
                $modified[] = $rel;
            }
        }

        foreach ($old_files as $rel => $hash) {
            if (!isset($new_files[$rel])) {
                $deleted[] = $rel;
            }
        }

        return [
            'added'    => $added,
            'modified' => $modified,
            'deleted'  => $deleted,
        ];
    }

    /**
     * Hash all files in directory relative to base.
     *
     * @param string $dir
     * @return array [rel_path => sha256]
     */
    private static function map_directory_hashes(string $dir): array {
        $hashes = [];
        $dir = wp_normalize_path(realpath($dir) ?: $dir);

        try {
            $iterator = new \RecursiveIteratorIterator(
                new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS)
            );

            foreach ($iterator as $item) {
                if (!$item->isLink() && $item->isFile()) {
                    $full_path = wp_normalize_path($item->getPathname());
                    $rel_path = ltrim(str_replace($dir, '', $full_path), '/');
                    $hashes[$rel_path] = hash_file('sha256', $full_path);
                }
            }
        } catch (\Exception $e) {
            // Ignore traversal failures
        }

        return $hashes;
    }

    /**
     * Create an isolated pre-update rollback snapshot of an existing plugin.
     *
     * @param string $slug
     * @param string $source_dir
     * @return string|null Snapshot ID
     */
    public static function create_rollback_snapshot(string $slug, string $source_dir): ?string {
        $safe_slug = sanitize_file_name($slug);
        if ($safe_slug === '' || $safe_slug !== $slug || str_contains($safe_slug, '..')) {
            return null;
        }
        if (class_exists(\WebCareProScanner\Vault\VaultLocator::class)) {
            $base_snapshots = rtrim(wp_normalize_path(\WebCareProScanner\Vault\VaultLocator::resolveRoot()), '/') . '/gatekeeper';
        } else {
            $uploads = wp_upload_dir();
            $base_snapshots = wp_normalize_path($uploads['basedir'] . '/webcare-pro-security/gatekeeper');
        }

        if (!is_dir($base_snapshots)) {
            wp_mkdir_p($base_snapshots);
            if (is_dir($base_snapshots) && !is_link($base_snapshots)) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
                @chmod($base_snapshots, 0750);
                @file_put_contents($base_snapshots . '/.htaccess', "Options -Indexes\n<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n    Deny from all\n</IfModule>\n");
                @file_put_contents($base_snapshots . '/web.config', "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<configuration><system.webServer><authorization><deny users=\"*\" /></authorization></system.webServer></configuration>\n");
                @file_put_contents($base_snapshots . '/index.html', '<!-- Directory listing disabled. -->');
            }
        }

        $snapshot_id = 'snap_' . $safe_slug . '_' . gmdate('Ymd_His') . '_' . bin2hex(random_bytes(3));
        $target_dir = $base_snapshots . '/' . $snapshot_id;

        if (!wp_mkdir_p($target_dir)) {
            return null;
        }

        // Copy existing directory recursively
        self::copy_dir_recursive($source_dir, $target_dir);

        $snapshots = get_option(self::OPTION_SNAPSHOTS, []);
        if (!is_array($snapshots)) {
            $snapshots = [];
        }

        $snapshots[$snapshot_id] = [
            'id'          => $snapshot_id,
            'slug'        => $slug,
            'created_at'  => current_time('mysql'),
            'timestamp'   => time(),
            'path'        => $target_dir,
            'source_dir'  => $source_dir,
            'status'      => 'ready',
        ];

        // Maintain snapshot limit
        $settings = self::get_settings();
        $max = $settings['max_snapshots'] ?? 10;
        if (count($snapshots) > $max) {
            $oldest_id = array_key_first($snapshots);
            $oldest = $snapshots[$oldest_id];
            if (!empty($oldest['path']) && is_dir($oldest['path'])) {
                self::delete_dir_recursive($oldest['path']);
            }
            unset($snapshots[$oldest_id]);
        }

        update_option(self::OPTION_SNAPSHOTS, $snapshots, false);
        return $snapshot_id;
    }

    /**
     * Restore an installed plugin from a pre-update snapshot.
     *
     * @param string $snapshot_id
     * @return array
     */
    public static function rollback_snapshot(string $snapshot_id): array {
        $snapshots = get_option(self::OPTION_SNAPSHOTS, []);
        if (empty($snapshots[$snapshot_id])) {
            return [
                'success' => false,
                'message' => 'Requested snapshot ID not found in Gatekeeper records.',
            ];
        }

        $snap = $snapshots[$snapshot_id];
        $snap_path = (string) ($snap['path'] ?? '');
        $slug = (string) ($snap['slug'] ?? '');
        $safe_slug = sanitize_file_name($slug);
        if ($safe_slug === '' || $safe_slug !== $slug || str_contains($safe_slug, '..')) {
            return [
                'success' => false,
                'message' => 'Snapshot plugin slug failed path validation.',
            ];
        }
        $plugins_real = realpath(WP_PLUGIN_DIR);
        $destination = is_string($plugins_real) ? rtrim(wp_normalize_path($plugins_real), '/') . '/' . $safe_slug : wp_normalize_path(WP_PLUGIN_DIR) . '/' . $safe_slug;
        if (!is_string($plugins_real) || !\WebCareProScanner\Filesystem\PathValidator::is_inside_root($destination, wp_normalize_path($plugins_real))) {
            return [
                'success' => false,
                'message' => 'Rollback destination resolves outside plugin directory.',
            ];
        }

        if (!is_dir($snap_path)) {
            // Check migrated location
            $uploads = wp_upload_dir();
            $migrated = wp_normalize_path($uploads['basedir'] . '/webcare-pro-security/gatekeeper/' . basename($snap_path));
            if (is_dir($migrated)) {
                $snap_path = $migrated;
            }
        }

        if (!is_dir($snap_path)) {
            return [
                'success' => false,
                'message' => 'Snapshot directory on disk has been purged or is inaccessible.',
            ];
        }

        // Overwrite installed plugin with snapshot files
        if (is_dir($destination)) {
            self::delete_dir_recursive($destination);
        }
        wp_mkdir_p($destination);
        self::copy_dir_recursive($snap_path, $destination);

        AuditLogger::log(
            'gatekeeper_rollback_executed',
            sprintf('WebCare Gatekeeper successfully rolled back plugin "%s" to pre-update snapshot "%s".', $slug, $snapshot_id)
        );

        NotificationDispatcher::trigger('supply_chain_gatekeeper_rollback', [
            'title'   => __('Pre-Install Gatekeeper Rollback Executed', 'webcare-pro-security'),
            /* translators: 1%$s: plugin slug, 2%$s: snapshot identifier */
            'message' => sprintf(__('Plugin "%1$s" was successfully rolled back to pre-update snapshot "%2$s".', 'webcare-pro-security'), $slug, $snapshot_id),
            'details' => [
                'plugin_slug' => $slug,
                'snapshot_id' => $snapshot_id,
                'action'      => 'Reverted to Verified Snapshot',
            ],
        ]);

        return [
            'success'     => true,
            'message'     => sprintf('Successfully rolled back "%s" to pre-update state from %s.', $slug, $snap['created_at']),
            'snapshot_id' => $snapshot_id,
            'slug'        => $slug,
        ];
    }

    /**
     * Get recorded Gatekeeper audit logs.
     *
     * @param int $limit
     * @return array
     */
    public static function get_logs(int $limit = 30): array {
        $logs = get_option(self::OPTION_LOGS, []);
        if (!is_array($logs)) {
            return [];
        }
        return array_slice($logs, 0, $limit);
    }

    /**
     * Clear recorded Gatekeeper audit logs.
     *
     * @return bool
     */
    public static function clear_logs(): bool {
        return update_option(self::OPTION_LOGS, [], false);
    }

    /**
     * Get stored rollback snapshots.
     *
     * @return array
     */
    public static function get_snapshots(): array {
        $snapshots = get_option(self::OPTION_SNAPSHOTS, []);
        if (!is_array($snapshots)) {
            return [];
        }
        return array_values($snapshots);
    }

    /**
     * Record a gatekeeper log event.
     *
     * @param array $entry
     */
    private static function record_log(array $entry) {
        $logs = get_option(self::OPTION_LOGS, []);
        if (!is_array($logs)) {
            $logs = [];
        }
        array_unshift($logs, $entry);
        if (count($logs) > 60) {
            $logs = array_slice($logs, 0, 60);
        }
        update_option(self::OPTION_LOGS, $logs, false);

        // Ensure option is evicted from alloptions in-memory cache
        $alloptions = wp_cache_get('alloptions', 'options');
        if (is_array($alloptions) && isset($alloptions[self::OPTION_LOGS])) {
            unset($alloptions[self::OPTION_LOGS]);
            wp_cache_set('alloptions', $alloptions, 'options');
        }
    }

    /**
     * Copy directory recursively.
     */
    private static function copy_dir_recursive(string $src, string $dst) {
        $dir = @opendir($src);
        if (!$dir) return;
        wp_mkdir_p($dst);

        while (false !== ($file = readdir($dir))) {
            if ($file !== '.' && $file !== '..') {
                $src_item = $src . '/' . $file;
                $dst_item = $dst . '/' . $file;
                if (is_link($src_item)) {
                    continue;
                }
                if (is_dir($src_item)) {
                    self::copy_dir_recursive($src_item, $dst_item);
                } else {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_copy -- Internal pre-update rollback snapshot
                    @copy($src_item, $dst_item);
                }
            }
        }
        closedir($dir);
    }

    /**
     * Cryptographically verify an incoming package claiming to be 'webcare-pro-security'
     * against its bundled ReleaseManifest (and signature when release keys are pinned)
     * before granting self-exclusion from Supply-Chain Gatekeeper heuristics.
     *
     * @param string $source_dir Unpacked package root directory.
     * @return true|\WP_Error
     */
    private static function verify_self_package_integrity(string $source_dir): bool|\WP_Error {
        if ($source_dir === '' || !is_dir($source_dir) || is_link($source_dir)) {
            return new \WP_Error(
                'webcare_gatekeeper_tampered_self_package',
                __('Supply-Chain Gatekeeper blocked invalid WebCare Pro update package directory.', 'webcare-pro-security')
            );
        }

        $real_source = realpath($source_dir);
        if (!is_string($real_source) || $real_source === '') {
            return new \WP_Error(
                'webcare_gatekeeper_tampered_self_package',
                __('Supply-Chain Gatekeeper could not resolve WebCare Pro update package root.', 'webcare-pro-security')
            );
        }
        $norm_source = rtrim(str_replace('\\', '/', $real_source), '/') . '/';

        $main_file = $real_source . '/webcare-pro-security.php';
        if (!is_file($main_file) || is_link($main_file)) {
            return new \WP_Error(
                'webcare_gatekeeper_tampered_self_package',
                __('Supply-Chain Gatekeeper blocked spoofed "webcare-pro-security" package missing main plugin header.', 'webcare-pro-security')
            );
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Bounded header read of unpacked plugin bootstrap
        $header_blob = (string) @file_get_contents($main_file, false, null, 0, 8192);
        if (preg_match('/^\s*\*\s*Version:\s*([0-9A-Za-z._+-]+)/mi', $header_blob, $vm) !== 1) {
            return new \WP_Error(
                'webcare_gatekeeper_tampered_self_package',
                __('Supply-Chain Gatekeeper blocked "webcare-pro-security" package with missing Version header.', 'webcare-pro-security')
            );
        }
        $pkg_version = trim((string) $vm[1]);

        $manifest_rel  = \WebCareProScanner\Security\ReleaseManifest::PATH;
        $manifest_path = $real_source . '/' . $manifest_rel;
        if (!is_file($manifest_path) || is_link($manifest_path)) {
            return new \WP_Error(
                'webcare_gatekeeper_tampered_self_package',
                __('Supply-Chain Gatekeeper blocked spoofed "webcare-pro-security" package missing cryptographic release manifest.', 'webcare-pro-security')
            );
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Bounded manifest read
        $raw_manifest = @file_get_contents($manifest_path, false, null, 0, \WebCareProScanner\Security\ReleaseManifest::MAX_BYTES + 1);
        if (!is_string($raw_manifest) || $raw_manifest === '') {
            return new \WP_Error(
                'webcare_gatekeeper_tampered_self_package',
                __('Supply-Chain Gatekeeper blocked unreadable WebCare Pro release manifest.', 'webcare-pro-security')
            );
        }

        $trusted_keys = \WebCareProScanner\Security\ReleaseManifest::trusted_keys();
        if (!empty($trusted_keys)) {
            $sig_path = $real_source . '/' . \WebCareProScanner\Security\ReleaseManifest::SIGNATURE_PATH;
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Bounded signature read
            $raw_sig  = (is_file($sig_path) && !is_link($sig_path))
                ? (string) @file_get_contents($sig_path, false, null, 0, \WebCareProScanner\Security\ReleaseManifest::MAX_SIGNATURE_BYTES + 1)
                : '';
            $manifest = \WebCareProScanner\Security\ReleaseManifest::verify($raw_manifest, $raw_sig, $pkg_version, $trusted_keys);
        } else {
            // When no release keys are pinned, still enforce strict manifest schema + exact SHA-256 + no untracked PHP files.
            $manifest = \WebCareProScanner\Security\ReleaseManifest::parse($raw_manifest, $pkg_version);
            if ($manifest !== null && ($manifest['plugin'] ?? '') !== 'webcare-pro-security') {
                $manifest = null;
            }
        }

        if ($manifest === null || empty($manifest['files']) || !is_array($manifest['files'])) {
            return new \WP_Error(
                'webcare_gatekeeper_tampered_self_package',
                __('Supply-Chain Gatekeeper blocked tampered or unauthenticated "webcare-pro-security" release manifest.', 'webcare-pro-security')
            );
        }

        $manifest_files = $manifest['files'];
        foreach ($manifest_files as $rel_path => $entry) {
            $target = $real_source . '/' . $rel_path;
            if (!is_file($target) || is_link($target)) {
                return new \WP_Error(
                    'webcare_gatekeeper_tampered_self_package',
                    sprintf(
                        /* translators: %s: relative file path */
                        __('Supply-Chain Gatekeeper blocked "webcare-pro-security" package with missing manifest file: %s', 'webcare-pro-security'),
                        $rel_path
                    )
                );
            }
            $real_target = realpath($target);
            if (!is_string($real_target) || !str_starts_with(str_replace('\\', '/', $real_target), $norm_source)) {
                return new \WP_Error(
                    'webcare_gatekeeper_tampered_self_package',
                    __('Supply-Chain Gatekeeper blocked path-escaping file in WebCare Pro package.', 'webcare-pro-security')
                );
            }
            $live_size = @filesize($target);
            $live_hash = @hash_file('sha256', $target);
            if (!is_int($live_size) || $live_size !== (int) $entry['size'] || !is_string($live_hash) || !hash_equals((string) $entry['sha256'], $live_hash)) {
                return new \WP_Error(
                    'webcare_gatekeeper_tampered_self_package',
                    sprintf(
                        /* translators: %s: relative file path */
                        __('Supply-Chain Gatekeeper blocked tampered file inside "webcare-pro-security" package: %s', 'webcare-pro-security'),
                        $rel_path
                    )
                );
            }
        }

        // Reject symlinks or untracked executable scripts injected outside the release manifest
        $it = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($real_source, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::SELF_FIRST
        );
        $allowed_meta = [
            \WebCareProScanner\Security\ReleaseManifest::PATH           => true,
            \WebCareProScanner\Security\ReleaseManifest::SIGNATURE_PATH => true,
        ];
        foreach ($it as $entry_info) {
            /** @var \SplFileInfo $entry_info */
            if ($entry_info->isLink()) {
                return new \WP_Error(
                    'webcare_gatekeeper_tampered_self_package',
                    __('Supply-Chain Gatekeeper blocked symlink inside "webcare-pro-security" package.', 'webcare-pro-security')
                );
            }
            if (!$entry_info->isFile()) {
                continue;
            }
            $entry_norm = str_replace('\\', '/', $entry_info->getPathname());
            if (!str_starts_with($entry_norm, $norm_source)) {
                continue;
            }
            $rel = substr($entry_norm, strlen($norm_source));
            if (isset($manifest_files[$rel]) || isset($allowed_meta[$rel])) {
                continue;
            }
            $ext = strtolower((string) pathinfo($rel, PATHINFO_EXTENSION));
            if (in_array($ext, ['php', 'phtml', 'phar', 'inc', 'php3', 'php4', 'php5', 'php7', 'php8'], true)) {
                return new \WP_Error(
                    'webcare_gatekeeper_tampered_self_package',
                    sprintf(
                        /* translators: %s: relative file path */
                        __('Supply-Chain Gatekeeper blocked untracked executable file inside "webcare-pro-security" package: %s', 'webcare-pro-security'),
                        $rel
                    )
                );
            }
        }

        return true;
    }

    /**
     * Delete directory recursively.
     */
    private static function delete_dir_recursive(string $dir) {
        if (!is_dir($dir) || is_link($dir)) return;
        $files = array_diff(scandir($dir) ?: [], ['.', '..']);
        foreach ($files as $file) {
            $item = "$dir/$file";
            if (is_link($item)) {
                wp_delete_file($item);
            } elseif (is_dir($item)) {
                self::delete_dir_recursive($item);
            } else {
                wp_delete_file($item);
            }
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Fallback directory cleanup for internal rollback snapshot
        @rmdir($dir);
    }
}
