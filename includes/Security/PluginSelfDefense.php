<?php
declare(strict_types=1);

namespace WebCareProScanner\Security;

use WebCareProScanner\System\SettingsManager;
use WebCareProScanner\Notifications\WebhookService;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * PluginSelfDefense
 *
 * Provides cryptographic attestation, anti-tamper monitoring, and integrity defense
 * for the WebCare Pro Security & Firewall plugin files. Detects missing files (e.g. deleted by host
 * scanners / mod_security), altered code, and rogue files dropped into the plugin folder.
 */
class PluginSelfDefense {

    const DB_LAST_AUDIT_OPTION = 'webcareproscan_self_defense_last_audit';
    const CRON_HOOK = 'webcareproscan_self_defense_watchdog_event';

    /**
     * Bootstrap the Self Defense engine & watchdog hooks
     */
    public static function init() {
        add_action('admin_notices', [__CLASS__, 'render_tamper_warning_notice']);

        if (class_exists('\\WebCareProScanner\\System\\Cron\\CronControlCenter')) {
            add_action(self::CRON_HOOK, static function () {
                \WebCareProScanner\System\Cron\CronControlCenter::invoke_task_handler(self::CRON_HOOK, 'wp_cron');
            });

            add_action('init', static function () {
                \WebCareProScanner\System\Cron\CronControlCenter::ensure_scheduled(self::CRON_HOOK, 300, 'twicedaily');
            }, 20);
            return;
        }

        add_action(self::CRON_HOOK, [__CLASS__, 'run_scheduled_watchdog']);

        // Schedule event if not already registered (deferred to init to prevent early textdomain loading)
        add_action('init', function () {
            if (!wp_next_scheduled(self::CRON_HOOK)) {
                wp_schedule_event(time() + 300, 'twicedaily', self::CRON_HOOK);
            }
        });
    }

    /**
     * Run full self-integrity attestation audit
     *
     * @param bool $force_recheck
     * @return array
     */
    public static function run_audit(bool $force_recheck = false): array {
        $baseline = self::read_local_manifest();
        $manifest = $baseline['files'];
        $plugin_dir = rtrim(WEBCAREPROSCAN_PATH, '/\\') . DIRECTORY_SEPARATOR;

        // If authoritative manifest is missing or empty, flag critical tamper state
        if (empty($manifest)) {
            $audit_result = [
                'success'          => false,
                'status'           => 'compromised',
                'manifest_trust'   => $baseline['trust'],
                'has_issues'       => true,
                'checked_at'       => current_time('mysql'),
                'timestamp'        => time(),
                'total_tracked'    => 0,
                'verified_count'   => 0,
                'missing_count'    => 1,
                'modified_count'   => 0,
                'untracked_count'  => 0,
                'missing_files'    => [[
                    'path'          => 'includes/System/plugin-manifest.json',
                    'status'        => 'missing',
                    'expected_size' => 0,
                    'severity'      => 'critical',
                    'detail'        => __('The release manifest is missing, invalid, or cannot be authenticated with the configured release keys.', 'webcare-pro-security'),
                ]],
                'modified_files'   => [],
                'untracked_files'  => [],
                'plugin_version'   => defined('WEBCAREPROSCAN_VERSION') ? WEBCAREPROSCAN_VERSION : '1.21.0',
            ];
            update_option(self::DB_LAST_AUDIT_OPTION, $audit_result, false);

            if (class_exists('\\WebCareProScanner\\Notifications\\NotificationDispatcher')) {
                \WebCareProScanner\Notifications\NotificationDispatcher::trigger('plugin_file_missing', [
                    'severity' => 'critical',
                    'message'  => __('CRITICAL: Authoritative plugin self-defense manifest is missing or unreadable.', 'webcare-pro-security'),
                    'details'  => ['file' => 'includes/System/plugin-manifest.json'],
                ]);
            }

            return $audit_result;
        }

        $missing_files  = [];
        $modified_files = [];
        $untracked_files = [];
        $verified_count = 0;
        $total_tracked  = count($manifest);

        // 1. Verify all officially expected files
        foreach ($manifest as $rel_path => $expected_meta) {
            $expected_hash = is_array($expected_meta) ? ($expected_meta['sha256'] ?? '') : (string)$expected_meta;
            $expected_size = is_array($expected_meta) ? ($expected_meta['size'] ?? 0) : 0;

            // Normalize path for current OS
            $fs_path = $plugin_dir . str_replace('/', DIRECTORY_SEPARATOR, $rel_path);

            if (!is_file($fs_path) || !\WebCareProScanner\Filesystem\PathValidator::is_inside_root($fs_path, $plugin_dir, true)) {
                $missing_files[] = [
                    'path'          => $rel_path,
                    'status'        => 'missing',
                    'expected_size' => $expected_size,
                    'severity'      => 'critical',
                    'detail'        => __('File is missing or was deleted by host security scanner / mod_security.', 'webcare-pro-security'),
                ];
                continue;
            }

            // Calculate live SHA-256
            $live_hash = @hash_file('sha256', $fs_path);
            $live_size = @filesize($fs_path) ?: 0;

            if ($live_hash !== $expected_hash || $live_size !== $expected_size) {
                $modified_files[] = [
                    'path'          => $rel_path,
                    'status'        => 'modified',
                    'expected_hash' => $expected_hash,
                    'live_hash'     => $live_hash,
                    'expected_size' => $expected_size,
                    'live_size'     => $live_size,
                    'severity'      => 'high',
                    'detail'        => __('File size or content hash differs from the release manifest.', 'webcare-pro-security'),
                ];
            } else {
                $verified_count++;
            }
        }

        // 2. Discover foreign/untracked files inside plugin directory
        $untracked_files = self::find_untracked_files($plugin_dir, $manifest);

        $has_issues = !empty($missing_files) || !empty($modified_files) || !empty($untracked_files);
        $status = $has_issues ? 'compromised' : 'pristine';

        $audit_result = [
            'success'          => true,
            'status'           => $status,
            'manifest_trust'   => $baseline['trust'],
            'has_issues'       => $has_issues,
            'checked_at'       => current_time('mysql'),
            'timestamp'        => time(),
            'total_tracked'    => $total_tracked,
            'verified_count'   => $verified_count,
            'missing_count'    => count($missing_files),
            'modified_count'   => count($modified_files),
            'untracked_count'  => count($untracked_files),
            'missing_files'    => $missing_files,
            'modified_files'   => $modified_files,
            'untracked_files'  => $untracked_files,
            'plugin_version'   => defined('WEBCAREPROSCAN_VERSION') ? WEBCAREPROSCAN_VERSION : '1.20.0',
        ];

        // Store latest audit state
        update_option(self::DB_LAST_AUDIT_OPTION, $audit_result, false);

        return $audit_result;
    }

    /**
     * Retrieve the official cryptographic baseline manifest
     * Loads the packaged manifest and checks its signature when release keys are configured.
     *
     * @return array<string, array{sha256: string, size: int}>
     */
    public static function get_baseline_manifest(): array {
        return self::read_local_manifest()['files'];
    }

    private static function read_local_manifest(): array {
        $raw = self::read_release_file(ReleaseManifest::PATH, ReleaseManifest::MAX_BYTES);
        $version = defined('WEBCAREPROSCAN_VERSION') ? WEBCAREPROSCAN_VERSION : '';
        $keys = ReleaseManifest::trusted_keys();
        if ($keys === []) {
            $manifest = ReleaseManifest::parse($raw, $version);
            return ['files' => $manifest['files'] ?? [], 'trust' => $manifest === null ? 'invalid' : 'unverified'];
        }
        $signature = self::read_release_file(ReleaseManifest::SIGNATURE_PATH, ReleaseManifest::MAX_SIGNATURE_BYTES);
        $manifest = ReleaseManifest::verify($raw, $signature, $version, $keys);
        return ['files' => $manifest['files'] ?? [], 'trust' => $manifest === null ? 'invalid' : 'verified'];
    }

    private static function read_release_file(string $relative, int $limit): string {
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Bounded read of a fixed release path.
        $body = @file_get_contents(WEBCAREPROSCAN_PATH . $relative, false, null, 0, $limit + 1);
        return is_string($body) ? $body : '';
    }

    /**
     * Dynamically generate manifest map of all valid plugin files
     *
     * @return array
     */
    public static function generate_local_manifest(): array {
        $plugin_dir = rtrim(WEBCAREPROSCAN_PATH, '/\\');
        $files = [];

        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($plugin_dir, \RecursiveDirectoryIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::SELF_FIRST
        );

        foreach ($iterator as $item) {
            if (!$item->isFile()) {
                continue;
            }
            $real_path = $item->getPathname();
            $rel_path = str_replace([$plugin_dir . DIRECTORY_SEPARATOR, $plugin_dir . '/'], '', $real_path);
            $rel_path = ltrim(str_replace('\\', '/', $rel_path), '/');

            // Skip developer & temporary files
            if (preg_match('#^(?:\.git|\.github|\.agents|\.gemini|\.phpunit\.cache|tests|vendor|node_modules|scripts|src|dist|tmp|scratch|\.system_generated|\.DS_Store)(?:/|$)#i', $rel_path)) {
                continue;
            }
            if (
                in_array($rel_path, ['.gitignore', '.gitattributes', '.editorconfig', 'composer.json', 'composer.lock', 'package.json', 'package-lock.json', 'phpunit.xml', 'phpunit.xml.dist', 'tsconfig.json', 'webpack.config.js', 'AGENTS.md', 'how_to_unlock.md', 'README.md', 'changelog.txt', 'version.json', 'features.md', 'compose.yaml', 'uploads.ini'], true)
                || (!str_contains($rel_path, '/') && str_ends_with(strtolower($rel_path), '.md'))
            ) {
                continue;
            }
            if (in_array($rel_path, [ReleaseManifest::PATH, ReleaseManifest::SIGNATURE_PATH], true) || substr($rel_path, -4) === '.map' || substr($rel_path, -4) === '.log' || substr($rel_path, -4) === '.zip' || preg_match('#^assets/(icon|banner)-\d+x\d+\.(png|jpg)$#i', $rel_path)) {
                continue;
            }

            $files[$rel_path] = [
                'sha256' => @hash_file('sha256', $real_path),
                'size'   => @filesize($real_path) ?: 0,
            ];
        }

        return $files;
    }

    /**
     * Discover any rogue/untracked files inside the plugin root
     *
     * @param string $plugin_dir
     * @param array $manifest
     * @return array
     */
    private static function find_untracked_files(string $plugin_dir, array $manifest): array {
        $untracked = [];
        try {
            $iterator = new \RecursiveIteratorIterator(
                new \RecursiveDirectoryIterator($plugin_dir, \RecursiveDirectoryIterator::SKIP_DOTS),
                \RecursiveIteratorIterator::SELF_FIRST
            );

            foreach ($iterator as $item) {
                if (!$item->isFile()) {
                    continue;
                }
                $real_path = $item->getPathname();
                $rel_path = str_replace([$plugin_dir, str_replace('/', DIRECTORY_SEPARATOR, $plugin_dir)], '', $real_path);
                $rel_path = ltrim(str_replace('\\', '/', $rel_path), '/');

                // Skip dev folders, node_modules, temp files
                if (preg_match('#^(?:\.git|\.github|\.agents|\.gemini|\.phpunit\.cache|tests|vendor|node_modules|scripts|src|dist|tmp|scratch|\.system_generated|\.DS_Store)(?:/|$)#i', $rel_path)) {
                    continue;
                }
                if (
                    in_array($rel_path, ['.gitignore', '.gitattributes', '.editorconfig', 'composer.json', 'composer.lock', 'package.json', 'package-lock.json', 'phpunit.xml', 'phpunit.xml.dist', 'tsconfig.json', 'webpack.config.js', 'AGENTS.md', 'how_to_unlock.md', 'README.md', 'changelog.txt', 'version.json', 'features.md', 'compose.yaml', 'uploads.ini'], true)
                    || (!str_contains($rel_path, '/') && str_ends_with(strtolower($rel_path), '.md'))
                ) {
                    continue;
                }
                if (in_array($rel_path, [ReleaseManifest::PATH, ReleaseManifest::SIGNATURE_PATH], true) || substr($rel_path, -4) === '.map' || substr($rel_path, -4) === '.log' || substr($rel_path, -4) === '.zip' || preg_match('#^assets/(icon|banner)-\d+x\d+\.(png|jpg)$#i', $rel_path)) {
                    continue;
                }

                // Check against manifest
                if (!isset($manifest[$rel_path])) {
                    $untracked[] = [
                        'path'     => $rel_path,
                        'status'   => 'untracked',
                        'size'     => @filesize($real_path) ?: 0,
                        'severity' => 'medium',
                        'detail'   => __('Unknown or extraneous file detected in plugin directory.', 'webcare-pro-security'),
                    ];
                }
            }
        } catch (\Throwable $e) {
            // Ignore filesystem permission errors
        }

        return $untracked;
    }

    /**
     * Scheduled watchdog check
     */
    public static function run_scheduled_watchdog(bool $bypass_disabled = false) {
        $settings = SettingsManager::get_settings();
        if (!$bypass_disabled && empty($settings['self_defense_watchdog_enabled'])) {
            return;
        }

        $audit = self::run_audit(true);

        if (!empty($audit['has_issues'])) {
            // Dispatch granular events via NotificationDispatcher
            if (!empty($audit['modified_count'])) {
                \WebCareProScanner\Notifications\NotificationDispatcher::trigger('plugin_file_tampered', [
                    'severity' => 'critical',
                    'message'  => sprintf(
                        /* translators: %d: number of modified files */
                        __('Plugin Self-Defense detected %d modified plugin file(s) with SHA256 checksum mismatches.', 'webcare-pro-security'),
                        $audit['modified_count']
                    ),
                    'details'  => [
                        'modified_count' => $audit['modified_count'],
                        'sample_files'   => array_column(array_slice($audit['modified_files'], 0, 5), 'path'),
                    ],
                ]);
            }

            if (!empty($audit['missing_count'])) {
                \WebCareProScanner\Notifications\NotificationDispatcher::trigger('plugin_file_missing', [
                    'severity' => 'critical',
                    'message'  => sprintf(
                        /* translators: %d: number of missing files */
                        __('Plugin Self-Defense detected %d missing or host-deleted plugin core file(s).', 'webcare-pro-security'),
                        $audit['missing_count']
                    ),
                    'details'  => [
                        'missing_count' => $audit['missing_count'],
                        'sample_files'  => array_column(array_slice($audit['missing_files'], 0, 5), 'path'),
                    ],
                ]);
            }
        }
    }

    /**
     * Render persistent admin notice across wp-admin if self-defense detects missing/modified files
     */
    public static function render_tamper_warning_notice() {
        if (!current_user_can('manage_options')) {
            return;
        }

        $audit = get_option(self::DB_LAST_AUDIT_OPTION, null);
        if (!$audit || empty($audit['has_issues'])) {
            return;
        }

        $missing_count  = (int) ($audit['missing_count'] ?? 0);
        $modified_count = (int) ($audit['modified_count'] ?? 0);
        $audit_url      = admin_url('admin.php?page=webcare-pro-backups&tab=diagnostics&section=self_defense');

        echo '<div class="notice notice-error" style="padding: 14px 18px; border-left: 4px solid #ef4444; background: #fff1f2; box-shadow: 0 2px 6px rgba(239, 68, 68, 0.15); margin-top: 15px;">';
        echo '<div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px;">';
        echo '<div style="font-size: 13.5px; color: #991b1b; line-height: 1.5;">';
        echo '<strong><span class="dashicons dashicons-shield" style="font-size: 18px; margin-right: 4px; vertical-align: -2px;"></span> ' . esc_html__('WebCare Pro Security Self-Defense Alert:', 'webcare-pro-security') . '</strong> ';

        if ($missing_count > 0 && $modified_count > 0) {
            /* translators: 1: number of missing files, 2: number of modified files */
            echo esc_html(sprintf(__('Detected %1$d missing file(s) and %2$d modified file(s) in this plugin installation. A host scanner or upload error may have deleted critical security modules.', 'webcare-pro-security'), $missing_count, $modified_count));
        } elseif ($missing_count > 0) {
            /* translators: %d: number of missing files */
            echo esc_html(sprintf(__('Detected %1$d missing core file(s) in this plugin installation (e.g. deleted by host security or incomplete zip upload).', 'webcare-pro-security'), $missing_count));
        } else {
            /* translators: %d: number of modified files */
            echo esc_html(sprintf(__('Detected %1$d modified/tampered file(s) in the security scanner directory.', 'webcare-pro-security'), $modified_count));
        }
        echo '</div>';

        echo '<div style="display: flex; gap: 8px;">';
        echo '<a href="' . esc_url($audit_url) . '" class="button button-primary" style="background: #dc2626; border-color: #b91c1c; font-weight: 700; padding: 2px 14px;">';
        echo esc_html__('View Self-Defense Diagnostics & Verify', 'webcare-pro-security');
        echo '</a>';
        echo '</div>';

        echo '</div>';
        echo '</div>';
    }

    /**
     * Remote GitHub manifest downloads are disabled to keep self-defense verification 100% local and bundled.
     *
     * @param bool $force_refresh
     * @return array|null
     */
    public static function get_remote_github_manifest(bool $force_refresh = false): ?array {
        return null;
    }

    /**
     * Audit local files strictly against the bundled plugin-manifest.json (zero remote fetches).
     *
     * @param bool $force_refresh
     * @return array
     */
    public static function audit_against_github(bool $force_refresh = false): array {
        $audit = self::run_audit(true);
        $baseline = self::get_baseline_manifest();

        return [
            'success'          => true,
            'github_version'   => WEBCAREPROSCAN_VERSION,
            'manifest_intact'  => empty($audit['has_issues']),
            'manifest_trust'   => 'local_bundled',
            'total_remote'     => count($baseline),
            'verified_count'   => (int) ($audit['verified_count'] ?? 0),
            'missing_count'    => (int) ($audit['missing_count'] ?? 0),
            'modified_count'   => (int) ($audit['modified_count'] ?? 0),
            'missing_files'    => (array) ($audit['missing_files'] ?? []),
            'modified_files'   => (array) ($audit['modified_files'] ?? []),
            'checked_at'       => (string) ($audit['checked_at'] ?? current_time('mysql')),
        ];
    }

    /**
     * Direct writes into the plugin's own directory are disabled for WordPress.org compliance.
     */
    public static function restore_file_from_release(string $rel_path, string $archive_path): array {
        if (!current_user_can('manage_options') || !current_user_can('update_plugins') || !wp_is_file_mod_allowed('webcare_release_restore')) {
            return ['success' => false, 'message' => __('Plugin file changes are unavailable for this administrator or site.', 'webcare-pro-security')];
        }

        return [
            'success' => false,
            'message' => __('Direct writes inside the plugin directory are disabled. Please reinstall or update WebCare Pro Security & Firewall from Plugins → Add New.', 'webcare-pro-security'),
        ];
    }
}

