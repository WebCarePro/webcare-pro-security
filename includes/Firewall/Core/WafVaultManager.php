<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall\Core;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * WafVaultManager
 *
 * High-performance, zero-SQL JSON storage engine for high-churn WAF statistics,
 * ghost trap catches, and daily log indexes. Operates under WP_CONTENT_DIR . '/webcare-waf/vault/'.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class WafVaultManager {

    private const VAULT_DIR_NAME = 'webcare-waf/vault';

    /**
     * Get the canonical path to the emergency safe mode marker.
     *
     * @return string
     */
    public static function get_safe_mode_marker_path(): string {
        $base = WP_CONTENT_DIR;
        return wp_normalize_path(rtrim($base, '/\\') . '/webcare-waf/.rescue_pause_until');
    }

    /**
     * Get the canonical path to the preload rescue allowlist file.
     *
     * @return string
     */
    public static function get_preload_allow_path(): string {
        $base = WP_CONTENT_DIR;
        return wp_normalize_path(rtrim($base, '/\\') . '/webcare-waf/.rescue_allow.json');
    }

    /**
     * Resolve relative site storage scope so Multisite subsites never share vault shards/counters.
     */
    private static function get_scoped_vault_rel(): string {
        if (function_exists('is_multisite') && is_multisite() && function_exists('get_current_blog_id')) {
            $blog_id = (int) get_current_blog_id();
            if ($blog_id > 1) {
                return 'webcare-waf/sites/' . $blog_id . '/vault';
            }
        }
        return self::VAULT_DIR_NAME;
    }

    /**
     * Get the WAF vault directory path without mutating permissions or creating directories.
     *
     * @return string
     */
    public static function get_vault_dir_readonly(): string {
        $root = \WebCareProScanner\Core\PrivacyGate::resolve_storage_root(false);
        if ($root === '') {
            return '';
        }
        return wp_normalize_path(rtrim($root, '/\\') . '/vault');
    }

    /**
     * Get and ensure the hardened WAF vault directory path.
     *
     * @return string
     */
    public static function get_vault_dir(): string {
        $root = \WebCareProScanner\Core\PrivacyGate::resolve_storage_root(true);
        if ($root === '') {
            return '';
        }
        $dir  = wp_normalize_path(rtrim($root, '/\\') . '/vault');

        // phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        if (!is_dir($dir)) {
            wp_mkdir_p($dir);
            @chmod($dir, 0750);
        } else {
            @chmod($dir, 0750);
        }
        // phpcs:enable

        self::ensure_vault_secured($dir);

        return $dir;
    }

    /**
     * Ensure .htaccess, web.config, and index.html security guards exist in the vault directory.
     *
     * @param string $dir
     */
    private static function ensure_vault_secured(string $dir): void {
        if (!is_dir($dir) || !wp_is_writable($dir)) {
            return;
        }

        // Hardening 1: Apache 2.4+ / LiteSpeed .htaccess with tamper repair
        $htaccess = $dir . '/.htaccess';
        // phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        $content = "# WebCare Pro Security - Protect Vault Artifacts\n"
            . "Options -Indexes\n"
            . "<IfModule mod_authz_core.c>\n"
            . "    AuthMerging And\n"
            . "    Require all denied\n"
            . "</IfModule>\n";
        $current_htaccess = file_exists($htaccess) ? (string) @file_get_contents($htaccess) : '';
        if ($current_htaccess !== $content) {
            @file_put_contents($htaccess, $content, LOCK_EX);
            @chmod($htaccess, 0600);
        }

        // Hardening 2: IIS web.config deny guard
        $web_config = $dir . '/web.config';
        $web_config_content = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<configuration><system.webServer><authorization><deny users=\"*\"/></authorization></system.webServer></configuration>\n";
        if (!file_exists($web_config)) {
            @file_put_contents($web_config, $web_config_content, LOCK_EX);
            @chmod($web_config, 0600);
        }

        // Hardening 3: Passive HTML index guard (data-only, no PHP file generation)
        $index = $dir . '/index.html';
        $index_content = "<!-- Silence is golden. -->\n";
        $current_index = file_exists($index) ? (string) @file_get_contents($index) : '';
        if ($current_index !== $index_content) {
            @file_put_contents($index, $index_content, LOCK_EX);
            @chmod($index, 0600);
        }
        // phpcs:enable
    }

    /**
     * Increment atomic lifetime and today blocked counters in vault/stats-summary.json.
     * Completely bypasses MySQL wp_options to prevent DB lockups during attack waves.
     *
     * @param int $increment
     * @return array{lifetime_blocked: int, today_blocked: int, updated_at: int}
     */
    public static function increment_blocked_counter(int $increment = 1): array {
        $dir  = self::get_vault_dir();
        $file = $dir . '/stats-summary.json';

        $today = gmdate('Y-m-d');
        $data  = [
            'lifetime_blocked' => 0,
            'today'            => $today,
            'today_blocked'    => 0,
            'updated_at'       => time(),
        ];
        if ($dir === '') {
            return $data;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Atomic file lock for high-concurrency WAF counter
        $fp = @fopen($file, 'c+');
        if ($fp && flock($fp, LOCK_EX)) {
            $size = (int) filesize($file);
            if ($size > 0) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
                $raw = fread($fp, $size);
                if (is_string($raw) && $raw !== '') {
                    $decoded = json_decode($raw, true);
                    if (is_array($decoded)) {
                        $data['lifetime_blocked'] = (int) ($decoded['lifetime_blocked'] ?? 0);
                        if (($decoded['today'] ?? '') === $today) {
                            $data['today_blocked'] = (int) ($decoded['today_blocked'] ?? 0);
                        } else {
                            $data['today_blocked'] = 0;
                        }
                    }
                }
            } else {
                // Initialize from legacy wp_options on first vault creation if available
                $legacy_c = (int) get_option('webcareproscan_lifetime_blocked_counter', 0);
                if ($legacy_c > 0) {
                    $data['lifetime_blocked'] = $legacy_c;
                }
            }

            $data['lifetime_blocked'] += $increment;
            $data['today']            = $today;
            $data['today_blocked']    += $increment;
            $data['updated_at']       = time();

            ftruncate($fp, 0);
            rewind($fp);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
            fwrite($fp, (string) wp_json_encode($data, JSON_PRETTY_PRINT));
            fflush($fp);
            flock($fp, LOCK_UN);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            fclose($fp);
            self::harden_file_permissions($file);
        } else {
            if ($fp) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                fclose($fp);
            }
        }

        return $data;
    }

    /**
     * Atomically reset blocked counters in vault/stats-summary.json and purge daily index logs.
     *
     * @return array{lifetime_blocked: int, today: string, today_blocked: int, updated_at: int}
     */
    public static function reset_stats_summary(): array {
        $dir  = self::get_vault_dir();
        $file = $dir . '/stats-summary.json';

        $today = gmdate('Y-m-d');
        $data  = [
            'lifetime_blocked' => 0,
            'today'            => $today,
            'today_blocked'    => 0,
            'updated_at'       => time(),
        ];
        if ($dir === '') {
            return $data;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fp = @fopen($file, 'c+');
        if ($fp && flock($fp, LOCK_EX)) {
            ftruncate($fp, 0);
            rewind($fp);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
            fwrite($fp, (string) wp_json_encode($data, JSON_PRETTY_PRINT));
            fflush($fp);
            flock($fp, LOCK_UN);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            fclose($fp);
            self::harden_file_permissions($file);
        } elseif ($fp) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            fclose($fp);
        }

        // Also clean up vault/logs/daily-index.json to keep telemetry clean
        $daily_index = $dir . '/logs/daily-index.json';
        if (file_exists($daily_index)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
            $dfp = @fopen($daily_index, 'c+');
            if ($dfp && flock($dfp, LOCK_EX)) {
                ftruncate($dfp, 0);
                rewind($dfp);
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
                fwrite($dfp, (string) wp_json_encode([], JSON_PRETTY_PRINT));
                fflush($dfp);
                flock($dfp, LOCK_UN);
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                fclose($dfp);
                self::harden_file_permissions($daily_index);
            } elseif ($dfp) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                fclose($dfp);
            }
        }

        return $data;
    }

    /**
     * Update daily index summary in vault/logs/daily-index.json for fast O(1) totals and metrics.
     *
     * @param array<string, mixed> $record
     */
    public static function update_daily_index(array $record): void {
        $dir = self::get_vault_dir();
        if ($dir === '') {
            return;
        }
        $dir .= '/logs';
        if (!is_dir($dir)) {
            wp_mkdir_p($dir);
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($dir, 0750);

        $file = $dir . '/daily-index.json';
        $day  = gmdate('Y-m-d');

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fp = @fopen($file, 'c+');
        if ($fp && flock($fp, LOCK_EX)) {
            $index = [];
            $size  = (int) filesize($file);
            if ($size > 0) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
                $raw = fread($fp, $size);
                if (is_string($raw) && $raw !== '') {
                    $decoded = json_decode($raw, true);
                    if (is_array($decoded)) {
                        $index = $decoded;
                    }
                }
            }

            if (!isset($index[$day])) {
                $index[$day] = [
                    'total'       => 0,
                    'blocked'     => 0,
                    'challenged'  => 0,
                    'detected'    => 0,
                    'categories'  => [],
                    'last_update' => time(),
                ];
            }

            $index[$day]['total']++;
            $action = sanitize_key((string) ($record['action_taken'] ?? ''));
            if ($action === 'blocked') {
                $index[$day]['blocked']++;
            } elseif ($action === 'challenge_pow' || $action === 'challenged') {
                $index[$day]['challenged']++;
            } else {
                $index[$day]['detected']++;
            }

            $cat = sanitize_key((string) ($record['rule_category'] ?? 'other'));
            if ($cat !== '') {
                $index[$day]['categories'][$cat] = ($index[$day]['categories'][$cat] ?? 0) + 1;
            }

            $index[$day]['last_update'] = time();

            // Prune index entries older than 60 days
            $cutoff = gmdate('Y-m-d', time() - (60 * 86400));
            foreach ($index as $dateKey => $entry) {
                if ($dateKey < $cutoff) {
                    unset($index[$dateKey]);
                }
            }

            ftruncate($fp, 0);
            rewind($fp);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
            fwrite($fp, (string) wp_json_encode($index, JSON_PRETTY_PRINT));
            fflush($fp);
            flock($fp, LOCK_UN);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            fclose($fp);
            self::harden_file_permissions($file);
        } elseif ($fp) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            fclose($fp);
        }
    }

    /**
     * Retrieve daily index summary for a date or date range.
     *
     * @return array<string, mixed>
     */
    public static function get_daily_index(): array {
        $dir = self::get_vault_dir();
        if ($dir === '') {
            return [];
        }
        $file = $dir . '/logs/daily-index.json';
        if (!file_exists($file)) {
            return [];
        }
        $raw = @file_get_contents($file);
        if (!$raw) {
            return [];
        }
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : [];
    }

    /**
     * Read current stats summary from vault/stats-summary.json.
     *
     * @return array{lifetime_blocked: int, today: string, today_blocked: int, updated_at: int}
     */
    public static function get_stats_summary(): array {
        $dir  = self::get_vault_dir();
        $file = $dir . '/stats-summary.json';

        $today = gmdate('Y-m-d');
        $default = [
            'lifetime_blocked' => (int) get_option('webcareproscan_lifetime_blocked_counter', 0),
            'today'            => $today,
            'today_blocked'    => 0,
            'updated_at'       => time(),
        ];
        if ($dir === '') {
            return $default;
        }

        if (!file_exists($file)) {
            return $default;
        }

        $raw = @file_get_contents($file);
        if (!$raw) {
            return $default;
        }

        $data = json_decode($raw, true);
        if (!is_array($data)) {
            return $default;
        }

        if (($data['today'] ?? '') !== $today) {
            $data['today_blocked'] = 0;
            $data['today']         = $today;
        }

        return [
            'lifetime_blocked' => (int) ($data['lifetime_blocked'] ?? $default['lifetime_blocked']),
            'today'            => (string) ($data['today'] ?? $today),
            'today_blocked'    => (int) ($data['today_blocked'] ?? 0),
            'updated_at'       => (int) ($data['updated_at'] ?? time()),
        ];
    }

    /**
     * Record a ghost-route canary trap hit to vault/ghost-catches.jsonl (append-only stream).
     * Replaces hot wp_options rewrites with bounded rotation at 2 MB and 0600 file permissions.
     *
     * @param array<string, mixed> $event
     * @return bool
     */
    public static function record_ghost_catch(array $event): bool {
        $dir  = self::get_vault_dir();
        if ($dir === '') {
            return false;
        }
        $file = $dir . '/ghost-catches.jsonl';

        // Rotate at 2 MB to prevent unbounded disk growth
        if (file_exists($file) && (filesize($file) ?: 0) > 2097152) {
            $rot = $file . '.1';
            // phpcs:disable WordPress.WP.AlternativeFunctions.unlink_unlink, WordPress.WP.AlternativeFunctions.rename_rename, WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @unlink($rot);
            @rename($file, $rot);
            @chmod($rot, 0600);
            // phpcs:enable
        }

        $line = wp_json_encode($event) . "\n";
        // phpcs:ignore WordPress.WP.AlternativeFileSystem.file_put_contents_file_put_contents
        $written = (bool) @file_put_contents($file, $line, FILE_APPEND | LOCK_EX);
        if ($written) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($file, 0600);
        }
        return $written;
    }

    /**
     * Retrieve recent ghost-trap catches from vault/ghost-catches.jsonl (reverse order).
     * Uses bounded tail-seeking (32 KB buffer) instead of loading the entire file into RAM via file().
     *
     * @param int $limit
     * @return array<int, array<string, mixed>>
     */
    public static function get_ghost_catches(int $limit = 100): array {
        $dir  = self::get_vault_dir();
        if ($dir === '') {
            return [];
        }
        $file = $dir . '/ghost-catches.jsonl';

        if (!file_exists($file)) {
            // Fallback to legacy option if vault file does not exist yet
            $legacy = get_option('webcareproscan_ghost_trap_catches', []);
            return is_array($legacy) ? array_slice($legacy, 0, $limit) : [];
        }

        $fsize = filesize($file) ?: 0;
        if ($fsize <= 0) {
            return [];
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fp = @fopen($file, 'rb');
        if (!$fp) {
            return [];
        }

        // Read at most the last 32 KB to strictly eliminate OOM risks on active sites
        $chunk_size = min($fsize, 32768);
        fseek($fp, -$chunk_size, SEEK_END);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
        $buffer = fread($fp, $chunk_size);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
        fclose($fp);

        if (!is_string($buffer) || $buffer === '') {
            return [];
        }

        $lines = explode("\n", $buffer);
        // If we read a partial chunk from the middle of the file, drop the incomplete first line
        if ($chunk_size < $fsize) {
            array_shift($lines);
        }

        $catches = [];
        for ($i = count($lines) - 1; $i >= 0; $i--) {
            $line = trim($lines[$i]);
            if ($line === '' || $line[0] !== '{') {
                continue;
            }
            $decoded = json_decode($line, true);
            if (is_array($decoded)) {
                $catches[] = $decoded;
                if (count($catches) >= $limit) {
                    break;
                }
            }
        }

        return $catches;
    }

    /**
     * Enforce strict 0600 file permissions on sensitive vault files.
     */
    private static function harden_file_permissions(string $file): void {
        if ($file !== '' && file_exists($file)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($file, 0600);
        }
    }

    /**
     * Explicitly harden the vault directory (0750), logs subdirectory (0750),
     * server guard files, and all vault JSON/JSONL telemetry files (0600).
     *
     * @return array{hardened_files: int, vault_dir: string}
     */
    public static function harden_all_vault_permissions(): array {
        $dir      = self::get_vault_dir();
        if ($dir === '') {
            return [];
        }
        $logs_dir = $dir . '/logs';
        if (!is_dir($logs_dir)) {
            wp_mkdir_p($logs_dir);
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($logs_dir, 0750);

        $root_files = @glob($dir . '/*.{json,jsonl}', GLOB_BRACE) ?: [];
        $log_files  = @glob($logs_dir . '/*.{json,jsonl}', GLOB_BRACE) ?: [];
        $targets    = array_merge($root_files, $log_files);

        $waf_base_dir = dirname($dir);
        if (class_exists('\\WebCareProScanner\\Firewall\\MicroWafCompiler')) {
            $preload_targets = [
                \WebCareProScanner\Firewall\MicroWafCompiler::get_compiled_file_path(),
                \WebCareProScanner\Firewall\MicroWafCompiler::get_caf_compiled_file_path(),
                \WebCareProScanner\Firewall\MicroWafCompiler::get_caf_compiled_sig_path(),
            ];
        } else {
            $preload_targets = [
                $waf_base_dir . '/micro-waf-compiled.php',
                $waf_base_dir . '/webcare-caf-compiled-rules.json',
                $waf_base_dir . '/webcare-caf-compiled-rules.sig',
            ];
        }
        foreach (array_unique($preload_targets) as $preload_file) {
            if (is_string($preload_file) && $preload_file !== '' && file_exists($preload_file)) {
                $targets[] = $preload_file;
            }
        }

        $hardened = 0;
        foreach ($targets as $file) {
            if (!is_string($file) || !file_exists($file)) {
                continue;
            }
            self::harden_file_permissions($file);
            $hardened++;
        }

        return [
            'hardened_files' => $hardened,
            'vault_dir'      => $dir,
        ];
    }

    /**
     * Resolve an isolated private storage subdirectory for WebCare Pro artifacts
     * (server configs, DB backups, remediation snapshots, quarantine).
     *
     * Priority:
     * 1. Explicit WEBCARE_WAF_STORAGE_DIR (outside webroot when configured)
     * 2. VaultLocator::resolveRoot() (or PrivacyGate::resolve_storage_root()) inside protected uploads vault
     *
     * @param string $subdir Clean subdirectory name (e.g. 'server-configs', 'db-backups', 'remediation-backups').
     * @return array{dir: string, outside_docroot: bool, source: string}
     */
    public static function resolve_isolated_subdir(string $subdir): array {
        $clean_sub = preg_replace('/[^a-zA-Z0-9_\-]/', '', $subdir) ?: 'vault';
        $site_suffix = '';
        if (function_exists('is_multisite') && is_multisite() && function_exists('get_current_blog_id')) {
            $blog_id = (int) get_current_blog_id();
            if ($blog_id > 1) {
                $site_suffix = '/sites/' . $blog_id;
            }
        }

        // 1. Explicit operator constant
        if (defined('WEBCARE_WAF_STORAGE_DIR') && is_string(WEBCARE_WAF_STORAGE_DIR) && trim(WEBCARE_WAF_STORAGE_DIR) !== '') {
            $base = rtrim(wp_normalize_path(WEBCARE_WAF_STORAGE_DIR), '/\\') . $site_suffix;
            $dir  = wp_normalize_path($base . '/' . $clean_sub);
            return [
                'dir'             => $dir,
                'outside_docroot' => self::is_path_outside_docroot($dir),
                'source'          => 'constant',
            ];
        }

        // 2. Canonical private vault root (outside webroot when configured, else CSPRNG-protected uploads vault)
        $base_dir = '';
        if (class_exists('\\WebCareProScanner\\Vault\\VaultLocator')) {
            try {
                $base_dir = \WebCareProScanner\Vault\VaultLocator::resolveRoot();
            } catch (\RuntimeException $error) {
                $base_dir = '';
            }
        }
        if ($base_dir === '' && class_exists('\\WebCareProScanner\\Core\\PrivacyGate')) {
            $base_dir = \WebCareProScanner\Core\PrivacyGate::resolve_storage_root(true);
        }
        if ($base_dir === '') {
            return ['dir' => '', 'outside_docroot' => false, 'source' => 'unavailable'];
        }

        $dir = wp_normalize_path(rtrim(str_replace('\\', '/', $base_dir), '/') . $site_suffix . '/' . $clean_sub);
        $outside = self::is_path_outside_docroot($dir);
        return [
            'dir'             => $dir,
            'outside_docroot' => $outside,
            'source'          => $outside ? 'vault_outside_docroot' : 'uploads_vault',
        ];
    }

    /**
     * Check whether a candidate filesystem path lies strictly outside ABSPATH and $_SERVER['DOCUMENT_ROOT'].
     */
    public static function is_path_outside_docroot(string $target_dir): bool {
        $real_dir = @realpath($target_dir) ?: $target_dir;
        $norm_dir = rtrim(str_replace('\\', '/', $real_dir), '/');
        if ($norm_dir === '') {
            return false;
        }

        $roots = [];
        if (defined('ABSPATH')) {
            $real_abspath = @realpath((string) ABSPATH) ?: (string) ABSPATH;
            $roots[] = rtrim(str_replace('\\', '/', $real_abspath), '/');
        }
        if (!empty($_SERVER['DOCUMENT_ROOT']) && is_string($_SERVER['DOCUMENT_ROOT'])) {
            // Normalize native Windows backslashes prior to sanitize_text_field() so realpath() never corrupts drive paths.
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Preserves Windows drive backslashes before realpath()
            $raw_doc = sanitize_text_field(str_replace('\\', '/', (string) $_SERVER['DOCUMENT_ROOT']));
            $real_doc = @realpath($raw_doc) ?: $raw_doc;
            if ($real_doc !== '') {
                $roots[] = rtrim(str_replace('\\', '/', $real_doc), '/');
            }
        }
        if (empty($roots)) {
            return false;
        }

        $is_windows = DIRECTORY_SEPARATOR === '\\';
        foreach (array_unique($roots) as $root) {
            if ($root === '') {
                continue;
            }
            $cmp_dir  = $is_windows ? strtolower($norm_dir) : $norm_dir;
            $cmp_root = $is_windows ? strtolower($root) : $root;
            if ($cmp_dir === $cmp_root || str_starts_with($cmp_dir . '/', $cmp_root . '/')) {
                return false;
            }
        }
        return true;
    }

    /**
     * Create and lock down a private WebCare storage directory (.htaccess, index.html, 0750/0600).
     */
    public static function ensure_subdir_secured(string $dir): bool {
        $dir = wp_normalize_path(untrailingslashit($dir));
        if ($dir === '') {
            return false;
        }
        // phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        if (!is_dir($dir)) {
            wp_mkdir_p($dir);
        }
        @chmod($dir, 0750);
        // phpcs:enable

        if (!is_dir($dir) || !wp_is_writable($dir)) {
            return false;
        }

        self::ensure_vault_secured($dir);
        return true;
    }

    /**
     * Check whether a target path sits inside the canonical 128-bit CSPRNG uploads vault
     * (`webcare-vault-<32hex>`) with its `.htaccess` and `index.html` guards intact.
     *
     * Used by `require_private_subdir()` so zero-config Nginx installs can store
     * non-PHP ephemeral scan queues, HMAC-tokenized vault manifests, empty lock files,
     * and AES-256-GCM encrypted `.quarantine` payloads without an explicit Nginx deny
     * location block, while leaving plaintext `DatabaseBackup` strict via
     * `verify_directory_web_isolation()`.
     */
    private static function is_inside_csprng_uploads_vault(string $dir): bool {
        if ($dir === '' || is_link($dir) || !is_dir($dir)) {
            return false;
        }
        if (!class_exists('\\WebCareProScanner\\Vault\\VaultLocator')) {
            return false;
        }

        try {
            $vault_root = \WebCareProScanner\Vault\VaultLocator::resolveRoot();
        } catch (\RuntimeException) {
            return false;
        }

        $norm_vault = rtrim(wp_normalize_path(@realpath($vault_root) ?: $vault_root), '/');
        $norm_dir   = rtrim(wp_normalize_path(@realpath($dir) ?: $dir), '/');
        if ($norm_vault === '' || $norm_dir === '' || is_link($norm_vault)) {
            return false;
        }
        if (preg_match('/^webcare-vault-[a-f0-9]{32}$/', basename($norm_vault)) !== 1) {
            return false;
        }

        $is_windows = DIRECTORY_SEPARATOR === '\\';
        $cmp_vault  = $is_windows ? strtolower($norm_vault) : $norm_vault;
        $cmp_dir    = $is_windows ? strtolower($norm_dir) : $norm_dir;
        if ($cmp_dir !== $cmp_vault && !str_starts_with($cmp_dir . '/', $cmp_vault . '/')) {
            return false;
        }

        foreach ([$norm_vault, $norm_dir] as $guard_dir) {
            $htaccess = $guard_dir . '/.htaccess';
            $index    = $guard_dir . '/index.html';
            if (!is_file($index) || !is_file($htaccess)) {
                return false;
            }
            $htaccess_body = (string) @file_get_contents($htaccess);
            if (!str_contains($htaccess_body, 'Require all denied')) {
                return false;
            }
        }

        return true;
    }

    public static function require_private_subdir(string $purpose): ?string {
        static $verified = [];

        $location = self::resolve_isolated_subdir($purpose);
        $dir = $location['dir'];
        if (isset($verified[$dir]) && is_dir($dir) && !is_link($dir)) {
            return $dir;
        }
        if ($dir === '' || is_link($dir) || !self::ensure_subdir_secured($dir)) {
            return null;
        }
        if (!self::is_path_outside_docroot($dir) && !self::is_inside_csprng_uploads_vault($dir)) {
            foreach (['txt', 'json', 'log'] as $extension) {
                $isolation = self::verify_directory_web_isolation($dir, $extension);
                if (!in_array($isolation['http_status'], [401, 403, 404], true)) {
                    return null;
                }
            }
        }
        $verified[$dir] = true;
        return $dir;
    }

    /**
     * Verify whether a sensitive storage directory is isolated from public HTTP downloads.
     * Fails closed if files inside webroot return HTTP 200 or run on unverified Nginx/Caddy without deny rules.
     *
     * @return array{protected: bool, outside_docroot: bool, http_status: ?int, reason: string}
     */
    public static function verify_directory_web_isolation(string $dir, string $extension = 'sql'): array {
        if (self::is_path_outside_docroot($dir)) {
            return [
                'protected'       => true,
                'outside_docroot' => true,
                'http_status'     => null,
                'reason'          => 'outside_docroot',
            ];
        }

        $real_dir = wp_normalize_path(@realpath($dir) ?: $dir);
        $roots    = [];
        if (defined('ABSPATH')) {
            $roots[] = rtrim(wp_normalize_path(@realpath((string) ABSPATH) ?: (string) ABSPATH), '/');
        }
        if (!empty($_SERVER['DOCUMENT_ROOT']) && is_string($_SERVER['DOCUMENT_ROOT'])) {
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Preserves Windows drive backslashes before realpath()
            $raw_doc_str = sanitize_text_field(str_replace('\\', '/', (string) $_SERVER['DOCUMENT_ROOT']));
            $roots[] = rtrim(wp_normalize_path(@realpath($raw_doc_str) ?: $raw_doc_str), '/');
        }

        $rel_path = '';
        $is_windows = DIRECTORY_SEPARATOR === '\\';
        foreach (array_unique(array_filter($roots)) as $root) {
            $cmp_dir  = $is_windows ? strtolower($real_dir) : $real_dir;
            $cmp_root = $is_windows ? strtolower($root) : $root;
            if ($rel_path === '' && str_starts_with($cmp_dir . '/', $cmp_root . '/')) {
                $rel_path = ltrim(substr($real_dir, strlen($root)), '/');
            }
        }

        $can_http_probe = $rel_path !== ''
            && function_exists('home_url')
            && function_exists('wp_safe_remote_get')
            && (PHP_SAPI !== 'cli' || (defined('WP_CLI') && WP_CLI) || (function_exists('has_filter') && has_filter('pre_http_request')) || !empty($GLOBALS['wp_mock_http_callback']));

        if ($can_http_probe) {
            $probe_name = 'wcp-isolation-probe-' . bin2hex(random_bytes(6)) . '.' . sanitize_key($extension);
            $probe_file = rtrim($real_dir, '/') . '/' . $probe_name;
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
            $probe_data = "-- WebCare Pro Isolation Check\n";
            if (@file_put_contents($probe_file, $probe_data, LOCK_EX) !== strlen($probe_data)) {
                wp_delete_file($probe_file);
                return ['protected' => false, 'outside_docroot' => false, 'http_status' => null, 'reason' => 'probe_write_failed'];
            }
            try {
                $probe_url = rtrim((string) home_url('/'), '/') . '/' . $rel_path . '/' . $probe_name;
                $res = \WebCareProScanner\Kernel\PrivacyGateway::httpRequest(
                    '',
                    $probe_url,
                    [
                        'method'      => 'GET',
                        'timeout'     => 3,
                        'redirection' => 0,
                        // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core loopback SSL filter
                        'sslverify'   => apply_filters('https_local_ssl_verify', false),
                        'user-agent'  => 'WEBCARE-Isolation-Probe/1.0',
                    ],
                    true
                );
                if ($res && !is_wp_error($res)) {
                    $code = (int) wp_remote_retrieve_response_code($res);
                    if (in_array($code, [401, 403, 404], true)) {
                        return [
                            'protected'       => true,
                            'outside_docroot' => false,
                            'http_status'     => $code,
                            'reason'          => 'http_denied_verified',
                        ];
                    }
                    if ($code === 200) {
                        return [
                            'protected'       => false,
                            'outside_docroot' => false,
                            'http_status'     => 200,
                            'reason'          => 'http_200_exposed',
                        ];
                    }
                }
            } finally {
                if (function_exists('wp_delete_file')) {
                    wp_delete_file($probe_file);
                } elseif (file_exists($probe_file)) {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
                    @unlink($probe_file);
                }
            }
        }

        // Without live HTTP denial confirmation inside webroot, fail closed on Nginx/Caddy (ignores .htaccess)
        $software = isset($_SERVER['SERVER_SOFTWARE']) ? strtolower(sanitize_text_field(wp_unslash((string) $_SERVER['SERVER_SOFTWARE']))) : '';
        if (str_contains($software, 'nginx') || str_contains($software, 'caddy')) {
            return [
                'protected'       => false,
                'outside_docroot' => false,
                'http_status'     => null,
                'reason'          => 'nginx_unverified_webroot',
            ];
        }

        $htaccess_file = rtrim($real_dir, '/') . '/.htaccess';
        $has_deny      = file_exists($htaccess_file) && str_contains((string) @file_get_contents($htaccess_file), 'Require all denied');
        return [
            'protected'       => $has_deny,
            'outside_docroot' => false,
            'http_status'     => null,
            'reason'          => $has_deny ? 'htaccess_guarded' : 'missing_directory_guard',
        ];
    }
}
