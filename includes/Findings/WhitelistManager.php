<?php
declare(strict_types=1);
namespace WebCareProScanner\Findings;

use WebCareProScanner\Filesystem\PathValidator;

if (!defined('ABSPATH')) {
    exit;
}

/** Independent file baselines and scoped, time-limited review decisions. */
class WhitelistManager {

    /**
     * In-memory cache for site-wide local trusted file SHA-256 baselines (zero DB queries during scans).
     *
     * @var array<string, array<string, mixed>>|null
     */
    private static ?array $trusted_hashes_memory = null;

    /**
     * Protected config files that must never be trusted via local hash baseline.
     */
    private const PROTECTED_BASELINE_BASENAMES = [
        'wp-config.php',
        '.htaccess',
        '.user.ini',
        'php.ini',
        '.env',
    ];

    /**
     * Resolve the isolated filesystem path for the site-wide local SHA-256 baseline registry.
     */
    public static function get_trusted_hashes_registry_path(): string {
        if (class_exists('\\WebCareProScanner\\Firewall\\Core\\WafVaultManager')) {
            $info = \WebCareProScanner\Firewall\Core\WafVaultManager::resolve_isolated_subdir('verified-hashes');
            $dir  = rtrim(str_replace('\\', '/', (string) $info['dir']), '/');
            if ($dir !== '') {
                return $dir . '/trusted-file-hashes.json';
            }
        }
        if (defined('WP_CONTENT_DIR')) {
            return rtrim(str_replace('\\', '/', (string) WP_CONTENT_DIR), '/') . '/webcare-waf/verified-hashes/trusted-file-hashes.json';
        }
        return '';
    }

    /**
     * Load the local trusted-file SHA-256 baseline registry once per request.
     *
     * @return array<string, array<string, mixed>>
     */
    private static function load_trusted_hashes_registry(): array {
        if (self::$trusted_hashes_memory !== null) {
            return self::$trusted_hashes_memory;
        }
        $path = self::get_trusted_hashes_registry_path();
        if ($path === '' || !is_file($path) || !is_readable($path)) {
            self::$trusted_hashes_memory = [];
            return self::$trusted_hashes_memory;
        }
        if (is_link($path)) {
            return [];
        }
        $raw = @file_get_contents($path, false, null, 0, 2097153);
        $decoded = is_string($raw) && strlen($raw) <= 2097152 ? json_decode($raw, true, 8) : null;
        self::$trusted_hashes_memory = is_array($decoded) ? array_filter($decoded, 'is_array') : [];
        return self::$trusted_hashes_memory;
    }

    /**
     * Atomically persist the local trusted-file SHA-256 baseline registry with 0600 permissions.
     *
     * @param array<string, array<string, mixed>> $registry
     */
    private static function save_trusted_hashes_registry(array $registry): bool {
        $path = self::get_trusted_hashes_registry_path();
        if ($path === '') {
            return false;
        }
        $dir = dirname($path);
        if (!is_dir($dir)) {
            @wp_mkdir_p($dir);
        }
        if (!is_dir($dir) || !wp_is_writable($dir)) {
            return false;
        }

        $json = wp_json_encode($registry, JSON_UNESCAPED_SLASHES);
        if (!is_string($json) || strlen($json) > 2097152 || is_link($dir) || is_link($path)) {
            return false;
        }

        $tmp = $dir . '/trusted-file-hashes.' . bin2hex(random_bytes(16)) . '.tmp';
        if (@file_put_contents($tmp, $json, LOCK_EX) !== strlen($json)) {
            wp_delete_file($tmp);
            return false;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Enforces strict 0600 permissions on local security vault registry.
        @chmod($tmp, 0600);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic temp-file replacement prevents torn reads during concurrent scans.
        if (!@rename($tmp, $path)) {
            wp_delete_file($tmp);
            return false;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Enforces strict 0600 permissions on local security vault registry.
        @chmod($path, 0600);
        self::$trusted_hashes_memory = $registry;

        if (class_exists('\\WebCareProScanner\\Integrity\\ChecksumProvider')) {
            \WebCareProScanner\Integrity\ChecksumProvider::reset_verified_cache();
        }
        return true;
    }

    /**
     * Normalize a file path to an ABSPATH-relative path if inside ABSPATH (rejecting symlinks & traversal).
     */
    private static function normalize_baseline_rel_path(string $file_path): string {
        if ($file_path === '' || is_link($file_path)) {
            return '';
        }
        $real_file = realpath($file_path);
        $real_root = defined('ABSPATH') ? realpath((string) ABSPATH) : false;
        if ($real_file === false || $real_root === false) {
            return '';
        }
        $norm_file = str_replace('\\', '/', $real_file);
        $norm_root = rtrim(str_replace('\\', '/', $real_root), '/') . '/';
        if (!str_starts_with($norm_file, $norm_root)) {
            return '';
        }
        $rel = substr($norm_file, strlen($norm_root));
        if ($rel === '' || str_contains($rel, '..')) {
            return '';
        }
        $base = strtolower(basename($norm_file));
        if (in_array($base, self::PROTECTED_BASELINE_BASENAMES, true)) {
            return '';
        }
        return $rel;
    }

    /**
     * Hash-lock a specific file inside ABSPATH into the isolated local SHA-256 baseline registry.
     *
     * @return array<string, mixed>
     */
    public static function trust_file_hash(string $file_path, string $reason = '', string $author = ''): array {
        $abs = self::resolve_file_path($file_path);
        if (!$abs || !is_file($abs) || is_link($abs) || !is_readable($abs)) {
            return ['success' => false, 'message' => 'Physical file not found or symlink rejected.'];
        }
        $rel = self::normalize_baseline_rel_path($abs);
        if ($rel === '') {
            return ['success' => false, 'message' => 'File must reside inside ABSPATH and cannot be a protected config file or symlink.'];
        }

        $sha256 = hash_file('sha256', $abs);
        $size   = filesize($abs);
        if (!is_string($sha256) || $size === false) {
            return ['success' => false, 'message' => 'Unable to compute SHA-256 hash.'];
        }

        if ($author === '' && function_exists('wp_get_current_user')) {
            $u = wp_get_current_user();
            $author = (isset($u->user_login) && $u->user_login !== '') ? (string) $u->user_login : 'admin';
        }

        $registry = self::load_trusted_hashes_registry();
        $registry[$rel] = [
            'sha256'     => $sha256,
            'filesize'   => (int) $size,
            'created_at' => gmdate('c'),
            'created_by' => $author !== '' ? $author : 'admin',
            'reason'     => $reason !== '' ? $reason : 'Verified local baseline',
        ];

        if (!self::save_trusted_hashes_registry($registry)) {
            return ['success' => false, 'message' => 'Failed to persist trusted-file-hashes.json.'];
        }

        return ['success' => true, 'rel_path' => $rel, 'sha256' => $sha256, 'filesize' => (int) $size];
    }

    /**
     * Verify a file against the local SHA-256 baseline registry (zero DB queries).
     */
    public static function is_trusted_file_hash(string $file_path, ?string $current_sha256 = null): bool {
        if ($file_path === '' || is_link($file_path) || !is_file($file_path) || !is_readable($file_path)) {
            return false;
        }
        if (in_array(strtolower(basename($file_path)), self::PROTECTED_BASELINE_BASENAMES, true)) {
            return false;
        }

        $rel = self::normalize_baseline_rel_path($file_path);
        if ($rel !== '') {
            $registry = self::load_trusted_hashes_registry();
            if (isset($registry[$rel])) {
                $entry = $registry[$rel];
                $stored_sha = (string) ($entry['sha256'] ?? '');
                $stored_size = isset($entry['filesize']) ? (int) $entry['filesize'] : -1;
                $actual_size = filesize($file_path);
                if ($stored_sha !== '' && $actual_size !== false && ($stored_size < 0 || $actual_size === $stored_size)) {
                    $actual_sha = $current_sha256 ?: hash_file('sha256', $file_path);
                    if (is_string($actual_sha) && hash_equals($stored_sha, $actual_sha)) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * Snapshot all code files in a plugin or theme directory into the local SHA-256 baseline.
     *
     * @return array<string, mixed>
     */
    public static function snapshot_extension_baseline(string $slug, string $type = 'plugin', string $author = ''): array {
        $clean_slug = preg_replace('/[^a-zA-Z0-9_\-]/', '', $slug) ?? '';
        if ($clean_slug === '') {
            return ['success' => false, 'message' => 'Invalid extension slug.'];
        }

        $base_dir = '';
        if ($type === 'theme') {
            $theme_root = function_exists('get_theme_root') ? (string) get_theme_root($clean_slug) : '';
            $base_dir = $theme_root === '' ? '' : rtrim(wp_normalize_path($theme_root), '/') . '/' . $clean_slug;
        } else {
            $plugin_root = defined('WP_PLUGIN_DIR') ? (string) WP_PLUGIN_DIR : '';
            $base_dir = $plugin_root === '' ? '' : rtrim(wp_normalize_path($plugin_root), '/') . '/' . $clean_slug;
        }

        if ($base_dir === '' || !is_dir($base_dir)) {
            return ['success' => false, 'message' => "Extension directory not found: {$clean_slug}"];
        }

        $registry = self::load_trusted_hashes_registry();
        $allowed_exts = ['php', 'js', 'mjs', 'cjs', 'html'];
        $max_files = 5000;
        $max_bytes = 5 * 1024 * 1024;
        $hashed_count = 0;

        $it = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($base_dir, \FilesystemIterator::SKIP_DOTS)
        );

        foreach ($it as $file_info) {
            if ($hashed_count >= $max_files) {
                break;
            }
            if (!$file_info->isFile() || $file_info->isLink()) {
                continue;
            }
            $ext = strtolower($file_info->getExtension());
            if (!in_array($ext, $allowed_exts, true)) {
                continue;
            }
            if ($file_info->getSize() > $max_bytes) {
                continue;
            }
            $abs = $file_info->getPathname();
            $rel = self::normalize_baseline_rel_path($abs);
            if ($rel === '') {
                continue;
            }
            $sha256 = hash_file('sha256', $abs);
            if (!is_string($sha256)) {
                continue;
            }
            $registry[$rel] = [
                'sha256'     => $sha256,
                'filesize'   => (int) $file_info->getSize(),
                'created_at' => gmdate('c'),
                'created_by' => $author !== '' ? $author : 'baseline-snapshot',
                'reason'     => "Local {$type} baseline ({$clean_slug})",
            ];
            $hashed_count++;
        }

        if (!self::save_trusted_hashes_registry($registry)) {
            return ['success' => false, 'message' => 'Failed to save baseline registry.'];
        }

        return [
            'success'       => true,
            'slug'          => $clean_slug,
            'type'          => $type,
            'files_hashed'  => $hashed_count,
            'registry_path' => self::get_trusted_hashes_registry_path(),
        ];
    }

    /**
     * Remove a file from the local SHA-256 baseline registry.
     */
    public static function remove_trusted_file_hash(string $file_path): bool {
        $rel = self::normalize_baseline_rel_path($file_path);
        if ($rel === '') {
            return false;
        }
        $registry = self::load_trusted_hashes_registry();
        if (!isset($registry[$rel])) {
            return false;
        }
        unset($registry[$rel]);
        return self::save_trusted_hashes_registry($registry);
    }

    /**
     * Reset the in-memory trusted-file-hashes cache (used in tests).
     */
    public static function reset_trusted_hashes_cache(): void {
        self::$trusted_hashes_memory = null;
    }

    private static function resolve_file_path(string $path): ?string {
        if ($path === '' || str_contains($path, "\0") || str_contains($path, '://')) {
            return null;
        }
        $file = PathValidator::is_absolute_path($path) ? $path : ABSPATH . $path;
        if (is_link($file) || !PathValidator::is_inside_any_root($file, PathValidator::get_wordpress_roots())) {
            return null;
        }
        $actual = realpath($file);
        return $actual && is_file($actual) && is_readable($actual) ? $actual : null;
    }

    /** A finding exception never writes a file baseline or suppresses a different resource. */
    public static function match_finding(array $finding): ?array {
        return FindingReview::match($finding);
    }
    /**
     * Filter findings list: decorates findings with whitelist status and suppresses ignored from primary counts.
     *
     * @param array $findings
     * @return array ['active' => array, 'ignored' => array]
     */
    public static function process_findings_whitelist(array $findings): array {
        $active  = [];
        $ignored = [];

        foreach ($findings as $finding) {
            $matched_rule = self::match_finding($finding);
            if ($matched_rule !== null || ($finding['status'] ?? '') === 'ignored') {
                $finding['is_whitelisted'] = true;
                $finding['whitelist_rule'] = $matched_rule;
                $finding['status']         = 'ignored';
                $ignored[] = $finding;
            } else {
                $finding['is_whitelisted'] = false;
                $active[] = $finding;
            }
        }

        return [
            'active'  => $active,
            'ignored' => $ignored,
        ];
    }
}
