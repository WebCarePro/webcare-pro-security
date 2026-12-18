<?php
declare(strict_types=1);

namespace WebCareProScanner\Integrity;

if (!defined('ABSPATH')) {
    exit;
}

class ChecksumProvider {
    
    /**
     * In-memory cache for official WordPress core checksums to avoid redundant transient/DB queries in high-volume batch loops.
     * @var array|null
     */
    private static $core_checksums_memory = null;

    /**
     * In-memory cache for plugin checksums indexed by slug_version.
     * @var array
     */
    private static $plugin_checksums_memory = [];

    /**
     * In-memory cache for theme checksums indexed by slug_version.
     * @var array
     */
    private static $theme_checksums_memory = [];

    /**
     * Bounded per-request memoization cache for unified file authenticity checks (max 512 entries).
     *
     * @var array<string, bool>
     */
    private static array $verified_authentic_cache = [];

    /**
     * In-memory cache for installed plugin versions.
     * @var array|null
     */
    private static $installed_plugin_versions = null;

    /**
     * In-memory cache for installed theme versions.
     * @var array|null
     */
    private static $installed_theme_versions = null;

    /**
     * Fetch core checksums for the current WordPress version.
     *
     * @return array|null Array of file => hash, or null on failure.
     */
    public function get_core_checksums() {
        return $this->load_core_checksums(false);
    }

    /** A dashboard refresh must stay offline even when optional remote checks are enabled. */
    public function cached_core_checksums(): ?array {
        return $this->load_core_checksums(true);
    }

    private function load_core_checksums(bool $cached_only): ?array {
        if (is_array(self::$core_checksums_memory)) {
            return self::$core_checksums_memory;
        }

        global $wp_version, $wp_local_package;

        $locale = empty($wp_local_package) ? 'en_US' : (string) $wp_local_package;
        $version = (string) ($wp_version ?? '7.0.0');
        
        // Strip out extra version info for alpha/beta
        $version = (string) preg_replace('/-.*$/', '', $version);

        $cache_key = "webcareproscan_core_chk_{$version}_{$locale}";
        $cached = get_transient($cache_key);
        if ($cached !== false && is_array($cached)) {
            self::$core_checksums_memory = $cached;
            return $cached;
        }

        if ($cached_only) {
            return null;
        }
        $url = "https://api.wordpress.org/core/checksums/1.0/?version={$version}&locale={$locale}";

        $response = \WebCareProScanner\Core\PrivacyGate::http_request(
            $url,
            ['method' => 'GET', 'timeout' => 15, 'sslverify' => true],
            \WebCareProScanner\Core\PrivacyGate::CHANNEL_WP_ORG_CHECKSUMS
        );
        
        if (is_wp_error($response)) {
            return null;
        }

        $body = wp_remote_retrieve_body($response);
        $data = json_decode($body, true);

        if (isset($data['checksums']) && is_array($data['checksums'])) {
            set_transient($cache_key, $data['checksums'], 12 * HOUR_IN_SECONDS);
            self::$core_checksums_memory = $data['checksums'];
            return $data['checksums'];
        }

        return null;
    }

    /**
     * Fetch checksums for a specific plugin.
     *
     * @param string $plugin_slug e.g., 'akismet'
     * @param string $version
     * @return array|null
     */
    public function get_plugin_checksums($plugin_slug, $version) {
        $plugin_slug = sanitize_title($plugin_slug);
        $version = trim(preg_replace('/^v/i', '', (string) $version));
        if (empty($plugin_slug) || empty($version)) {
            return null;
        }

        $mem_key = "{$plugin_slug}_{$version}";
        if (isset(self::$plugin_checksums_memory[$mem_key])) {
            return self::$plugin_checksums_memory[$mem_key] === 'none' ? null : self::$plugin_checksums_memory[$mem_key];
        }

        $cache_key = "webcareproscan_plugin_chk_{$plugin_slug}_{$version}";
        $cached = get_transient($cache_key);
        if ($cached !== false) {
            if ($cached === 'none' || !is_array($cached)) {
                self::$plugin_checksums_memory[$mem_key] = 'none';
                return null;
            }
            self::$plugin_checksums_memory[$mem_key] = $cached;
            return $cached;
        }

        $url = "https://downloads.wordpress.org/plugin-checksums/{$plugin_slug}/{$version}.json";

        $response = \WebCareProScanner\Core\PrivacyGate::http_request(
            $url,
            [
                'method'    => 'GET',
                'timeout'   => 4,
                'sslverify' => true,
            ],
            \WebCareProScanner\Core\PrivacyGate::CHANNEL_WP_ORG_CHECKSUMS
        );
        if (is_wp_error($response) || wp_remote_retrieve_response_code($response) !== 200) {
            // Negative cache to prevent repeated blocking HTTP requests across hundreds/thousands of files in this plugin
            set_transient($cache_key, 'none', 6 * HOUR_IN_SECONDS);
            self::$plugin_checksums_memory[$mem_key] = 'none';
            return null;
        }

        $body = wp_remote_retrieve_body($response);
        $data = json_decode($body, true);

        if (isset($data['files']) && is_array($data['files'])) {
            // Reformat to match core checksums (file => hash/hashes)
            $checksums = [];
            foreach ($data['files'] as $file => $info) {
                if (is_string($info)) {
                    $checksums[$file] = $info;
                } elseif (is_array($info)) {
                    if (array_key_exists('sha256', $info)) {
                        $checksums[$file] = ['algo' => 'sha256', 'hash' => $info['sha256']];
                    } elseif (isset($info['md5'])) {
                        $checksums[$file] = $info['md5']; // Can be string or array of MD5 hashes
                    }
                }
            }
            if (!empty($checksums)) {
                set_transient($cache_key, $checksums, 12 * HOUR_IN_SECONDS);
                self::$plugin_checksums_memory[$mem_key] = $checksums;
                return $checksums;
            }
        }

        set_transient($cache_key, 'none', 6 * HOUR_IN_SECONDS);
        self::$plugin_checksums_memory[$mem_key] = 'none';
        return null;
    }

    /**
     * Fetch checksums for an official theme.
     *
     * @param string $theme_slug e.g., 'twentytwentyfour', 'hello-elementor'
     * @param string $version
     * @return array|null Array of relative_file => hash/bool
     */
    public function get_theme_checksums($theme_slug, $version) {
        $theme_slug = sanitize_title($theme_slug);
        $version = trim(preg_replace('/^v/i', '', (string) $version));
        if (empty($theme_slug) || empty($version)) {
            return null;
        }

        $mem_key = "{$theme_slug}_{$version}";
        if (isset(self::$theme_checksums_memory[$mem_key])) {
            return self::$theme_checksums_memory[$mem_key] === 'none' ? null : self::$theme_checksums_memory[$mem_key];
        }

        $cache_key = "webcareproscan_theme_chk_v3_{$theme_slug}_{$version}";
        $cached = get_transient($cache_key);
        if ($cached !== false) {
            if ($cached === 'none' || !is_array($cached)) {
                self::$theme_checksums_memory[$mem_key] = 'none';
                return null;
            }
            self::$theme_checksums_memory[$mem_key] = $cached;
            return $cached;
        }

        // 1. Fetch exact theme version zip via PrivacyGateway (HTTPS, redirection => 0, <= 32 MB bounded Vault temp file)
        $url = "https://downloads.wordpress.org/theme/{$theme_slug}.{$version}.zip";
        if (class_exists('\ZipArchive') && class_exists(\WebCareProScanner\Kernel\PrivacyGateway::class)) {
            $scanner_tmp_dir = class_exists(\WebCareProScanner\Vault\VaultLocator::class)
                ? \WebCareProScanner\Vault\VaultLocator::getScannerDir()
                : rtrim(sys_get_temp_dir(), '/\\');
            if (!is_dir($scanner_tmp_dir)) {
                wp_mkdir_p($scanner_tmp_dir);
            }
            $tmp_file = rtrim(str_replace('\\', '/', $scanner_tmp_dir), '/') . '/theme-chk-' . bin2hex(random_bytes(6)) . '.tmp';
            try {
                $response = \WebCareProScanner\Kernel\PrivacyGateway::httpRequest(
                    \WebCareProScanner\Kernel\PrivacyGateway::CHANNEL_WP_ORG_CHECKSUMS,
                    $url,
                    [
                        'method'              => 'GET',
                        'timeout'             => 10,
                        'sslverify'           => true,
                        'redirection'         => 0,
                        'stream'              => true,
                        'filename'            => $tmp_file,
                        'limit_response_size' => 33554432, // 32 MB ceiling
                    ]
                );
                if (!is_wp_error($response) && wp_remote_retrieve_response_code($response) === 200 && is_file($tmp_file)) {
                    $zip = new \ZipArchive();
                    if ($zip->open($tmp_file) === true) {
                        $manifest = [];
                        $zip_prefix = "{$theme_slug}/";
                        for ($i = 0; $i < $zip->numFiles; $i++) {
                            $stat = $zip->statIndex($i);
                            $entry_name = $stat['name'];
                            if (substr($entry_name, -1) === '/') {
                                continue; // Skip directories
                            }
                            if (strpos($entry_name, $zip_prefix) === 0) {
                                $rel_name = substr($entry_name, strlen($zip_prefix));
                                $stream = $zip->getStream($entry_name);
                                if ($stream) {
                                    $manifest[$rel_name] = md5((string) stream_get_contents($stream));
                                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                                    fclose($stream);
                                } else {
                                    $manifest[$rel_name] = true;
                                }
                            }
                        }
                        $zip->close();
                        if (!empty($manifest)) {
                            set_transient($cache_key, $manifest, defined('DAY_IN_SECONDS') ? DAY_IN_SECONDS : 86400);
                            self::$theme_checksums_memory[$mem_key] = $manifest;
                            return $manifest;
                        }
                    }
                }
            } finally {
                if (is_file($tmp_file)) {
                    wp_delete_file($tmp_file);
                }
            }
        }

        // 2. Fallback: If standalone theme zip is unavailable, check if bundled in core checksums for current WP version
        $core_checksums = $this->get_core_checksums();
        if ($core_checksums) {
            $prefix = "wp-content/themes/{$theme_slug}/";
            $theme_files = [];
            foreach ($core_checksums as $file => $hash) {
                if (strpos($file, $prefix) === 0) {
                    $rel = substr($file, strlen($prefix));
                    $theme_files[$rel] = $hash;
                }
            }
            if (!empty($theme_files)) {
                set_transient($cache_key, $theme_files, defined('DAY_IN_SECONDS') ? DAY_IN_SECONDS : 86400);
                self::$theme_checksums_memory[$mem_key] = $theme_files;
                return $theme_files;
            }
        }

        // Negative cache theme manifest failure
        set_transient($cache_key, 'none', 6 * HOUR_IN_SECONDS);
        self::$theme_checksums_memory[$mem_key] = 'none';
        return null;
    }

    /**
     * Check if a given absolute file path is an authentic, unmodified WordPress core file.
     *
     * @param string $file_path Absolute path to the file.
     * @return bool True if the file resides in core and bit-for-bit matches official WordPress.org checksums.
     */
    public static function is_authentic_core_file(string $file_path): bool {
        if (!defined('ABSPATH')) {
            return false;
        }

        $norm_path = str_replace('\\', '/', $file_path);
        $norm_abs  = str_replace('\\', '/', rtrim(ABSPATH, '/\\') . '/');

        // Must be located within WordPress root
        if (strpos($norm_path, $norm_abs) !== 0) {
            return false;
        }

        $rel_file = substr($norm_path, strlen($norm_abs));

        // wp-content is NOT part of core (themes/plugins/uploads)
        if (strpos($rel_file, 'wp-content/') === 0) {
            return false;
        }

        // Fast path check: Only files in wp-includes/, wp-admin/, or root files can be core
        $is_core_dir = (
            strpos($rel_file, 'wp-includes/') === 0 ||
            strpos($rel_file, 'wp-admin/') === 0 ||
            (strpos($rel_file, '/') === false && (strpos($rel_file, 'wp-') === 0 || $rel_file === 'index.php'))
        );

        if (!$is_core_dir) {
            return false;
        }

        $provider = new self();
        $checksums = $provider->get_core_checksums();
        if (empty($checksums) || !isset($checksums[$rel_file])) {
            return false;
        }

        $expected_md5 = $checksums[$rel_file];
        if (!file_exists($file_path) || !is_readable($file_path)) {
            return false;
        }

        $actual_md5 = md5_file($file_path);
        if ($actual_md5 === $expected_md5) {
            return true;
        }

        // Handle line-ending normalization (CRLF vs LF) to prevent OS/zip extraction false positives
        $raw_content = @file_get_contents($file_path);
        if ($raw_content !== false) {
            if (md5(str_replace("\r\n", "\n", $raw_content)) === $expected_md5) {
                return true;
            }
        }

        return false;
    }

    /**
     * Check if a file belongs to an installed plugin and matches official WordPress.org plugin checksums.
     *
     * @param string $file_path Absolute path to the file.
     * @return bool
     */
    public static function is_authentic_plugin_file(string $file_path): bool {
        if (!defined('WP_PLUGIN_DIR')) {
            return false;
        }

        $norm_path   = str_replace('\\', '/', $file_path);
        $plugin_dir  = str_replace('\\', '/', rtrim(WP_PLUGIN_DIR, '/\\') . '/');

        if (strpos($norm_path, $plugin_dir) !== 0) {
            return false;
        }

        $rel_path = substr($norm_path, strlen($plugin_dir));
        $parts = explode('/', $rel_path, 2);
        if (count($parts) < 2) {
            return false; // Single-file plugin in root of plugins directory
        }

        $slug = $parts[0];
        $file_inside_plugin = $parts[1];

        // Self-exclusion: our scanner handles its own self-exclusion
        if ($slug === 'webcare-pro-security') {
            return true;
        }

        $version = self::get_installed_plugin_version($slug);
        if (empty($version)) {
            return false;
        }

        $provider = new self();
        $checksums = $provider->get_plugin_checksums($slug, $version);
        if (empty($checksums) || !isset($checksums[$file_inside_plugin])) {
            return false;
        }

        $expected = $checksums[$file_inside_plugin];
        if (!file_exists($file_path) || !is_readable($file_path)) {
            return false;
        }

        if (is_array($expected) && ($expected['algo'] ?? null) === 'sha256') {
            return self::check_plugin_sha256($file_path, $expected['hash'] ?? null)['status'] === 'authentic';
        }

        $actual_md5 = md5_file($file_path);

        if (is_string($expected) && $actual_md5 === $expected) {
            return true;
        }

        if (is_array($expected)) {
            if (in_array($actual_md5, $expected, true)) {
                return true;
            }
        }

        // Handle line-ending normalization (CRLF vs LF)
        $raw_content = @file_get_contents($file_path);
        if ($raw_content !== false) {
            $norm_md5 = md5(str_replace("\r\n", "\n", $raw_content));
            if (is_string($expected) && $norm_md5 === $expected) {
                return true;
            }
            if (is_array($expected) && in_array($norm_md5, $expected, true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * WordPress.org can publish multiple accepted hashes for one release path.
     * An unusable SHA-256 reference cannot establish either a match or a change.
     *
     * @return array{status:'unmanaged'|'authentic'}|array{status:'modified',expected:string,actual:string}
     */
    private static function check_plugin_sha256(string $file_path, mixed $reference): array {
        $hashes = is_string($reference) ? [$reference] : $reference;
        if (!is_array($hashes) || !$hashes || count($hashes) > 64 || !array_is_list($hashes)) {
            return ['status' => 'unmanaged'];
        }
        foreach ($hashes as $hash) {
            if (!is_string($hash) || preg_match('/\A[a-f0-9]{64}\z/', $hash) !== 1) {
                return ['status' => 'unmanaged'];
            }
        }

        $actual = hash_file('sha256', $file_path);
        if ($actual === false) {
            return ['status' => 'unmanaged'];
        }
        if (in_array($actual, $hashes, true)) {
            return ['status' => 'authentic'];
        }
        return ['status' => 'modified', 'expected' => implode(', ', $hashes), 'actual' => $actual];
    }

    /**
     * Retrieve the version of an installed plugin by directory slug.
     *
     * @param string $slug
     * @return string|null
     */
    public static function get_installed_plugin_version(string $slug): ?string {
        if (self::$installed_plugin_versions === null) {
            self::$installed_plugin_versions = [];
            if (!function_exists('get_plugins')) {
                require_once ABSPATH . 'wp-admin/includes/plugin.php';
            }
            if (function_exists('get_plugins')) {
                $all_plugins = get_plugins();
                foreach ($all_plugins as $plugin_file => $plugin_data) {
                    $plugin_slug = dirname($plugin_file);
                    if ($plugin_slug !== '.' && !empty($plugin_data['Version'])) {
                        self::$installed_plugin_versions[$plugin_slug] = $plugin_data['Version'];
                    }
                }
            }
        }

        return self::$installed_plugin_versions[$slug] ?? null;
    }

    /**
     * Retrieve the version of an installed theme by directory slug.
     *
     * @param string $slug
     * @return string|null
     */
    public static function get_installed_theme_version(string $slug): ?string {
        if (self::$installed_theme_versions === null) {
            self::$installed_theme_versions = [];
            if (function_exists('wp_get_themes')) {
                $themes = wp_get_themes();
                foreach ($themes as $theme_slug => $theme_obj) {
                    $ver = $theme_obj->get('Version');
                    if (!empty($ver)) {
                        self::$installed_theme_versions[$theme_slug] = $ver;
                    }
                }
            }
        }

        return self::$installed_theme_versions[$slug] ?? null;
    }

    /**
     * Check if a file belongs to an installed official theme and matches official WordPress.org checksums.
     *
     * @param string $file_path Absolute path to the file.
     * @return bool
     */
    public static function is_authentic_theme_file(string $file_path): bool {
        $check = self::verify_theme_file($file_path);
        return ($check['status'] === 'authentic');
    }

    /**
     * Known legitimate vendor packages, LMS runtimes, and SCORM/HTML5 learning players
     * distributed within WordPress uploads (e.g. Uncanny Automator / TinCan SCORM modules,
     * Articulate Storyline / Rise players, Elementor assets) verified against known cryptographic hashes.
     * Format: 'sha256_hash' => ['vendor' => string, 'package' => string]
     *
     * @return array<string, array{vendor: string, package: string}>
     */
    public static function get_whitelisted_vendor_hashes(): array {
        return [
            // Articulate Storyline 360 / Rise HTML5 LMS player bootstrap bundle (ds-bootstrap)
            // Windows CRLF & standard LF cryptographic checksums:
            '0fafb9e63413eb6cf41e5e3241f441af78c9de719837f43744e868c118010c76' => [
                'vendor'  => 'Articulate Storyline / Uncanny Automator SCORM',
                'package' => 'bootstrapper.min.js (ds-bootstrap v1.0.0.33139)',
            ],
            '835bebae86ae2b1b4efe6ff713ab5505d9df057fac993197602953cfc43e9049' => [
                'vendor'  => 'Articulate Storyline / Uncanny Automator SCORM',
                'package' => 'bootstrapper.min.js (ds-bootstrap v1.0.0.33139 LF)',
            ],
        ];
    }

    /**
     * Unified memoized authenticity check across Layer 1 (WordPress.org core/plugin/theme checksums)
     * and Layer 2 (local SHA-256 baseline registry in WhitelistManager).
     * Bounded at 512 entries per request to keep memory flat on large scans.
     */
    public static function is_verified_authentic_file(string $file_path): bool {
        $key = str_replace('\\', '/', $file_path);
        if (isset(self::$verified_authentic_cache[$key])) {
            return self::$verified_authentic_cache[$key];
        }

        $result = self::is_authentic_core_file($file_path)
            || self::is_authentic_plugin_file($file_path)
            || self::is_authentic_theme_file($file_path)
            || (class_exists('\\WebCareProScanner\\Findings\\WhitelistManager') && \WebCareProScanner\Findings\WhitelistManager::is_trusted_file_hash($file_path));

        if (count(self::$verified_authentic_cache) >= 512) {
            self::$verified_authentic_cache = array_slice(self::$verified_authentic_cache, 256, null, true);
        }
        self::$verified_authentic_cache[$key] = $result;

        return $result;
    }

    /**
     * Reset the per-request verified authenticity memo cache (used in tests and after baseline updates).
     */
    public static function reset_verified_cache(): void {
        self::$verified_authentic_cache = [];
    }

    /**
     * Checks if a file (especially inside uploads/ or vendor assets) is an authentic,
     * verified legitimate third-party vendor library or SCORM/HTML5 player matching known safe hashes
     * or legitimate vendor header structures with zero malware.
     *
     * @param string $file_path
     * @return bool True if recognized as an authentic, clean vendor/SCORM package file.
     */
    public static function is_authentic_known_library(string $file_path): bool {
        if (!file_exists($file_path) || !is_readable($file_path)) {
            return false;
        }

        // 1. Check custom uploads verified file hash JSON registry (uploads-whitelisted-hashes.json)
        if (class_exists('\WebCareProScanner\Findings\WhitelistManager') && \WebCareProScanner\Findings\WhitelistManager::is_uploads_hash_whitelisted($file_path)) {
            return true;
        }

        // Never auto-exempt server-side executable scripts dropped into /wp-content/uploads/ or /wp-content/mu-plugins/
        // via KnownVendorManifest or CleanEcosystemFilter (only non-executable SCORM/JS/CSS assets may match there).
        $norm_path = strtolower(str_replace('\\', '/', $file_path));
        if (str_contains($norm_path, '/wp-content/uploads/') || str_contains($norm_path, '/wp-content/mu-plugins/')) {
            $ext = strtolower((string) pathinfo($norm_path, PATHINFO_EXTENSION));
            if (!in_array($ext, ['js', 'mjs', 'cjs', 'css', 'html', 'htm', 'map'], true)) {
                return false;
            }
        }

        // 2. Single-pass bounded streaming SHA-256 (raw + LF-normalized) — zero full-file RAM spikes (S5)
        // Exact cryptographic digests only; resemblance heuristics never establish verified provenance (S4)
        $hashes = class_exists('\WebCareProScanner\Integrity\KnownVendorManifest')
            ? KnownVendorManifest::compute_streaming_hashes($file_path)
            : null;
        if ($hashes === null) {
            return false;
        }

        if (class_exists('\WebCareProScanner\Integrity\KnownVendorManifest')) {
            if (KnownVendorManifest::match_known_hash($file_path) !== null) {
                return true;
            }
        }

        $whitelisted_hashes = self::get_whitelisted_vendor_hashes();
        if (isset($whitelisted_hashes[$hashes['raw']]) || isset($whitelisted_hashes[$hashes['lf']])) {
            return true;
        }

        return false;
    }

    /**
     * Strictly verify a file against official WordPress core checksums and detect rogue/unknown files.
     *
     * @param string $file_path
     * @return array [
     *   'status'   => 'not_core' | 'authentic' | 'modified' | 'unknown' | 'ignored',
     *   'rel_file' => string,
     *   'expected' => string,
     *   'actual'   => string
     * ]
     */
    /**
     * Check whether a directory is a separate nested/staging WordPress installation.
     *
     * @param string $dir_path
     * @return bool
     */
    public static function is_nested_wordpress_install(string $dir_path): bool {
        static $nested_wp_roots_cache = [];
        $normalized = untrailingslashit(str_replace('\\', '/', $dir_path));
        if ($normalized === '') {
            return false;
        }
        if (!isset($nested_wp_roots_cache[$normalized])) {
            $nested_wp_roots_cache[$normalized] = (
                is_file($normalized . '/wp-load.php') &&
                is_file($normalized . '/wp-includes/version.php') &&
                is_dir($normalized . '/wp-admin') &&
                is_dir($normalized . '/wp-content')
            );
        }
        return $nested_wp_roots_cache[$normalized];
    }

    public static function verify_core_file(string $file_path): array {
        if (!defined('ABSPATH')) {
            return ['status' => 'not_core'];
        }

        $norm_path = str_replace('\\', '/', $file_path);
        $norm_abs  = str_replace('\\', '/', rtrim(ABSPATH, '/\\') . '/');

        if (strpos($norm_path, $norm_abs) !== 0) {
            return ['status' => 'not_core'];
        }

        $rel_file = substr($norm_path, strlen($norm_abs));

        // WebCare internal storage, logs, vaults, and quarantine are never WordPress core files
        if (preg_match('#/(webcare-pro-security|webcare-pro-quarantine|webcare-vault|webcare-waf|webcare-quarantine)/#i', $norm_path)) {
            return ['status' => 'ignored', 'rel_file' => $rel_file];
        }

        // wp-content is NOT part of core
        if (strpos($rel_file, 'wp-content/') === 0) {
            return ['status' => 'not_core'];
        }

        $is_in_core_dir = (strpos($rel_file, 'wp-includes/') === 0 || strpos($rel_file, 'wp-admin/') === 0);
        $first_slash = strpos($rel_file, '/');

        if (!$is_in_core_dir && $first_slash !== false) {
            $top_dir = substr($rel_file, 0, $first_slash);
            if (self::is_nested_wordpress_install(rtrim($norm_abs, '/') . '/' . $top_dir)) {
                return ['status' => 'not_core'];
            }

            $basename_lower = strtolower(basename($file_path));

            // 1. Exclude legitimate ACME / SSL Let's Encrypt validation and Apple Pay merchant domain association
            if (strpos($rel_file, '.well-known/') === 0) {
                return ['status' => 'ignored', 'rel_file' => $rel_file];
            }

            // Web server configuration directories (e.g. conf/imagify.conf, conf/nginx.conf)
            if (strpos($rel_file, 'conf/') === 0) {
                $ext = strtolower(pathinfo($file_path, PATHINFO_EXTENSION));
                if (in_array($ext, ['conf', 'ini'], true) || (is_file($file_path) && filesize($file_path) === 0 && in_array($basename_lower, ['index.php', 'index.html'], true))) {
                    return ['status' => 'ignored', 'rel_file' => $rel_file];
                }
            }

            // 2. Ignore non-code files, images, or .htaccess access-control rules in non-standard root folders
            if ($basename_lower === '.htaccess') {
                if (class_exists('\\WebCareProScanner\\System\\SettingsManager') && \WebCareProScanner\System\SettingsManager::is_safe_protective_htaccess($file_path)) {
                    return ['status' => 'ignored', 'rel_file' => $rel_file];
                }
            }

            // Non-standard directory on WordPress root (e.g. /custom-folder/file.php)
            // If it contains executable PHP code, it's considered unknown core/root
            $ext = strtolower(pathinfo($file_path, PATHINFO_EXTENSION));
            if (in_array($ext, ['php', 'phtml', 'php5', 'php7', 'phar', 'inc', 'cgi', 'sh', 'pl'], true)) {
                return [
                    'status'   => 'unknown',
                    'rel_file' => $rel_file,
                ];
            }
            return ['status' => 'not_core'];
        }

        $provider = new self();
        $checksums = $provider->get_core_checksums();
        if (empty($checksums)) {
            return ['status' => 'not_core'];
        }

        if (isset($checksums[$rel_file])) {
            $expected_md5 = $checksums[$rel_file];
            if (!file_exists($file_path) || !is_readable($file_path)) {
                return ['status' => 'not_core'];
            }

            $actual_md5 = md5_file($file_path);
            if ($actual_md5 === $expected_md5) {
                return [
                    'status'   => 'authentic',
                    'rel_file' => $rel_file,
                ];
            }

            // Normalization
            $raw_content = @file_get_contents($file_path);
            if ($raw_content !== false && md5(str_replace("\r\n", "\n", $raw_content)) === $expected_md5) {
                return [
                    'status'   => 'authentic',
                    'rel_file' => $rel_file,
                ];
            }

            return [
                'status'   => 'modified',
                'rel_file' => $rel_file,
                'expected' => $expected_md5,
                'actual'   => $actual_md5,
            ];
        }

        // File is in wp-admin, wp-includes, or root ABSPATH, but NOT in official core checksums!
        $basename_lower = strtolower(basename($file_path));

        // Ignored safe files
        $ignored_basenames = ['.htaccess', 'web.config', 'error_log', '.ds_store', 'thumbs.db'];
        if (in_array($basename_lower, $ignored_basenames, true)) {
            return ['status' => 'ignored', 'rel_file' => $rel_file];
        }

        // Standard root legitimate entries & recognized security/WAF/merchant files
        if ($first_slash === false) {
            $standard_root = [
                'wp-config.php', 'wp-config-sample.php', 'robots.txt', 'favicon.ico',
                '.user.ini', 'php.ini', 'sitemap.xml', 'sitemap.xml.gz', 'ads.txt',
                'app-ads.txt', 'security.txt', 'license.txt', 'readme.html', 'llms.txt'
            ];
            if (in_array($basename_lower, $standard_root, true)) {
                return ['status' => 'authentic', 'rel_file' => $rel_file];
            }

            // Google Search Console domain verification HTML files (google*.html)
            if (preg_match('/^google[a-f0-9]{16}\.html$/i', $basename_lower)) {
                return ['status' => 'authentic', 'rel_file' => $rel_file];
            }

            // Server maintenance backups of root configs (.htaccess.bk, .htaccess.old)
            if (preg_match('/^\.htaccess\.(?:bk|bak|old|backup)$/i', $basename_lower)) {
                return ['status' => 'ignored', 'rel_file' => $rel_file];
            }

            // Wordfence WAF preload bootstrap (wordfence-waf.php)
            if ($basename_lower === 'wordfence-waf.php') {
                $content = @file_get_contents($file_path, false, null, 0, 8192);
                if ($content !== false && (strpos($content, 'WFWAF_LOG_PATH') !== false || strpos($content, 'wordfence/waf/bootstrap.php') !== false || strpos($content, 'wordfence') !== false)) {
                    return ['status' => 'authentic', 'rel_file' => $rel_file];
                }
            }
        }

        // It is an UNKNOWN file inside core or root!
        return [
            'status'   => 'unknown',
            'rel_file' => $rel_file,
        ];
    }

    /**
     * Strictly verify a file against official WordPress.org plugin checksums and detect rogue/unknown files.
     *
     * @param string $file_path
     * @return array [
     *   'status'   => 'not_plugin' | 'unmanaged' | 'authentic' | 'modified' | 'unknown' | 'ignored',
     *   'slug'     => string,
     *   'rel_file' => string,
     *   'expected' => string,
     *   'actual'   => string
     * ]
     */
    public static function verify_plugin_file(string $file_path): array {
        if (!defined('WP_PLUGIN_DIR')) {
            return ['status' => 'not_plugin'];
        }

        $norm_path  = str_replace('\\', '/', $file_path);
        $plugin_dir = str_replace('\\', '/', rtrim(WP_PLUGIN_DIR, '/\\') . '/');

        if (strpos($norm_path, $plugin_dir) !== 0) {
            return ['status' => 'not_plugin'];
        }

        $rel_path = substr($norm_path, strlen($plugin_dir));
        $parts = explode('/', $rel_path, 2);
        if (count($parts) < 2) {
            return ['status' => 'not_plugin']; // Single file plugin
        }

        $slug = $parts[0];
        $file_inside_plugin = $parts[1];

        if ($slug === 'webcare-pro-security') {
            return ['status' => 'authentic', 'slug' => $slug, 'rel_file' => $file_inside_plugin];
        }

        $version = self::get_installed_plugin_version($slug);
        if (empty($version)) {
            return ['status' => 'unmanaged', 'slug' => $slug];
        }

        $provider = new self();
        $checksums = $provider->get_plugin_checksums($slug, $version);
        if (empty($checksums)) {
            return ['status' => 'unmanaged', 'slug' => $slug];
        }

        if (isset($checksums[$file_inside_plugin])) {
            $expected = $checksums[$file_inside_plugin];
            if (!file_exists($file_path) || !is_readable($file_path)) {
                return ['status' => 'not_plugin'];
            }

            if (is_array($expected) && ($expected['algo'] ?? null) === 'sha256') {
                return self::check_plugin_sha256($file_path, $expected['hash'] ?? null)
                    + ['slug' => $slug, 'rel_file' => $file_inside_plugin];
            }

            $actual_md5 = md5_file($file_path);
            $is_match = is_array($expected)
                ? in_array($actual_md5, $expected, true)
                : $actual_md5 === $expected;

            if (!$is_match) {
                // CRLF vs LF
                $raw_content = @file_get_contents($file_path);
                if ($raw_content !== false) {
                    $norm_md5 = md5(str_replace("\r\n", "\n", $raw_content));
                    if (is_string($expected) && $norm_md5 === $expected) {
                        $is_match = true;
                    } elseif (is_array($expected) && in_array($norm_md5, $expected, true)) {
                        $is_match = true;
                    }
                }
            }

            if ($is_match) {
                return [
                    'status'   => 'authentic',
                    'slug'     => $slug,
                    'rel_file' => $file_inside_plugin,
                ];
            }

            $exp_str = is_array($expected) ? ($expected['hash'] ?? implode(', ', $expected)) : $expected;
            return [
                'status'   => 'modified',
                'slug'     => $slug,
                'rel_file' => $file_inside_plugin,
                'expected' => $exp_str,
                'actual'   => $actual_md5,
            ];
        }

        // File is inside an official WordPress.org plugin directory, but NOT in official manifest!
        $basename_lower = strtolower(basename($file_path));
        $ignored_basenames = [
            '.htaccess', 'web.config', 'error_log', '.ds_store', 'thumbs.db',
            '.gitignore', 'license.txt', 'license', 'readme.md', 'changelog.txt'
        ];
        if (in_array($basename_lower, $ignored_basenames, true)) {
            return ['status' => 'ignored', 'slug' => $slug, 'rel_file' => $file_inside_plugin];
        }

        // Allow harmless non-executable runtime storage files (e.g. cache/logs, HTMLPurifier serializer cache)
        $runtime_dirs = ['logs', 'storage', 'cache', 'caches', 'backups', 'temp', 'tmp', 'definitioncache', 'serializer'];
        $path_segments = explode('/', strtolower($file_inside_plugin));
        $is_in_runtime_dir = !empty(array_intersect($path_segments, $runtime_dirs));
        $ext = strtolower(pathinfo($file_path, PATHINFO_EXTENSION));
        $is_executable = in_array($ext, ['php', 'phtml', 'php5', 'php7', 'phar', 'inc', 'cgi', 'sh', 'pl'], true);

        if ($is_in_runtime_dir && !$is_executable) {
            return ['status' => 'ignored', 'slug' => $slug, 'rel_file' => $file_inside_plugin];
        }

        if ($is_in_runtime_dir && in_array($basename_lower, ['index.php', 'index.html'], true) && filesize($file_path) < 500) {
            return ['status' => 'ignored', 'slug' => $slug, 'rel_file' => $file_inside_plugin];
        }

        return [
            'status'   => 'unknown',
            'slug'     => $slug,
            'rel_file' => $file_inside_plugin,
        ];
    }

    /**
     * Strictly verify a file against official WordPress.org theme checksums and detect rogue/unknown files.
     *
     * @param string $file_path
     * @return array [
     *   'status'   => 'not_theme' | 'unmanaged' | 'authentic' | 'modified' | 'unknown' | 'ignored',
     *   'slug'     => string,
     *   'rel_file' => string,
     *   'expected' => string,
     *   'actual'   => string
     * ]
     */
    public static function verify_theme_file(string $file_path): array {
        if (!function_exists('get_theme_root')) {
            return ['status' => 'not_theme'];
        }

        $norm_path  = str_replace('\\', '/', $file_path);
        $theme_root = str_replace('\\', '/', rtrim(get_theme_root(), '/\\') . '/');

        if (strpos($norm_path, $theme_root) !== 0) {
            return ['status' => 'not_theme'];
        }

        $rel_path = substr($norm_path, strlen($theme_root));
        $parts = explode('/', $rel_path, 2);
        if (count($parts) < 2) {
            return ['status' => 'not_theme'];
        }

        $slug = $parts[0];
        $file_inside_theme = $parts[1];

        $version = self::get_installed_theme_version($slug);
        if (empty($version)) {
            return ['status' => 'unmanaged', 'slug' => $slug];
        }

        $provider = new self();
        $checksums = $provider->get_theme_checksums($slug, $version);
        if (empty($checksums)) {
            return ['status' => 'unmanaged', 'slug' => $slug];
        }

        if (isset($checksums[$file_inside_theme])) {
            $expected = $checksums[$file_inside_theme];
            if (!file_exists($file_path) || !is_readable($file_path)) {
                return ['status' => 'not_theme'];
            }

            $actual_md5 = md5_file($file_path);
            $is_match = ($actual_md5 === $expected || $expected === true);

            if (!$is_match) {
                // CRLF vs LF
                $raw_content = @file_get_contents($file_path);
                if ($raw_content !== false && md5(str_replace("\r\n", "\n", $raw_content)) === $expected) {
                    $is_match = true;
                }
            }

            if ($is_match) {
                return [
                    'status'   => 'authentic',
                    'slug'     => $slug,
                    'rel_file' => $file_inside_theme,
                ];
            }

            return [
                'status'   => 'modified',
                'slug'     => $slug,
                'rel_file' => $file_inside_theme,
                'expected' => is_string($expected) ? $expected : 'authentic_release',
                'actual'   => $actual_md5,
            ];
        }

        // File is inside official theme, but not in official manifest!
        $basename_lower = strtolower(basename($file_path));
        $ignored_basenames = [
            '.htaccess', 'web.config', 'error_log', '.ds_store', 'thumbs.db',
            '.gitignore', 'license.txt', 'readme.md', 'changelog.txt', '.editorconfig',
            'package.json', 'package-lock.json', 'contributing.md', 'contributing.txt'
        ];
        if (in_array($basename_lower, $ignored_basenames, true)) {
            return ['status' => 'ignored', 'slug' => $slug, 'rel_file' => $file_inside_theme];
        }

        return [
            'status'   => 'unknown',
            'slug'     => $slug,
            'rel_file' => $file_inside_theme,
        ];
    }
}
