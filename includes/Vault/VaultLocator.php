<?php
declare(strict_types=1);

namespace WebCareProScanner\Vault;

if (!defined('ABSPATH')) {
    exit;
}

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose, WordPress.WP.AlternativeFunctions.file_system_operations_chmod, WordPress.WP.AlternativeFunctions.file_system_operations_mkdir, WordPress.WP.AlternativeFunctions.file_system_operations_is_writable, WordPress.WP.AlternativeFunctions.rename_rename, WordPress.WP.AlternativeFunctions.unlink_unlink -- Zero-MySQL private vault directory locator and web-isolation guard.

/**
 * VaultLocator
 *
 * Resolves and hardens the private runtime vault root directory:
 *  1. Administrator-configured WEBCARE_WAF_STORAGE_DIR when outside web roots.
 *  2. Zero-config protected uploads vault (`wp_upload_dir()['basedir']/webcare-pro-security/webcare-vault-<32hex>`).
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class VaultLocator {

    private const string VAULT_TOKEN_OPTION = 'webcareproscan_vault_dir_token';

    private static ?string $testRootOverride  = null;
    private static bool    $bypassTestDefault = false;
    private static ?string $cachedRoot        = null;

    /**
     * Override the vault root directory for deterministic isolated unit tests.
     */
    public static function setTestRoot(?string $dir): void {
        self::$testRootOverride = ($dir !== null && $dir !== '')
            ? rtrim(str_replace('\\', '/', $dir), '/')
            : null;
        self::$cachedRoot = null;
    }

    /**
     * Allow unit tests to exercise normal outside-document-root validation.
     */
    public static function setBypassTestDefault(bool $bypass): void {
        self::$bypassTestDefault = $bypass;
        self::$cachedRoot        = null;
    }

    /**
     * Clear cached root resolution.
     */
    public static function resetCache(): void {
        self::$cachedRoot        = null;
        self::$bypassTestDefault = false;
    }

    /**
     * Resolve (and lazily create/harden) the active vault root directory.
     */
    public static function resolveRoot(): string {
        if (self::$testRootOverride !== null) {
            self::ensureDirSecured(self::$testRootOverride);
            return self::$testRootOverride;
        }

        if (self::$cachedRoot !== null && is_dir(self::$cachedRoot)) {
            return self::$cachedRoot;
        }

        // Keep unit tests strictly isolated under temp WP_CONTENT_DIR unless testing resolution explicitly.
        $isTesting = (defined('WEBCARE_TESTING') && WEBCARE_TESTING)
            || (defined('WEBCAREPROSCAN_TESTING') && WEBCAREPROSCAN_TESTING);
        if ($isTesting && !self::$bypassTestDefault) {
            $base = defined('WP_CONTENT_DIR') ? (string) WP_CONTENT_DIR : rtrim((string) ABSPATH, '/\\') . '/wp-content';
            $dir  = rtrim(str_replace('\\', '/', $base), '/') . '/webcare-vault-test';
            self::ensureDirSecured($dir);
            self::$cachedRoot = $dir;
            return $dir;
        }

        // 1. Explicit administrator-configured constant outside webroot
        if (defined('WEBCARE_WAF_STORAGE_DIR') && is_string(WEBCARE_WAF_STORAGE_DIR) && trim(WEBCARE_WAF_STORAGE_DIR) !== '') {
            $dir = rtrim(str_replace('\\', '/', trim(WEBCARE_WAF_STORAGE_DIR)), '/');
            if (self::isAllowedByOpenBasedir($dir) && self::isOutsideDocroot($dir) && self::ensureDirSecured($dir) && self::isOutsideDocroot($dir)) {
                self::$cachedRoot = $dir;
                return $dir;
            }

            throw new \RuntimeException('Configured WEBCARE_WAF_STORAGE_DIR must point to a writable directory outside the web server document root.');
        }

        // 2. Zero-config WordPress.org-compliant protected uploads vault with 128-bit CSPRNG subdirectory
        $uploadsBase = self::resolveUploadsBaseDir();
        if ($uploadsBase !== '' && self::isAllowedByOpenBasedir($uploadsBase)) {
            $parentDir = $uploadsBase . '/webcare-pro-security';
            if (!is_link($parentDir) && self::isAllowedByOpenBasedir($parentDir) && self::ensureDirSecured($parentDir)) {
                $token = self::getOrCreateVaultToken($parentDir);
                $dir   = $parentDir . '/webcare-vault-' . $token;
                if (!is_link($dir) && self::isAllowedByOpenBasedir($dir) && self::ensureDirSecured($dir)) {
                    self::$cachedRoot = $dir;
                    return $dir;
                }
            }
        }

        throw new \RuntimeException('Writable private storage is unavailable. Ensure the WordPress uploads directory is writable or define WEBCARE_WAF_STORAGE_DIR outside the document root.');
    }

    /**
     * Initialize root and all standard vault subdirectories with hardened permissions and guards.
     */
    public static function ensureInitialized(): string {
        $root = self::resolveRoot();
        self::getRingsDir();
        self::getStateDir();
        self::getNoncesDir();
        self::getCollectionsDir();
        self::getScannerDir();
        self::getQuarantineDir();
        self::getIntelligenceDir();
        return $root;
    }

    public static function getRingsDir(): string {
        return self::ensureSubdir('rings');
    }

    public static function getStateDir(): string {
        return self::ensureSubdir('state');
    }

    public static function getNoncesDir(): string {
        self::getStateDir();
        return self::ensureSubdir('state/nonces', 0700);
    }

    public static function getCollectionsDir(): string {
        return self::ensureSubdir('collections');
    }

    public static function getScannerDir(): string {
        return self::ensureSubdir('scanner');
    }

    public static function getQuarantineDir(): string {
        return self::ensureSubdir('quarantine');
    }

    public static function getIntelligenceDir(): string {
        return self::ensureSubdir('intelligence');
    }

    public static function getSqlitePath(): string {
        return self::resolveRoot() . '/vault.sqlite3';
    }

    /**
     * Determine whether a directory path resides strictly outside ABSPATH and DOCUMENT_ROOT.
     */
    public static function isOutsideDocroot(?string $dir = null): bool {
        $target   = $dir !== null && $dir !== '' ? $dir : self::resolveRoot();
        $normDir  = self::normalizeForCompare($target);
        $roots    = self::getWebRoots();

        if (empty($roots)) {
            return false;
        }

        foreach ($roots as $root) {
            if ($normDir === $root || str_starts_with($normDir . '/', $root . '/')) {
                return false;
            }
        }

        return true;
    }

    /** @return array{protected: bool, outside_docroot: bool, http_status: null, reason: string} */
    public static function verifyWebIsolation(?string $dir = null): array {
        try {
            $target  = ($dir !== null && $dir !== '') ? $dir : self::resolveRoot();
            $outside = self::isOutsideDocroot($target);
        } catch (\RuntimeException $error) {
            return [
                'protected'       => false,
                'outside_docroot' => false,
                'http_status'     => null,
                'reason'          => 'private_storage_unavailable',
            ];
        }

        if ($outside) {
            return [
                'protected'       => true,
                'outside_docroot' => true,
                'http_status'     => null,
                'reason'          => 'outside_docroot',
            ];
        }

        $normTarget = rtrim(str_replace('\\', '/', $target), '/');
        $baseName   = basename($normTarget);
        $htaccess   = $normTarget . '/.htaccess';
        $hasDeny    = is_file($htaccess) && str_contains((string) @file_get_contents($htaccess), 'Require all denied');
        $hasIndex   = is_file($normTarget . '/index.html');

        if (preg_match('/^webcare-vault-[a-f0-9]{32}$/', $baseName) === 1 && $hasDeny && $hasIndex) {
            $software = '';
            if (!empty($_SERVER['SERVER_SOFTWARE']) && is_string($_SERVER['SERVER_SOFTWARE'])) {
                // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Lowercased web server banner check only.
                $software = strtolower($_SERVER['SERVER_SOFTWARE']);
            }
            if (str_contains($software, 'nginx') || str_contains($software, 'caddy')) {
                return [
                    'protected'       => false,
                    'outside_docroot' => false,
                    'http_status'     => null,
                    'reason'          => 'uploads_vault_csprng_nginx_unverified',
                ];
            }

            return [
                'protected'       => true,
                'outside_docroot' => false,
                'http_status'     => null,
                'reason'          => 'uploads_vault_htaccess_csprng',
            ];
        }

        return [
            'protected'       => false,
            'outside_docroot' => false,
            'http_status'     => null,
            'reason'          => 'private_storage_unavailable',
        ];
    }

    /**
     * Cleanly remove the active vault root directory and reset cached state.
     * Used during opt-in uninstall data purge and test cleanup.
     */
    public static function purgeAll(): void {
        $candidates = [];
        if (self::$testRootOverride !== null && self::$testRootOverride !== '') {
            $candidates[] = self::$testRootOverride;
        }
        if (self::$cachedRoot !== null && self::$cachedRoot !== '') {
            $candidates[] = self::$cachedRoot;
        }

        $isTesting = (defined('WEBCARE_TESTING') && WEBCARE_TESTING)
            || (defined('WEBCAREPROSCAN_TESTING') && WEBCAREPROSCAN_TESTING);

        $uploadsParentToClean = '';
        if ($isTesting && !self::$bypassTestDefault) {
            $base = defined('WP_CONTENT_DIR') ? (string) WP_CONTENT_DIR : rtrim((string) ABSPATH, '/\\') . '/wp-content';
            $candidates[] = rtrim(str_replace('\\', '/', $base), '/') . '/webcare-vault-test';
        } else {
            if (defined('WEBCARE_WAF_STORAGE_DIR') && is_string(WEBCARE_WAF_STORAGE_DIR)
                && WEBCARE_WAF_STORAGE_DIR !== '' && self::isOutsideDocroot(WEBCARE_WAF_STORAGE_DIR)) {
                $candidates[] = rtrim(WEBCARE_WAF_STORAGE_DIR, '/\\');
            }
            $uploadsBase = self::resolveUploadsBaseDir();
            if ($uploadsBase !== '') {
                $uploadsParentToClean = $uploadsBase . '/webcare-pro-security';
                if (function_exists('get_option')) {
                    $storedToken = get_option(self::VAULT_TOKEN_OPTION, '');
                    if (is_string($storedToken) && preg_match('/^[a-f0-9]{32}$/', $storedToken) === 1) {
                        $candidates[] = $uploadsParentToClean . '/webcare-vault-' . $storedToken;
                    }
                }
                if (is_dir($uploadsParentToClean)) {
                    $vaultDirs = glob($uploadsParentToClean . '/webcare-vault-*', GLOB_ONLYDIR);
                    if (is_array($vaultDirs)) {
                        foreach ($vaultDirs as $vaultDir) {
                            if (preg_match('/^webcare-vault-[a-f0-9]{32}$/', basename($vaultDir)) === 1) {
                                $candidates[] = rtrim(str_replace('\\', '/', $vaultDir), '/');
                            }
                        }
                    }
                }
            }
        }

        foreach (array_unique($candidates) as $dir) {
            $baseName = basename($dir);
            if (!str_contains($baseName, 'webcare-vault') && !str_contains($baseName, 'webcare-waf')) {
                continue;
            }
            if (is_dir($dir)) {
                self::deleteRecursive($dir);
            }
        }

        if ($uploadsParentToClean !== '' && is_dir($uploadsParentToClean) && !is_link($uploadsParentToClean)) {
            $remaining = @scandir($uploadsParentToClean);
            if (is_array($remaining)) {
                $nonGuard = array_diff($remaining, ['.', '..', '.htaccess', 'index.html']);
                if ($nonGuard === []) {
                    self::deleteRecursive($uploadsParentToClean);
                }
            }
        }

        if (function_exists('delete_option') && !($isTesting && !self::$bypassTestDefault)) {
            delete_option(self::VAULT_TOKEN_OPTION);
        }

        self::$cachedRoot = null;
    }

    private static function ensureSubdir(string $name, int $mode = 0750): string {
        $root = self::resolveRoot();
        $dir = $root . '/' . $name;
        if (is_link($dir) || !self::ensureDirSecured($dir, $mode)
            || !str_starts_with(self::normalizeForCompare($dir), self::normalizeForCompare($root) . '/')) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- The private callers pass fixed directory labels and readiness handles output escaping.
            throw new \RuntimeException('Private vault directory is unavailable: ' . $name);
        }

        return $dir;
    }

    private static function ensureDirSecured(string $dir, int $mode = 0750): bool {
        if (!is_dir($dir) && !@mkdir($dir, $mode, true) && !is_dir($dir)) {
            return false;
        }
        @chmod($dir, $mode);

        if (!self::isDirectoryWritable($dir)) {
            return false;
        }

        $htaccess = $dir . '/.htaccess';
        $rules    = "# WebCare Pro Security - Protect Private Vault\n"
            . "Options -Indexes\n"
            . "<IfModule mod_authz_core.c>\n"
            . "    Require all denied\n"
            . "</IfModule>\n";
        if (!is_file($htaccess) || (string) @file_get_contents($htaccess) !== $rules) {
            @file_put_contents($htaccess, $rules, LOCK_EX);
            @chmod($htaccess, 0600);
        }

        $index = $dir . '/index.html';
        if (!is_file($index)) {
            @file_put_contents($index, '', LOCK_EX);
            @chmod($index, 0600);
        }

        return true;
    }

    private static function isDirectoryWritable(string $dir): bool {
        if (function_exists('wp_is_writable')) {
            return wp_is_writable($dir);
        }
        return @is_writable($dir);
    }

    private static function resolveUploadsBaseDir(): string {
        if (function_exists('wp_upload_dir')) {
            $upload = wp_upload_dir();
            if (is_array($upload) && empty($upload['error']) && !empty($upload['basedir']) && is_string($upload['basedir'])) {
                return rtrim(str_replace('\\', '/', $upload['basedir']), '/');
            }
        }

        if (defined('WP_CONTENT_DIR') && is_string(WP_CONTENT_DIR) && WP_CONTENT_DIR !== '') {
            return rtrim(str_replace('\\', '/', WP_CONTENT_DIR), '/') . '/uploads';
        }

        return '';
    }

    private static function getOrCreateVaultToken(string $parentDir): string {
        if (function_exists('get_option')) {
            $stored = get_option(self::VAULT_TOKEN_OPTION, '');
            if (is_string($stored) && preg_match('/^[a-f0-9]{32}$/', $stored) === 1) {
                return $stored;
            }
        }

        if (is_dir($parentDir)) {
            $existing = glob($parentDir . '/webcare-vault-*', GLOB_ONLYDIR);
            if (is_array($existing)) {
                foreach ($existing as $candidate) {
                    if (!is_link($candidate) && preg_match('/^webcare-vault-([a-f0-9]{32})$/', basename($candidate), $matches) === 1) {
                        $token = $matches[1];
                        if (function_exists('update_option')) {
                            update_option(self::VAULT_TOKEN_OPTION, $token, false);
                        }
                        return $token;
                    }
                }
            }
        }

        $token = bin2hex(random_bytes(16));
        if (function_exists('update_option')) {
            update_option(self::VAULT_TOKEN_OPTION, $token, false);
        }

        return $token;
    }

    private static function isAllowedByOpenBasedir(string $path): bool {
        $restriction = (string) ini_get('open_basedir');
        if (trim($restriction) === '') {
            return true;
        }

        $normPath = self::normalizeForCompare($path);
        $allowed  = explode(PATH_SEPARATOR, $restriction);
        foreach ($allowed as $entry) {
            $entry = trim($entry);
            if ($entry === '') {
                continue;
            }
            $normEntry = self::normalizeForCompare($entry);
            if ($normPath === $normEntry || str_starts_with($normPath . '/', $normEntry . '/')) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array<int, string>
     */
    private static function getWebRoots(): array {
        $roots = [];
        foreach (['ABSPATH', 'WP_CONTENT_DIR', 'WP_PLUGIN_DIR', 'WPMU_PLUGIN_DIR'] as $rootConstant) {
            if (defined($rootConstant)) {
                $roots[] = self::normalizeForCompare((string) constant($rootConstant));
            }
        }
        if (!empty($_SERVER['DOCUMENT_ROOT']) && is_string($_SERVER['DOCUMENT_ROOT'])) {
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Preserves path separators before normalization.
            $roots[] = self::normalizeForCompare((string) $_SERVER['DOCUMENT_ROOT']);
        }
        return array_values(array_unique(array_filter($roots)));
    }

    private static function normalizeForCompare(string $path): string {
        $resolved = @realpath($path);
        if ($resolved === false) {
            $parent = @realpath(dirname($path));
            if (is_string($parent)) {
                $resolved = $parent . DIRECTORY_SEPARATOR . basename($path);
            }
        }
        $norm     = rtrim(str_replace('\\', '/', is_string($resolved) && $resolved !== '' ? $resolved : $path), '/');
        return DIRECTORY_SEPARATOR === '\\' ? strtolower($norm) : $norm;
    }

    private static function deleteRecursive(string $dir): void {
        if (!is_dir($dir)) {
            return;
        }
        $items = @scandir($dir);
        if (!is_array($items)) {
            return;
        }
        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $path = $dir . '/' . $item;
            if (is_dir($path) && !is_link($path)) {
                self::deleteRecursive($path);
            } else {
                @unlink($path);
            }
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir
        @rmdir($dir);
    }
}

// phpcs:enable
