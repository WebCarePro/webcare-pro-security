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
 *   1. Explicit WEBCARE_WAF_STORAGE_DIR constant when defined.
 *   2. Outside-webroot sibling `.webcare-vault-<site-hash16>` when outside
 *      DOCUMENT_ROOT and permitted by open_basedir.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class VaultLocator {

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
     * Allow unit tests to exercise real outside-docroot / CSPRNG fallback resolution.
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
            if (self::isOutsideDocroot($dir) && self::ensureDirSecured($dir) && self::isOutsideDocroot($dir)) {
                self::$cachedRoot = $dir;
                return $dir;
            }
        }

        // 2. Primary automatic outside-webroot sibling `.webcare-vault-<site-hash16>`
        $absRaw  = rtrim(str_replace('\\', '/', (string) ABSPATH), '/');
        $absReal = @realpath((string) ABSPATH);
        $absBase = is_string($absReal) && $absReal !== ''
            ? rtrim(str_replace('\\', '/', $absReal), '/')
            : $absRaw;
        $parent  = dirname($absBase);
        $siteTag = substr(hash('sha256', $absBase), 0, 16);

        if ($parent !== '' && $parent !== $absBase && $parent !== '/' && self::isAllowedByOpenBasedir($parent)) {
            $outsideCandidate = rtrim(str_replace('\\', '/', $parent), '/') . '/.webcare-vault-' . $siteTag;
            if (self::isOutsideDocroot($outsideCandidate) && self::ensureDirSecured($outsideCandidate) && self::isOutsideDocroot($outsideCandidate)) {
                self::$cachedRoot = $outsideCandidate;
                return $outsideCandidate;
            }
        }

        throw new \RuntimeException('Writable private storage outside the document root is required.');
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
        $dir = self::getStateDir() . '/nonces';
        self::ensureDirSecured($dir, 0700);
        return $dir;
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
            $outside = self::isOutsideDocroot($dir);
        } catch (\RuntimeException $error) {
            $outside = false;
        }
        return [
            'protected'       => $outside,
            'outside_docroot' => $outside,
            'http_status'     => null,
            'reason'          => $outside ? 'outside_docroot' : 'private_storage_unavailable',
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

        if ($isTesting && !self::$bypassTestDefault) {
            $base = defined('WP_CONTENT_DIR') ? (string) WP_CONTENT_DIR : rtrim((string) ABSPATH, '/\\') . '/wp-content';
            $candidates[] = rtrim(str_replace('\\', '/', $base), '/') . '/webcare-vault-test';
        } else {
            $absReal = @realpath((string) ABSPATH);
            $absBase = is_string($absReal) && $absReal !== ''
                ? rtrim(str_replace('\\', '/', $absReal), '/')
                : rtrim(str_replace('\\', '/', (string) ABSPATH), '/');
            $parent  = dirname($absBase);
            if ($parent !== '' && $parent !== $absBase && $parent !== '/') {
                $candidates[] = rtrim(str_replace('\\', '/', $parent), '/') . '/.webcare-vault-' . substr(hash('sha256', $absBase), 0, 16);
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

        self::$cachedRoot = null;
    }

    private static function ensureSubdir(string $name): string {
        $dir = self::resolveRoot() . '/' . trim($name, '/\\');
        self::ensureDirSecured($dir);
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

        $index     = $dir . '/index.php';
        $indexBody = "<?php\nhttp_response_code(403);\nexit;\n";
        if (!is_file($index) || (string) @file_get_contents($index) !== $indexBody) {
            @file_put_contents($index, $indexBody, LOCK_EX);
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
