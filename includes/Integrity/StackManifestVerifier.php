<?php
declare(strict_types=1);

namespace WebCareProScanner\Integrity;

use WebCareProScanner\Scanner\Blake2bHasher;
use WebCareProScanner\Scanner\CleanHashFilter;
use WebCareProScanner\Vault\SecretVault;
use WebCareProScanner\Vault\VaultLocator;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * StackManifestVerifier
 *
 * Constant-memory O(log N) path-bound integrity verifier backed by the site's local
 * BLAKE2b-256 sealed `WCPSITE1` Vault manifest (`Vault/intelligence/stack-manifest.dat`),
 * compiled from offline Ed25519-signed `WCPPKG1` package envelopes.
 *
 * Catches modified files, version-downgrade file swaps, rogue dropped PHP/JS webshells
 * inside commercial/WP.org plugins and themes, cross-directory file transplants, and
 * missing executable files — with zero network calls during scans.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class StackManifestVerifier {

    public const string MAGIC               = 'WCPSITE1';
    public const int HEADER_BYTES           = 64;
    public const int COMPONENT_BYTES        = 48;
    public const int RECORD_BYTES           = 32;
    public const string MANIFEST_FILENAME   = 'stack-manifest.dat';
    public const string SUBKEY_CONTEXT      = 'wcp-stack-manifest-v1';

    public const int COMP_TYPE_PLUGIN       = 1;
    public const int COMP_TYPE_THEME        = 2;
    public const int COMP_TYPE_SINGLE_FILE  = 3;

    public const int COVERAGE_UNKNOWN       = 0;
    public const int COVERAGE_EXACT_VERSION = 1;
    public const int COVERAGE_UNLISTED_VER  = 2;

    public const int FLAG_BINARY_RAW        = 0x01;
    public const int FLAG_EXECUTABLE        = 0x02;
    public const int FLAG_OPTIONAL_ASSET    = 0x04;

    public const string STATUS_VERIFIED_CLEAN       = 'stack_verified_clean';
    public const string STATUS_MODIFIED             = 'stack_modified_file';
    public const string STATUS_ROGUE_UNTRACKED      = 'stack_rogue_untracked';
    public const string STATUS_UNMANAGED_PACKAGE    = 'stack_unmanaged_package';
    public const string STATUS_MANDATORY_DEEP_SCAN  = 'mandatory_deep_scan_zone';

    /** @var list<string> */
    private const array SERVER_SCRIPT_EXTENSIONS = [
        'php', 'php3', 'php4', 'php5', 'php7', 'php8',
        'phtml', 'pht', 'phar', 'inc', 'module',
        'cgi', 'sh', 'pl',
    ];

    /** @var list<string> */
    private const array EXECUTABLE_EXTENSIONS = [
        'php', 'php3', 'php4', 'php5', 'php7', 'php8',
        'phtml', 'pht', 'phar', 'inc', 'module',
        'js', 'mjs', 'cjs', 'sh', 'suspected', 'shtml',
    ];

    /** @var list<string> */
    private const array IGNORED_UNTRACKED_EXTENSIONS = [
        'mo', 'po', 'pot', 'l10n.php', 'map', 'log',
    ];

    public static ?string $customManifestPath = null;

    /**
     * Per-request memoized state keyed by "path|mtime|size".
     *
     * @var array<string, array{
     *   valid: bool,
     *   path: string,
     *   component_count: int,
     *   record_count: int,
     *   compiled_at: int,
     *   record_offset: int,
     *   components_by_key: array<string, array<string, mixed>>,
     *   single_file_slugs: array<string, bool>
     * }>
     */
    private static array $cache = [];

    public static function resetCache(): void {
        self::$cache = [];
    }

    /**
     * Resolve `stack-manifest.dat` path inside the private Vault.
     */
    public static function resolveManifestPath(): string {
        if (self::$customManifestPath !== null && self::$customManifestPath !== '') {
            return str_replace('\\', '/', self::$customManifestPath);
        }
        return rtrim(str_replace('\\', '/', VaultLocator::getIntelligenceDir()), '/') . '/' . self::MANIFEST_FILENAME;
    }

    /**
     * Derive the 32-byte domain-separated Vault MAC key for `WCPSITE1`.
     */
    public static function deriveMacKey(): string {
        return SecretVault::deriveSubkey(self::SUBKEY_CONTEXT, 32);
    }

    /**
     * Compute the 16-byte `comp_key128` for a component type and installed directory slug.
     */
    public static function computeCompKey128(string $type, string $installedDirSlug): string {
        $normType = strtolower(trim($type));
        $normSlug = strtolower(trim($installedDirSlug));
        return substr(hash('sha256', $normType . ':' . $normSlug, true), 0, 16);
    }

    /**
     * Compute the deterministic 12-byte (`96-bit`) path-bound `lookup_key96` directly from
     * `(type, installed_dir_slug)` and `WCPPKG1`'s `path_hash64`.
     */
    public static function computeLookupKey96FromPathHash(string $type, string $installedDirSlug, string $pathHash64): string {
        $compPrefix32 = substr(hash('sha256', strtolower(trim($type)) . ':' . strtolower(trim($installedDirSlug)), true), 0, 4);
        return $compPrefix32 . substr($pathHash64, 0, 8);
    }

    /**
     * Compute `lookup_key96` from `(type, installed_dir_slug, rel_path)`.
     */
    public static function computeLookupKey96(string $type, string $installedDirSlug, string $relPath): string {
        $normRel    = ltrim(str_replace('\\', '/', strtolower(trim($relPath))), '/');
        $pathHash64 = substr(hash('sha256', $normRel, true), 0, 8);
        return self::computeLookupKey96FromPathHash($type, $installedDirSlug, $pathHash64);
    }

    /**
     * Validate `WCPSITE1` header, size invariant, and keyed BLAKE2b-256 MAC (memoized per request).
     */
    public static function isLoadedAndValid(): bool {
        $state = self::loadState();
        return $state !== null && $state['valid'];
    }

    /**
     * Return summary metadata for CLI/REST status panels.
     *
     * @return array{
     *   manifest_valid: bool,
     *   manifest_path: string,
     *   compiled_at: int,
     *   component_count: int,
     *   verified_plugins: int,
     *   verified_themes: int,
     *   unmanaged_components: int,
     *   total_indexed_files: int
     * }
     */
    public static function getSummary(): array {
        $path  = self::resolveManifestPath();
        $state = self::loadState();
        if ($state === null || !$state['valid']) {
            return [
                'manifest_valid'       => false,
                'manifest_path'        => $path,
                'compiled_at'          => 0,
                'component_count'      => 0,
                'verified_plugins'     => 0,
                'verified_themes'      => 0,
                'unmanaged_components' => 0,
                'total_indexed_files'  => 0,
            ];
        }

        $verifiedPlugins = 0;
        $verifiedThemes  = 0;
        $unmanaged       = 0;
        foreach ($state['components_by_key'] as $comp) {
            if ((int) $comp['coverage_state'] === self::COVERAGE_EXACT_VERSION) {
                if ((int) $comp['component_type'] === self::COMP_TYPE_THEME) {
                    $verifiedThemes++;
                } else {
                    $verifiedPlugins++;
                }
            } else {
                $unmanaged++;
            }
        }

        return [
            'manifest_valid'       => true,
            'manifest_path'        => $path,
            'compiled_at'          => $state['compiled_at'],
            'component_count'      => $state['component_count'],
            'verified_plugins'     => $verifiedPlugins,
            'verified_themes'      => $verifiedThemes,
            'unmanaged_components' => $unmanaged,
            'total_indexed_files'  => $state['record_count'],
        ];
    }

    /**
     * Resolve an absolute file path inside `WP_PLUGIN_DIR` or theme roots to `(type, dir_slug, rel_path)`.
     * Single-file plugins are strictly isolated to their exact filename (never catching loose sibling files).
     *
     * @return array{type: string, dir_slug: string, rel_path: string, is_single_file: bool}|null
     */
    public static function resolveInstalledComponentContext(string $absolutePath): ?array {
        $norm = str_replace('\\', '/', $absolutePath);

        if (defined('WP_PLUGIN_DIR') && (string) WP_PLUGIN_DIR !== '') {
            $pluginRoot = rtrim(str_replace('\\', '/', (string) WP_PLUGIN_DIR), '/') . '/';
            if (str_starts_with($norm, $pluginRoot)) {
                $sub = substr($norm, strlen($pluginRoot));
                if ($sub === '' || str_contains($sub, '../') || str_contains($sub, "\0")) {
                    return null;
                }
                if (str_contains($sub, '/')) {
                    [$dirSlug, $relPath] = explode('/', $sub, 2);
                    if ($dirSlug !== '' && $relPath !== '') {
                        return [
                            'type'           => 'plugin',
                            'dir_slug'       => strtolower($dirSlug),
                            'rel_path'       => strtolower($relPath),
                            'is_single_file' => false,
                        ];
                    }
                    return null;
                }
                // Direct file inside WP_PLUGIN_DIR: only match if explicitly registered as single_file_plugin
                $singleSlug = strtolower((string) pathinfo($sub, PATHINFO_FILENAME));
                $state      = self::loadState();
                if ($state !== null && $state['valid'] && !empty($state['single_file_slugs'][$singleSlug])) {
                    return [
                        'type'           => 'plugin',
                        'dir_slug'       => $singleSlug,
                        'rel_path'       => strtolower($sub),
                        'is_single_file' => true,
                    ];
                }
                return null;
            }
        }

        $themeRoots = [];
        if (function_exists('get_theme_root')) {
            $tr = (string) get_theme_root();
            if ($tr !== '') {
                $themeRoots[] = rtrim(str_replace('\\', '/', $tr), '/') . '/';
            }
        }
        if (defined('WP_CONTENT_DIR') && (string) WP_CONTENT_DIR !== '') {
            $fallbackTheme = rtrim(str_replace('\\', '/', (string) WP_CONTENT_DIR), '/') . '/themes/';
            if (!in_array($fallbackTheme, $themeRoots, true)) {
                $themeRoots[] = $fallbackTheme;
            }
        }

        foreach ($themeRoots as $themeRoot) {
            if (str_starts_with($norm, $themeRoot)) {
                $sub = substr($norm, strlen($themeRoot));
                if ($sub === '' || !str_contains($sub, '/') || str_contains($sub, '../') || str_contains($sub, "\0")) {
                    return null;
                }
                [$dirSlug, $relPath] = explode('/', $sub, 2);
                if ($dirSlug !== '' && $relPath !== '') {
                    return [
                        'type'           => 'theme',
                        'dir_slug'       => strtolower($dirSlug),
                        'rel_path'       => strtolower($relPath),
                        'is_single_file' => false,
                    ];
                }
            }
        }

        return null;
    }

    /**
     * Five-state path-bound verification of a single file on disk.
     *
     * @param string                             $absolutePath
     * @param array{raw: string, lf: string}|null $precomputedHashes
     * @return array{
     *   status: string,
     *   component_type: string,
     *   dir_slug: string,
     *   rel_path: string,
     *   flags: int,
     *   is_executable: bool
     * }
     */
    public static function verifyFile(string $absolutePath, ?array $precomputedHashes = null): array {
        $ext    = strtolower((string) pathinfo($absolutePath, PATHINFO_EXTENSION));
        $isExec = in_array($ext, self::EXECUTABLE_EXTENSIONS, true);

        if (CleanHashFilter::isMandatoryDeepScanZone($absolutePath)) {
            return [
                'status'         => self::STATUS_MANDATORY_DEEP_SCAN,
                'component_type' => '',
                'dir_slug'       => '',
                'rel_path'       => '',
                'flags'          => 0,
                'is_executable'  => $isExec,
            ];
        }

        $state = self::loadState();
        if ($state === null || !$state['valid']) {
            return [
                'status'         => self::STATUS_UNMANAGED_PACKAGE,
                'component_type' => '',
                'dir_slug'       => '',
                'rel_path'       => '',
                'flags'          => 0,
                'is_executable'  => $isExec,
            ];
        }

        $ctx = self::resolveInstalledComponentContext($absolutePath);
        if ($ctx === null) {
            return [
                'status'         => self::STATUS_UNMANAGED_PACKAGE,
                'component_type' => '',
                'dir_slug'       => '',
                'rel_path'       => '',
                'flags'          => 0,
                'is_executable'  => $isExec,
            ];
        }

        $compKey = self::computeCompKey128($ctx['type'], $ctx['dir_slug']);
        $comp    = $state['components_by_key'][$compKey] ?? null;
        if (!is_array($comp) || (int) $comp['coverage_state'] !== self::COVERAGE_EXACT_VERSION) {
            return [
                'status'         => self::STATUS_UNMANAGED_PACKAGE,
                'component_type' => $ctx['type'],
                'dir_slug'       => $ctx['dir_slug'],
                'rel_path'       => $ctx['rel_path'],
                'flags'          => 0,
                'is_executable'  => $isExec,
            ];
        }

        $lookupKey = self::computeLookupKey96($ctx['type'], $ctx['dir_slug'], $ctx['rel_path']);
        $record    = self::binarySearchRecord($state['path'], $state['record_offset'], $state['record_count'], $lookupKey);

        if ($record === null) {
            return [
                'status'         => self::STATUS_ROGUE_UNTRACKED,
                'component_type' => $ctx['type'],
                'dir_slug'       => $ctx['dir_slug'],
                'rel_path'       => $ctx['rel_path'],
                'flags'          => 0,
                'is_executable'  => $isExec,
            ];
        }

        $hashes = $precomputedHashes;
        if ($hashes === null && class_exists(KnownVendorManifest::class)) {
            $hashes = KnownVendorManifest::compute_streaming_hashes($absolutePath);
        }
        $rawHex = is_array($hashes) ? (string) ($hashes['raw'] ?? '') : '';
        $lfHex  = is_array($hashes) ? (string) ($hashes['lf'] ?? $rawHex) : '';

        if ($rawHex === '') {
            return [
                'status'         => self::STATUS_MODIFIED,
                'component_type' => $ctx['type'],
                'dir_slug'       => $ctx['dir_slug'],
                'rel_path'       => $ctx['rel_path'],
                'flags'          => $record['flags'],
                'is_executable'  => $isExec || (($record['flags'] & self::FLAG_EXECUTABLE) !== 0),
            ];
        }

        $raw16    = @hex2bin(substr($rawHex, 0, 32));
        $lf16     = @hex2bin(substr($lfHex, 0, 32));
        $expected = $record['expected_hash128'];
        $isBinRaw = (($record['flags'] & self::FLAG_BINARY_RAW) !== 0);

        $matched = false;
        if ($isBinRaw) {
            $matched = is_string($raw16) && strlen($raw16) === 16 && hash_equals($expected, $raw16);
        } else {
            $matched = (is_string($lf16) && strlen($lf16) === 16 && hash_equals($expected, $lf16))
                || (is_string($raw16) && strlen($raw16) === 16 && hash_equals($expected, $raw16));
        }

        return [
            'status'         => $matched ? self::STATUS_VERIFIED_CLEAN : self::STATUS_MODIFIED,
            'component_type' => $ctx['type'],
            'dir_slug'       => $ctx['dir_slug'],
            'rel_path'       => $ctx['rel_path'],
            'flags'          => $record['flags'],
            'is_executable'  => $isExec || (($record['flags'] & self::FLAG_EXECUTABLE) !== 0),
        ];
    }

    /**
     * Audit an entire installed plugin or theme directory against the site's sealed `WCPSITE1` manifest.
     * Returns `null` if the component/version is not covered (caller falls back to `ChecksumProvider`).
     *
     * @return array{
     *   verified: bool,
     *   source_epoch: int,
     *   expected_total_files: int,
     *   expected_exec_files: int,
     *   matched_total_files: int,
     *   matched_exec_files: int,
     *   missing_exec_count: int,
     *   modified_files: list<array{abs_path: string, rel_path: string, is_executable: bool}>,
     *   rogue_files: list<array{abs_path: string, rel_path: string, is_executable: bool}>
     * }|null
     */
    public static function auditComponentDirectory(
        string $type,
        string $dirSlug,
        string $installedVersion,
        string $componentDir
    ): ?array {
        $state = self::loadState();
        if ($state === null || !$state['valid']) {
            return null;
        }

        $normType = strtolower(trim($type));
        $normSlug = strtolower(trim($dirSlug));
        $compKey  = self::computeCompKey128($normType, $normSlug);
        $comp     = $state['components_by_key'][$compKey] ?? null;
        if (!is_array($comp) || (int) $comp['coverage_state'] !== self::COVERAGE_EXACT_VERSION) {
            return null;
        }

        $verNorm    = ltrim(trim($installedVersion), 'vV');
        $verHash64  = substr(hash('sha256', $verNorm, true), 0, 8);
        if (!hash_equals((string) $comp['version_hash64'], $verHash64)) {
            return null;
        }

        $realDir = realpath($componentDir);
        if (!is_string($realDir) || !is_dir($realDir)) {
            return null;
        }
        $normRealDir = rtrim(str_replace('\\', '/', $realDir), '/') . '/';

        $matchedTotal  = 0;
        $matchedExec   = 0;
        $modifiedFiles = [];
        $rogueFiles    = [];

        $isSingleFile = ((int) $comp['component_type'] === self::COMP_TYPE_SINGLE_FILE);
        $fileList     = [];
        if ($isSingleFile) {
            $singleCandidate = rtrim(str_replace('\\', '/', $componentDir), '/') . '/' . $normSlug . '.php';
            if (is_file($singleCandidate)) {
                $fileList[] = $singleCandidate;
            }
        } else {
            try {
                $it = new \RecursiveIteratorIterator(
                    new \RecursiveDirectoryIterator($realDir, \FilesystemIterator::SKIP_DOTS)
                );
                foreach ($it as $item) {
                    if ($item->isLink() || !$item->isFile()) {
                        continue;
                    }
                    $realItem = realpath($item->getPathname());
                    if (!is_string($realItem)) {
                        continue;
                    }
                    $normItem = str_replace('\\', '/', $realItem);
                    if (!str_starts_with($normItem, $normRealDir)) {
                        continue;
                    }
                    $fileList[] = $item->getPathname();
                }
            } catch (\Throwable $e) {
                return null;
            }
        }

        foreach ($fileList as $absPath) {
            $res = self::verifyFile($absPath);
            if ($res['status'] === self::STATUS_VERIFIED_CLEAN) {
                $matchedTotal++;
                if ($res['is_executable']) {
                    $matchedExec++;
                }
            } elseif ($res['status'] === self::STATUS_MODIFIED) {
                $matchedTotal++;
                if ($res['is_executable']) {
                    $matchedExec++;
                }
                $modifiedFiles[] = [
                    'abs_path'      => $absPath,
                    'rel_path'      => $res['rel_path'],
                    'is_executable' => $res['is_executable'],
                ];
            } elseif ($res['status'] === self::STATUS_ROGUE_UNTRACKED) {
                $ext = strtolower((string) pathinfo($absPath, PATHINFO_EXTENSION));
                $baseLower = strtolower(basename($absPath));
                $isIgnored = in_array($ext, self::IGNORED_UNTRACKED_EXTENSIONS, true)
                    || str_ends_with($baseLower, '.l10n.php');
                if (!$isIgnored && ($res['is_executable'] || $ext === 'htaccess' || $baseLower === '.user.ini')) {
                    $isServerScript = in_array($ext, self::SERVER_SCRIPT_EXTENSIONS, true)
                        || $ext === 'htaccess'
                        || $baseLower === '.user.ini';
                    $isClientAsset = in_array($ext, ['js', 'mjs', 'cjs'], true);
                    $rogueFiles[] = [
                        'abs_path'             => $absPath,
                        'rel_path'             => $res['rel_path'],
                        'extension'            => $ext,
                        'is_executable'        => $res['is_executable'],
                        'is_server_executable' => $isServerScript,
                        'is_client_asset'      => $isClientAsset,
                    ];
                }
            }
        }

        $expectedTotal = (int) $comp['expected_total_files'];
        $expectedExec  = (int) $comp['expected_exec_files'];
        $missingExec   = max(0, $expectedExec - $matchedExec);

        return [
            'verified'             => empty($modifiedFiles) && empty($rogueFiles) && $missingExec === 0,
            'source_epoch'         => (int) $comp['source_epoch'],
            'expected_total_files' => $expectedTotal,
            'expected_exec_files'  => $expectedExec,
            'matched_total_files'  => $matchedTotal,
            'matched_exec_files'   => $matchedExec,
            'missing_exec_count'   => $missingExec,
            'modified_files'       => $modifiedFiles,
            'rogue_files'          => $rogueFiles,
        ];
    }

    /**
     * Load, MAC-verify, and memoize the `WCPSITE1` header and Component Table (keeping File Records on disk).
     *
     * @return array<string, mixed>|null
     */
    private static function loadState(): ?array {
        $path = self::resolveManifestPath();
        if ($path === '' || !is_file($path) || !is_readable($path)) {
            return null;
        }

        $mtime = @filemtime($path) ?: 0;
        $size  = @filesize($path);
        if (!is_int($size) || $size < self::HEADER_BYTES) {
            return null;
        }

        $cacheKey = $path . '|' . $mtime . '|' . $size;
        if (isset(self::$cache[$cacheKey])) {
            return self::$cache[$cacheKey];
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reading local sealed WCPSITE1 Vault manifest for BLAKE2b verification.
        $raw = @file_get_contents($path);
        if (!is_string($raw) || strlen($raw) !== $size || substr($raw, 0, 8) !== self::MAGIC) {
            return self::$cache[$cacheKey] = ['valid' => false];
        }

        $hdr = @unpack('nver/ncomp_count/Nrec_count/Jcompiled_at', substr($raw, 8, 16));
        if (!is_array($hdr) || (int) $hdr['ver'] !== 1) {
            return self::$cache[$cacheKey] = ['valid' => false];
        }

        $compCount    = (int) $hdr['comp_count'];
        $recCount     = (int) $hdr['rec_count'];
        $compiledAt   = (int) $hdr['compiled_at'];
        $recordOffset = self::HEADER_BYTES + ($compCount * self::COMPONENT_BYTES);
        $expectedSize = $recordOffset + ($recCount * self::RECORD_BYTES);

        if ($compCount < 0 || $recCount < 0 || $expectedSize !== $size) {
            return self::$cache[$cacheKey] = ['valid' => false];
        }

        $storedMac   = substr($raw, 32, 32);
        $macInput    = substr($raw, 0, 32) . substr($raw, self::HEADER_BYTES);
        $computedMac = Blake2bHasher::hash($macInput, self::deriveMacKey(), 32);
        if (!hash_equals($storedMac, $computedMac)) {
            return self::$cache[$cacheKey] = ['valid' => false];
        }

        $componentsByKey = [];
        $singleFileSlugs = [];
        for ($i = 0; $i < $compCount; $i++) {
            $off  = self::HEADER_BYTES + ($i * self::COMPONENT_BYTES);
            $cKey = substr($raw, $off, 16);
            $vH64 = substr($raw, $off + 16, 8);
            $meta = @unpack('Nepoch/Nexp_total/Nexp_exec/Ctype/Ccov', substr($raw, $off + 24, 14));
            if (!is_array($meta)) {
                continue;
            }
            $componentsByKey[$cKey] = [
                'index'                => $i,
                'comp_key128'          => $cKey,
                'version_hash64'       => $vH64,
                'source_epoch'         => (int) $meta['epoch'],
                'expected_total_files' => (int) $meta['exp_total'],
                'expected_exec_files'  => (int) $meta['exp_exec'],
                'component_type'       => (int) $meta['type'],
                'coverage_state'       => (int) $meta['cov'],
            ];
            if ((int) $meta['type'] === self::COMP_TYPE_SINGLE_FILE) {
                $singleFileSlugs[bin2hex($cKey)] = true;
            }
        }

        // Map active single-file plugin filenames directly if get_plugins() is available
        if (!empty($singleFileSlugs) && function_exists('get_plugins')) {
            foreach (get_plugins() as $pluginFile => $_data) {
                if (is_string($pluginFile) && !str_contains($pluginFile, '/')) {
                    $slug = strtolower((string) pathinfo($pluginFile, PATHINFO_FILENAME));
                    $kHex = bin2hex(self::computeCompKey128('plugin', $slug));
                    if (!empty($singleFileSlugs[$kHex])) {
                        $singleFileSlugs[$slug] = true;
                    }
                }
            }
        }

        return self::$cache[$cacheKey] = [
            'valid'             => true,
            'path'              => $path,
            'component_count'   => $compCount,
            'record_count'      => $recCount,
            'compiled_at'       => $compiledAt,
            'record_offset'     => $recordOffset,
            'components_by_key' => $componentsByKey,
            'single_file_slugs' => $singleFileSlugs,
        ];
    }

    /**
     * Constant-memory O(log N) `fseek` binary search over the `N * 32 B` sorted File Record Table.
     *
     * @return array{expected_hash128: string, component_idx: int, flags: int}|null
     */
    private static function binarySearchRecord(
        string $path,
        int $recordOffset,
        int $recordCount,
        string $targetKey96
    ): ?array {
        if ($recordCount <= 0 || strlen($targetKey96) !== 12) {
            return null;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fh = @fopen($path, 'rb');
        if (!is_resource($fh)) {
            return null;
        }

        try {
            $lo = 0;
            $hi = $recordCount - 1;
            while ($lo <= $hi) {
                $mid = $lo + (($hi - $lo) >> 1);
                $off = $recordOffset + ($mid * self::RECORD_BYTES);
                if (@fseek($fh, $off, SEEK_SET) !== 0) {
                    return null;
                }
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
                $rec = @fread($fh, self::RECORD_BYTES);
                if (!is_string($rec) || strlen($rec) !== self::RECORD_BYTES) {
                    return null;
                }
                $cmp = strcmp(substr($rec, 0, 12), $targetKey96);
                if ($cmp === 0) {
                    $tail = @unpack('ncomp_idx/Cflags', substr($rec, 28, 3));
                    return [
                        'expected_hash128' => substr($rec, 12, 16),
                        'component_idx'    => (int) ($tail['comp_idx'] ?? 0),
                        'flags'            => (int) ($tail['flags'] ?? 0),
                    ];
                }
                if ($cmp < 0) {
                    $lo = $mid + 1;
                } else {
                    $hi = $mid - 1;
                }
            }
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($fh);
        }

        return null;
    }
}
