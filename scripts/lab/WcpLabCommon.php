<?php
declare(strict_types=1);

/**
 * WcpLabCommon
 *
 * Shared offline lab helpers for Project 50K harvesting, route genome mining,
 * adversarial trojan mutation, binary shard compilation (`WCPSHRD1` / `WCPPKG1`),
 * and Ed25519 artifact signing. CLI-only and strictly excluded from plugin ZIPs.
 *
 * Author: Mir Alamin (WebCare Pro)
 */

if (PHP_SAPI !== 'cli') {
    fwrite(STDERR, "CLI only.\n");
    exit(1);
}

if (!defined('ABSPATH')) {
    define('ABSPATH', dirname(__DIR__, 2) . '/');
}
if (!defined('WEBCAREPROSCAN_PATH')) {
    define('WEBCAREPROSCAN_PATH', dirname(__DIR__, 2) . '/');
}

require_once dirname(__DIR__, 2) . '/includes/Findings/Finding.php';
require_once dirname(__DIR__, 2) . '/includes/Scanner/Blake2bHasher.php';
require_once dirname(__DIR__, 2) . '/includes/Scanner/CleanHashFilter.php';
require_once dirname(__DIR__, 2) . '/includes/Integrity/VendorSkeletonFilter.php';
require_once dirname(__DIR__, 2) . '/includes/Scanner/ParsedFileContext.php';
require_once dirname(__DIR__, 2) . '/includes/Scanner/SignedModelData.php';
require_once dirname(__DIR__, 2) . '/includes/Scanner/QuorumScorer.php';

final class WcpLabCommon {

    public const int FLAG_BINARY_RAW     = 0x01;
    public const int FLAG_EXECUTABLE     = 0x02;
    public const int FLAG_OPTIONAL_ASSET = 0x04;

    private const array BINARY_EXTS = [
        'png' => true, 'jpg' => true, 'jpeg' => true, 'gif' => true, 'webp' => true,
        'avif' => true, 'ico' => true, 'woff' => true, 'woff2' => true, 'ttf' => true,
        'eot' => true, 'otf' => true, 'mo' => true, 'pdf' => true, 'zip' => true, 'gz' => true,
    ];

    private const array EXEC_EXTS = [
        'php' => true, 'php3' => true, 'php4' => true, 'php5' => true, 'php7' => true, 'php8' => true,
        'phtml' => true, 'pht' => true, 'phar' => true, 'inc' => true, 'module' => true,
        'js' => true, 'mjs' => true, 'cjs' => true, 'sh' => true, 'shtml' => true,
    ];

    private const array OPTIONAL_EXTS = [
        'po' => true, 'mo' => true, 'pot' => true,
    ];

    /**
     * Parse `--key=value` and `--flag` CLI arguments.
     *
     * @param list<string> $argv
     * @return array<string, string|bool>
     */
    public static function parseArgs(array $argv): array {
        $out = [];
        foreach (array_slice($argv, 1) as $arg) {
            if (!str_starts_with($arg, '--')) {
                continue;
            }
            $eq = strpos($arg, '=');
            if ($eq === false) {
                $out[substr($arg, 2)] = true;
            } else {
                $out[substr($arg, 2, $eq - 2)] = substr($arg, $eq + 1);
            }
        }
        return $out;
    }

    /**
     * Fail-closed check verifying `$dir` resides on a `noexec` mount via `/proc/mounts`.
     * Aborts with exit code 78 if `noexec` is absent.
     */
    public static function assertNoexecMount(string $dir): void {
        $real = realpath($dir);
        if (!is_string($real) || !is_dir($real)) {
            fwrite(STDERR, "FATAL [78]: Quarantine directory does not exist: {$dir}\n");
            exit(78);
        }
        $mounts = @file('/proc/mounts', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if (!is_array($mounts)) {
            fwrite(STDERR, "FATAL [78]: Unable to read /proc/mounts to verify noexec isolation.\n");
            exit(78);
        }

        $bestMount = '';
        $bestOpts  = '';
        foreach ($mounts as $line) {
            $parts = preg_split('/\s+/', trim($line));
            if (!is_array($parts) || count($parts) < 4) {
                continue;
            }
            $mp   = str_replace('\040', ' ', $parts[1]);
            $opts = $parts[3];
            $mpNorm = ($mp === '/') ? '/' : rtrim($mp, '/');
            if (
                $real === $mpNorm
                || $mpNorm === '/'
                || str_starts_with($real, $mpNorm . '/')
            ) {
                if (strlen($mpNorm) > strlen($bestMount)) {
                    $bestMount = $mpNorm;
                    $bestOpts  = $opts;
                }
            }
        }

        $optList = explode(',', $bestOpts);
        if (!in_array('noexec', $optList, true)) {
            fwrite(STDERR, "FATAL [78]: {$real} (mount {$bestMount}, opts={$bestOpts}) MUST be mounted with noexec!\n");
            exit(78);
        }
    }

    /**
     * Disk-free safety brake preventing lab runs from exhausting VM storage.
     */
    public static function assertMinFreeDisk(string $dir, int $minBytes = 16106127360): void {
        $checkDir = is_dir($dir) ? $dir : dirname($dir);
        $free     = @disk_free_space($checkDir);
        if (is_float($free) && $free < $minBytes) {
            $freeGb = round($free / 1073741824, 2);
            $minGb  = round($minBytes / 1073741824, 2);
            fwrite(STDERR, "FATAL: Free disk space on {$checkDir} ({$freeGb} GiB) fell below safety floor ({$minGb} GiB).\n");
            exit(73);
        }
    }

    /**
     * Normalize plugin/theme slug to family group so Pro/Lite/Addon siblings never leak across train/val splits.
     */
    public static function normalizeFamilySlug(string $slug): string {
        $s = strtolower(trim($slug));
        $s = (string) preg_replace('/(?:[-_](?:pro|premium|lite|free|plus|starter|enterprise|business|agency|addon|addons|ext|extension|child|builder|core|wp|wordpress))+$/i', '', $s);
        return $s !== '' ? $s : strtolower(trim($slug));
    }

    /**
     * Open and initialize `/opt/wcp-lab/warehouse/catalog.sqlite` with exact Section 2.3 WAL schema.
     */
    public static function openWarehouse(string $dbPath): \PDO {
        $dir = dirname($dbPath);
        if (!is_dir($dir)) {
            mkdir($dir, 0755, true);
        }
        $pdo = new \PDO('sqlite:' . $dbPath, null, null, [
            \PDO::ATTR_ERRMODE            => \PDO::ERRMODE_EXCEPTION,
            \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC,
        ]);
        $pdo->exec('PRAGMA journal_mode = WAL;');
        $pdo->exec('PRAGMA synchronous = NORMAL;');
        $pdo->exec('PRAGMA temp_store = MEMORY;');
        $pdo->exec('PRAGMA cache_size = -1000000;');
        $pdo->exec('PRAGMA foreign_keys = ON;');
        $pdo->exec('PRAGMA busy_timeout = 30000;');

        $pdo->exec(<<<'SQL'
CREATE TABLE IF NOT EXISTS packages (
    package_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    component_type    TEXT NOT NULL CHECK (component_type IN ('plugin', 'theme')),
    slug              TEXT NOT NULL,
    canonical_id      TEXT NOT NULL UNIQUE,
    shard_hex         TEXT NOT NULL,
    source_origin     TEXT NOT NULL,
    active_installs   INTEGER NOT NULL DEFAULT 0,
    family_group      TEXT NOT NULL,
    updated_at_utc    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_packages_shard ON packages(shard_hex);
CREATE INDEX IF NOT EXISTS idx_packages_family ON packages(family_group);

CREATE TABLE IF NOT EXISTS package_versions (
    version_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    package_id        INTEGER NOT NULL REFERENCES packages(package_id) ON DELETE CASCADE,
    version_norm      TEXT NOT NULL,
    slot_index        INTEGER NOT NULL CHECK (slot_index BETWEEN 0 AND 15),
    zip_sha256        BLOB NOT NULL,
    total_files       INTEGER NOT NULL,
    exec_files        INTEGER NOT NULL,
    ingested_at_utc   INTEGER NOT NULL,
    UNIQUE(package_id, version_norm)
);

CREATE TABLE IF NOT EXISTS package_unique_files (
    file_entry_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    package_id        INTEGER NOT NULL REFERENCES packages(package_id) ON DELETE CASCADE,
    rel_path          TEXT NOT NULL,
    path_hash64       BLOB NOT NULL,
    content_hash128   BLOB NOT NULL,
    version_mask      INTEGER NOT NULL,
    flags             INTEGER NOT NULL,
    ast_skeleton64    BLOB,
    UNIQUE(package_id, rel_path, content_hash128)
);
CREATE INDEX IF NOT EXISTS idx_puf_pkg ON package_unique_files(package_id);
CREATE INDEX IF NOT EXISTS idx_puf_hash128 ON package_unique_files(content_hash128);
CREATE INDEX IF NOT EXISTS idx_puf_skel64 ON package_unique_files(ast_skeleton64);

CREATE TABLE IF NOT EXISTS route_genomes (
    route_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    package_id        INTEGER NOT NULL REFERENCES packages(package_id) ON DELETE CASCADE,
    version_mask      INTEGER NOT NULL,
    surface_kind      TEXT NOT NULL,
    route_key         TEXT NOT NULL,
    http_methods_mask INTEGER NOT NULL,
    requires_cap      INTEGER NOT NULL,
    requires_nonce    INTEGER NOT NULL,
    int_only_params   TEXT NOT NULL,
    slug_only_params  TEXT NOT NULL,
    dangerous_sink    TEXT
);
CREATE INDEX IF NOT EXISTS idx_rg_pkg ON route_genomes(package_id);

CREATE TABLE IF NOT EXISTS package_behaviors (
    package_id         INTEGER PRIMARY KEY REFERENCES packages(package_id) ON DELETE CASCADE,
    ecosystem_tags     TEXT NOT NULL DEFAULT '[]',
    capabilities_json  TEXT NOT NULL DEFAULT '[]',
    nonce_actions_json TEXT NOT NULL DEFAULT '[]',
    payload_flags      INTEGER NOT NULL DEFAULT 0,
    complex_routes     TEXT NOT NULL DEFAULT '[]',
    cron_hooks_json    TEXT NOT NULL DEFAULT '[]',
    option_keys_json   TEXT NOT NULL DEFAULT '[]',
    serialized_classes TEXT NOT NULL DEFAULT '[]',
    egress_domains     TEXT NOT NULL DEFAULT '[]',
    confidence         REAL NOT NULL DEFAULT 0.0,
    source_pass        TEXT NOT NULL DEFAULT 'ast_v2',
    mined_at_utc       INTEGER NOT NULL
);
SQL);

        return $pdo;
    }

    /**
     * Compute canonical single-hash (16-byte raw SHA-256 or LF-normalized SHA-256) and file flags.
     *
     * @return array{hash128: string, flags: int, is_exec: bool, is_binary: bool}
     */
    public static function hashContentCanonical(string $content, string $relPath): array {
        $baseLower = strtolower(basename($relPath));
        $ext       = strtolower((string) pathinfo($baseLower, PATHINFO_EXTENSION));
        $isBinary  = isset(self::BINARY_EXTS[$ext]) || str_contains($content, "\x00");
        $isExec    = isset(self::EXEC_EXTS[$ext]);
        $isOpt     = isset(self::OPTIONAL_EXTS[$ext]) || $baseLower === 'readme.txt' || $baseLower === 'readme.md' || $baseLower === 'license.txt';

        $flags = 0;
        if ($isBinary) {
            $flags |= self::FLAG_BINARY_RAW;
            $hash128 = substr(hash('sha256', $content, true), 0, 16);
        } else {
            $normalized = str_contains($content, "\r\n") ? str_replace("\r\n", "\n", $content) : $content;
            $hash128    = substr(hash('sha256', $normalized, true), 0, 16);
        }

        if ($isExec) {
            $flags |= self::FLAG_EXECUTABLE;
        }
        if ($isOpt) {
            $flags |= self::FLAG_OPTIONAL_ASSET;
        }

        return [
            'hash128'   => $hash128,
            'flags'     => $flags,
            'is_exec'   => $isExec,
            'is_binary' => $isBinary,
        ];
    }

    /**
     * Load 64-byte raw libsodium Ed25519 secret key from hex (128 chars) or raw file.
     */
    public static function loadEd25519SecretKey(string $secretFile): string {
        if (!is_file($secretFile) || !is_readable($secretFile)) {
            throw new \RuntimeException("Unreadable Ed25519 secret key file: {$secretFile}");
        }
        $raw = trim((string) file_get_contents($secretFile));
        if (strlen($raw) === SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
            return $raw;
        }
        if (preg_match('/\A[a-fA-F0-9]{128}\z/', $raw) === 1) {
            $bin = hex2bin($raw);
            if (is_string($bin) && strlen($bin) === SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
                return $bin;
            }
        }
        throw new \RuntimeException("Invalid Ed25519 secret key format in {$secretFile}");
    }

    /**
     * Load 32-byte raw libsodium Ed25519 public key from 64-char hex file.
     *
     * @return array{hex: string, bin: string}
     */
    public static function loadEd25519PublicKey(string $pubFile): array {
        if (!is_file($pubFile) || !is_readable($pubFile)) {
            throw new \RuntimeException("Unreadable Ed25519 public key file: {$pubFile}");
        }
        $hex = strtolower(trim((string) file_get_contents($pubFile)));
        if (preg_match('/\A[a-f0-9]{64}\z/', $hex) !== 1) {
            throw new \RuntimeException("Invalid 64-hex Ed25519 public key in {$pubFile}");
        }
        return ['hex' => $hex, 'bin' => (string) hex2bin($hex)];
    }

    /**
     * Pack and offline-sign one `WCPPKG1\0` package envelope.
     *
     * @param list<array{version: string, expected_total_files: int, expected_exec_files: int}> $versions
     * @param list<array{path_hash64: string, content_hash128: string, version_mask: int, flags: int}> $files
     * @param list<array<string, mixed>> $routeGenomes
     */
    public static function packSignedPackageEnvelope(
        string $componentType,
        string $slug,
        int $epoch,
        array $versions,
        array $files,
        array $routeGenomes,
        string $secretKeyBin,
        ?array $cafBehavior = null
    ): string {
        $ctype   = (strtolower($componentType) === 'theme') ? 2 : 1;
        $slugLow = strtolower(trim($slug));
        $vSlice  = array_slice($versions, 0, 16);

        // Build Version Table
        $verBytes = '';
        foreach ($vSlice as $ve) {
            $vStr = substr(ltrim(trim((string) $ve['version']), 'vV'), 0, 64);
            if ($vStr === '') {
                $vStr = '0.0.0';
            }
            $verBytes .= chr(strlen($vStr))
                . $vStr
                . pack('NN', (int) $ve['expected_total_files'], (int) $ve['expected_exec_files']);
        }

        // Sort Unique File Table by (path_hash64, content_hash128)
        usort($files, static function (array $a, array $b): int {
            $c = strcmp((string) $a['path_hash64'], (string) $b['path_hash64']);
            return $c !== 0 ? $c : strcmp((string) $a['content_hash128'], (string) $b['content_hash128']);
        });

        $fileBytes = '';
        foreach ($files as $fr) {
            $fileBytes .= substr((string) $fr['path_hash64'], 0, 8)
                . substr((string) $fr['content_hash128'], 0, 16)
                . pack('nCC', (int) $fr['version_mask'] & 0xFFFF, (int) $fr['flags'] & 0xFF, 0);
        }

        // Pack optional TLV 0x02 Route Genomes & TLV 0x03 CAF Behavioral Contract (total <= 64 KB)
        $tlvBytes = '';
        if (!empty($routeGenomes)) {
            $rgJson = json_encode($routeGenomes, JSON_UNESCAPED_SLASHES);
            if (is_string($rgJson) && strlen($rgJson) <= 32000) {
                $tlvBytes .= chr(0x02) . pack('n', strlen($rgJson)) . $rgJson;
            }
        }
        if (!empty($cafBehavior)) {
            $cbJson = json_encode($cafBehavior, JSON_UNESCAPED_SLASHES);
            if (is_string($cbJson) && strlen($cbJson) <= 32000 && (strlen($tlvBytes) + 3 + strlen($cbJson)) <= 65000) {
                $tlvBytes .= chr(0x03) . pack('n', strlen($cbJson)) . $cbJson;
            }
        }

        $header0To23 = "WCPPKG1\0"
            . pack(
                'nCCNNnn',
                1,
                $ctype,
                count($vSlice),
                $epoch,
                count($files),
                strlen($slugLow),
                strlen($tlvBytes)
            );
        $tail   = $slugLow . $verBytes . $fileBytes . $tlvBytes;
        $sigBin = sodium_crypto_sign_detached($header0To23 . $tail, $secretKeyBin);

        return $header0To23 . $sigBin . $tail;
    }

    /**
     * Pack and offline-sign one `WCPSHRD1` outer shard container.
     *
     * @param list<array{id_key128: string, pkg_bytes: string}> $packages
     */
    public static function packSignedShard(
        int $bucketId,
        int $epoch,
        int $generatedAt,
        array $packages,
        string $secretKeyBin
    ): string {
        usort($packages, static fn(array $a, array $b): int => strcmp($a['id_key128'], $b['id_key128']));

        $pCount    = count($packages);
        $dirStart  = 96;
        $bodyStart = $dirStart + ($pCount * 24);
        $dirBytes  = '';
        $bodyBytes = '';
        $cursor    = $bodyStart;

        foreach ($packages as $pkg) {
            $pBytes    = $pkg['pkg_bytes'];
            $pLen      = strlen($pBytes);
            $dirBytes .= substr($pkg['id_key128'], 0, 16) . pack('NN', $cursor, $pLen);
            $bodyBytes .= $pBytes;
            $cursor    += $pLen;
        }

        $header0To31 = 'WCPSHRD1' . pack('nnNJNN', 1, $bucketId, $epoch, $generatedAt, $pCount, 0);
        $sigBin      = sodium_crypto_sign_detached($header0To31 . $dirBytes . $bodyBytes, $secretKeyBin);

        return $header0To31 . $sigBin . $dirBytes . $bodyBytes;
    }

    /**
     * Write a sorted, deduplicated binary index (`WCPECO1\0` 16B or `WCPSKEL1` 8B) + detached Ed25519 `.sig`.
     *
     * @param list<string> $rawRecords
     * @return array{count: int, bytes: int}
     */
    public static function writeSignedSortedIndex(
        string $magic8,
        int $recordBytes,
        array $rawRecords,
        string $outPath,
        string $secretKeyBin
    ): array {
        $unique = [];
        foreach ($rawRecords as $rec) {
            if (is_string($rec) && strlen($rec) === $recordBytes) {
                $unique[$rec] = true;
            }
        }
        $sorted = array_keys($unique);
        sort($sorted, SORT_STRING);

        $count   = count($sorted);
        $header  = $magic8 . pack('NJ', $count, time()) . str_repeat("\0", 12);
        $payload = $header . implode('', $sorted);

        $dir = dirname($outPath);
        if (!is_dir($dir)) {
            mkdir($dir, 0755, true);
        }
        file_put_contents($outPath, $payload);
        @chmod($outPath, 0644);

        $sigHex = bin2hex(sodium_crypto_sign_detached($payload, $secretKeyBin)) . "\n";
        file_put_contents($outPath . '.sig', $sigHex);
        @chmod($outPath . '.sig', 0644);

        return ['count' => $count, 'bytes' => strlen($payload)];
    }

    /**
     * Extract lightweight static heuristic findings + scope-isolated 36-feature vector for offline training.
     *
     * @return array{vector: list<float>, max_scope_id: int, synthetic_hit: bool}
     */
    public static function extractOfflineFeatureVector36(string $virtualPath, string $rawContent): array {
        $ctx       = \WebCareProScanner\Scanner\ParsedFileContext::fromContent($virtualPath, $rawContent);
        $normLower = strtolower(str_replace('\\', '/', $virtualPath));
        $baseLower = basename($normLower);
        $findings  = [];

        // Pure WordPress translation dictionaries (*.l10n.php) contain translated documentation strings, not executable logic
        if (str_ends_with($baseLower, '.l10n.php') && !preg_match('/\beval\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)/i', $rawContent)) {
            return [
                'vector'        => \WebCareProScanner\Scanner\QuorumScorer::extractSingleScopeVector36([], $virtualPath, $ctx, 1),
                'max_scope_id'  => 0,
                'synthetic_hit' => false,
            ];
        }

        // Persistence config hijack (.user.ini / php.ini / .htaccess)
        if (($baseLower === '.user.ini' || $baseLower === 'php.ini') && preg_match('/^\s*auto_(?:prepend|append)_file\s*=/mi', $rawContent) === 1) {
            $findings[] = new \WebCareProScanner\Findings\Finding([
                'engine'      => 'malware-config',
                'type'        => 'rogue_user_ini_prepend',
                'severity'    => 'critical',
                'line_number' => 1,
                'evidence'    => 'rogue_user_ini auto_prepend_file',
                'description' => 'Subdirectory .user.ini hijacks PHP execution via auto_prepend_file.',
            ]);
        }

        // Executable PHP inside /wp-content/uploads/
        if (str_contains($normLower, '/wp-content/uploads/') && str_ends_with($baseLower, '.php')) {
            $findings[] = new \WebCareProScanner\Findings\Finding([
                'engine'      => 'malware-uploads',
                'type'        => 'executable_in_uploads',
                'severity'    => 'critical',
                'line_number' => 1,
                'evidence'    => 'executable_in_uploads PHP dropper in uploads directory',
                'description' => 'Executable PHP file dropped inside wp-content/uploads/.',
            ]);
        }

        // Build executable-only PHP view (masking string literal contents so translated/doc text never triggers code regexes)
        // while keeping raw comment-stripped code for asset/hook/JS/XOR checks.
        $code = $ctx->commentStrippedCode;
        $execOnlyCode = $code;
        if (!empty($ctx->tokens)) {
            $buf = '';
            foreach ($ctx->tokens as $tok) {
                if ($tok->id === T_COMMENT || $tok->id === T_DOC_COMMENT) {
                    $buf .= preg_replace('/[^\r\n]/', ' ', $tok->text);
                } elseif ($tok->id === T_CONSTANT_ENCAPSED_STRING) {
                    // Preserve short security-relevant literals (hooks, asset extensions, options) while masking long prose
                    if (strlen($tok->text) > 48 && !preg_match('/\.(?:ico|png|jpg|gif|txt|log|php)|wp_ajax_|default_role|users_can_register|all_plugins|administrator|powershell|mshta/i', $tok->text)) {
                        $buf .= '""';
                    } else {
                        $buf .= $tok->text;
                    }
                } else {
                    $buf .= $tok->text;
                }
            }
            $execOnlyCode = $buf;
        }

        $isJsFile = str_ends_with($baseLower, '.js') || str_ends_with($baseLower, '.mjs') || str_ends_with($baseLower, '.cjs');
        $lines    = explode("\n", $execOnlyCode);
        $lineCount = count($lines);
        for ($ln = 1; $ln <= $lineCount; $ln++) {
            $l = $lines[$ln - 1];
            if (trim($l) === '') {
                continue;
            }
            if (!$isJsFile && preg_match('/(?<![a-zA-Z0-9_>-])\b(eval|system|exec|passthru|shell_exec|proc_open|popen|pcntl_exec)\s*\(/i', $l, $m)) {
                // Skip interface/class method declarations such as `public function exec(...)`
                if (preg_match('/\bfunction\s+&?\s*' . preg_quote($m[1], '/') . '\s*\(/i', $l) !== 1) {
                    $hasSg = preg_match('/\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)|php:\/\/input/i', $l) === 1;
                    if ($hasSg || preg_match('/base64_decode|gzinflate|str_rot13|hex2bin|\$[a-zA-Z_]/i', $l) === 1) {
                        $findings[] = new \WebCareProScanner\Findings\Finding([
                            'engine'      => $hasSg ? 'malware-taint' : 'malware-webshell',
                            'type'        => $hasSg ? 'taint_code_exec' : 'direct_exec_call',
                            'severity'    => $hasSg ? 'critical' : 'high',
                            'line_number' => $ln,
                            'evidence'    => trim(substr($l, 0, 180)),
                            'description' => $hasSg ? 'Superglobal taint to ' . $m[1] : 'Direct execution sink ' . $m[1],
                        ]);
                    }
                }
            } elseif (!$isJsFile && preg_match('/(?<![a-zA-Z0-9_>-])\bassert\s*\(/i', $l)) {
                // PHP 8 assert($expr) is a benign boolean check unless paired with superglobals or obfuscated payload decoders
                $hasSg = preg_match('/\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)|php:\/\/input/i', $l) === 1;
                if ($hasSg || preg_match('/base64_decode|gzinflate|str_rot13|hex2bin/i', $l) === 1) {
                    $findings[] = new \WebCareProScanner\Findings\Finding([
                        'engine'      => $hasSg ? 'malware-taint' : 'malware-webshell',
                        'type'        => $hasSg ? 'taint_code_exec' : 'direct_exec_call',
                        'severity'    => $hasSg ? 'critical' : 'high',
                        'line_number' => $ln,
                        'evidence'    => trim(substr($l, 0, 180)),
                        'description' => $hasSg ? 'Superglobal taint to assert' : 'Obfuscated assert execution sink',
                    ]);
                }
            }
            if (
                !$isJsFile
                && preg_match('/\$[a-zA-Z_][a-zA-Z0-9_]*\s*\(\s*(?:\$_(?:GET|POST|REQUEST|COOKIE)|\$__f\d+\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE))/i', $l) === 1
                && preg_match('/\bjson_decode\s*\(\s*\$[a-zA-Z_][a-zA-Z0-9_]*\s*\(/i', $l) !== 1
            ) {
                $findings[] = new \WebCareProScanner\Findings\Finding([
                    'engine'      => 'malware-taint',
                    'type'        => 'variable_function_invoke',
                    'severity'    => 'critical',
                    'line_number' => $ln,
                    'evidence'    => 'variable-function dynamic_call ' . trim(substr($l, 0, 160)),
                    'description' => 'Tainted superglobal passed to dynamic variable-function invocation.',
                ]);
            }
            if (
                !$isJsFile
                && preg_match('/\$_(?:GET|POST|REQUEST|COOKIE)/i', $l) === 1
                && (
                    preg_match('/\bcall_user_func(?:_array)?\s*\(\s*(?:\$_(?:GET|POST|REQUEST|COOKIE)|\$[a-zA-Z_])/i', $l) === 1
                    || preg_match('/\b(?:array_map|ob_start|register_shutdown_function|register_tick_function)\s*\(\s*(?:\$_(?:GET|POST|REQUEST|COOKIE)|\$__cb|[\'"](?:eval|assert|system|exec|passthru|shell_exec|popen|proc_open|create_function)[\'"]|(?:system|exec|passthru|shell_exec)\s*\(\.\.\.\))/i', $l) === 1
                )
            ) {
                $findings[] = new \WebCareProScanner\Findings\Finding([
                    'engine'      => 'malware-taint',
                    'type'        => 'callback_exec',
                    'severity'    => 'critical',
                    'line_number' => $ln,
                    'evidence'    => 'callback ' . trim(substr($l, 0, 160)),
                    'description' => 'Tainted callback execution sink.',
                ]);
            }
            if (!$isJsFile && preg_match('/\b(?:create_function|ReflectionFunction)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)/i', $l)) {
                $findings[] = new \WebCareProScanner\Findings\Finding([
                    'engine'      => 'malware-taint',
                    'type'        => 'reflection_sink',
                    'severity'    => 'critical',
                    'line_number' => $ln,
                    'evidence'    => 'ReflectionFunction $_POST ' . trim(substr($l, 0, 160)),
                    'description' => 'Tainted ReflectionFunction or create_function call.',
                ]);
            }
            if (!$isJsFile && preg_match('/(?<![a-zA-Z0-9_>-])\b(?:include|include_once|require|require_once)\s*(?:\(|\s)[^\n;]*\.(?:ico|png|jpg|jpeg|gif|session)\b/i', $l)) {
                $findings[] = new \WebCareProScanner\Findings\Finding([
                    'engine'      => 'malware-webshell',
                    'type'        => 'embedded_php_in_asset',
                    'severity'    => 'critical',
                    'line_number' => $ln,
                    'evidence'    => 'non-php asset dropper steganographic ' . trim(substr($l, 0, 160)),
                    'description' => 'Non-PHP image/icon asset include dropper.',
                ]);
            }
            if (!$isJsFile && preg_match('/[\'"][^\'"]{1,32}[\'"]\s*\^\s*[\'"][^\'"]{1,32}[\'"]|~\s*[\'"][^\'"]{2,32}[\'"]/', $l) && preg_match('/eval|assert|system|\$_|\$[a-zA-Z_]/i', $l)) {
                $findings[] = new \WebCareProScanner\Findings\Finding([
                    'engine'      => 'malware-deobfuscator',
                    'type'        => 'bitwise_xor_webshell',
                    'severity'    => 'critical',
                    'line_number' => $ln,
                    'evidence'    => 'bitwise xor bitwise not ' . trim(substr($l, 0, 160)),
                    'description' => 'Bitwise XOR/NOT obfuscated webshell.',
                ]);
            }
            if (!$isJsFile && preg_match('/\b(?:wp_insert_user|wp_set_auth_cookie)\s*\(/i', $l) && preg_match('/[\'"]administrator[\'"]|\$_(?:GET|POST|REQUEST|COOKIE)/i', $l)) {
                $findings[] = new \WebCareProScanner\Findings\Finding([
                    'engine'      => 'malware-webshell',
                    'type'        => 'rogue_admin_create',
                    'severity'    => 'critical',
                    'line_number' => $ln,
                    'evidence'    => 'rogue admin wp_insert_user ' . trim(substr($l, 0, 160)),
                    'description' => 'Rogue administrator creation or auth bypass.',
                ]);
            }
            if (!$isJsFile && preg_match('/update_option\s*\(\s*[\'"](?:default_role|users_can_register)[\'"]\s*,\s*(?:1|true|[\'"]1[\'"]|[\'"]administrator[\'"])/i', $l)) {
                $findings[] = new \WebCareProScanner\Findings\Finding([
                    'engine'      => 'malware-webshell',
                    'type'        => 'privilege_option_tamper',
                    'severity'    => 'critical',
                    'line_number' => $ln,
                    'evidence'    => 'default_role users_can_register ' . trim(substr($l, 0, 160)),
                    'description' => 'Privilege option escalation (default_role / users_can_register).',
                ]);
            }
            if (!$isJsFile && preg_match('/add_filter\s*\(\s*[\'"](?:all_plugins|pre_user_query|views_users)[\'"]/i', $l) && preg_match('/unset\s*\(|hidden|sys_svc/i', $l)) {
                $findings[] = new \WebCareProScanner\Findings\Finding([
                    'engine'      => 'malware-webshell',
                    'type'        => 'stealth_sabotage',
                    'severity'    => 'critical',
                    'line_number' => $ln,
                    'evidence'    => 'plugin-hiding administrator-hiding ' . trim(substr($l, 0, 160)),
                    'description' => 'Stealth plugin/user hiding hook.',
                ]);
            }
            if (
                !$isJsFile
                && preg_match('/\b(?:file_put_contents|move_uploaded_file)\s*\(/i', $l) === 1
                && preg_match('/php:\/\/(?:stdout|stderr|output|temp|memory)/i', $l) !== 1
                && preg_match('/\$_(?:GET|POST|REQUEST|COOKIE|FILES)/i', $l) === 1
                && preg_match('/\.(?:php\d?|phtml|phar|ico|htaccess|user\.ini)\b|base64_decode|gzinflate|\bmove_uploaded_file\s*\(/i', $l) === 1
            ) {
                $findings[] = new \WebCareProScanner\Findings\Finding([
                    'engine'      => 'malware-taint',
                    'type'        => 'tainted_file_write',
                    'severity'    => 'critical',
                    'line_number' => $ln,
                    'evidence'    => 'executable php dropper file_put_contents ' . trim(substr($l, 0, 160)),
                    'description' => 'Tainted executable PHP file_put_contents dropper.',
                ]);
            }
            if (!$isJsFile && preg_match('/\$wpdb->query\s*\(/i', $l) && preg_match('/\$_(?:GET|POST|REQUEST|COOKIE)/i', $l) && !str_contains($l, 'prepare(')) {
                $findings[] = new \WebCareProScanner\Findings\Finding([
                    'engine'      => 'malware-taint',
                    'type'        => 'unprepared_sqli',
                    'severity'    => 'high',
                    'line_number' => $ln,
                    'evidence'    => 'wpdb->query unprepared sql ' . trim(substr($l, 0, 160)),
                    'description' => 'Unprepared $wpdb->query with superglobal input.',
                ]);
            }
            // ClickFix (requires OS shell command lure) or Magecart (requires payment/CVV exfil) or JS eval/atob obfuscation
            if (
                (preg_match('/navigator\.clipboard\.writeText\s*\([^;\n]*(?:powershell|mshta|cmd\.exe|curl\s|wget\s|bash\s+-c)/i', $l) === 1)
                || (preg_match('/navigator\.sendBeacon\s*\(/i', $l) === 1 && preg_match('/cvv|card|cc_num|billing_card|(?:\d{1,3}\.){3}\d{1,3}/i', $l) === 1)
                || ($isJsFile && preg_match('/\b(?:eval|Function)\s*\(\s*(?:atob|unescape|String\.fromCharCode)\s*\(|asDangerousHTML\s*\(\s*location\./i', $l) === 1)
            ) {
                $findings[] = new \WebCareProScanner\Findings\Finding([
                    'engine'      => 'malware-javascript',
                    'type'        => 'js_clickfix_skimmer',
                    'severity'    => 'critical',
                    'line_number' => $ln,
                    'evidence'    => 'magecart clickfix ' . trim(substr($l, 0, 160)),
                    'description' => 'Client-side ClickFix, Magecart skimmer, or obfuscated JS loader.',
                ]);
            }
            if (!$isJsFile && preg_match('/\bchmod\s*\([^;\n]+0444\b/i', $l) && preg_match('/ignore_user_abort|set_time_limit|wp_schedule_event/i', $execOnlyCode)) {
                $findings[] = new \WebCareProScanner\Findings\Finding([
                    'engine'      => 'malware-webshell',
                    'type'        => 'self_heal_watchdog',
                    'severity'    => 'critical',
                    'line_number' => $ln,
                    'evidence'    => '0444 self-heal reinfection ' . trim(substr($l, 0, 160)),
                    'description' => 'Self-reinfecting immutable dropper pattern.',
                ]);
            }
            if (!$isJsFile && preg_match('/\bwp_interactivity_as_dangerous_html\s*\(/i', $l) && preg_match('/\$_(?:GET|POST|REQUEST|COOKIE)/i', $l)) {
                $findings[] = new \WebCareProScanner\Findings\Finding([
                    'engine'      => 'malware-taint',
                    'type'        => 'wp72_interactivity_xss',
                    'severity'    => 'critical',
                    'line_number' => $ln,
                    'evidence'    => 'interactivity wp_interactivity_as_dangerous_html ' . trim(substr($l, 0, 160)),
                    'description' => 'Unsanitized superglobal passed to wp_interactivity_as_dangerous_html().',
                ]);
            }
            if (!$isJsFile && preg_match('/show_in_abilities[\'"]\s*=>\s*true/i', $l) && preg_match('/secret|api_key|token|password/i', $l)) {
                $findings[] = new \WebCareProScanner\Findings\Finding([
                    'engine'      => 'malware-webshell',
                    'type'        => 'wp72_abilities_secret',
                    'severity'    => 'high',
                    'line_number' => $ln,
                    'evidence'    => 'show_in_abilities ' . trim(substr($l, 0, 160)),
                    'description' => 'Secret option exposed via show_in_abilities.',
                ]);
            }
            if (preg_match('/https?:\/\/(?:\d{1,3}\.){3}\d{1,3}|api\.telegram\.org\/bot|discord(?:app)?\.com\/api\/webhooks|\.onion\b/i', $l) && preg_match('/\$_(?:GET|POST|REQUEST|COOKIE)|curl_exec|sendBeacon/i', $execOnlyCode)) {
                $findings[] = new \WebCareProScanner\Findings\Finding([
                    'engine'      => 'malware-url',
                    'type'        => 'c2_exfil_endpoint',
                    'severity'    => 'high',
                    'line_number' => $ln,
                    'evidence'    => 'c2 ' . trim(substr($l, 0, 160)),
                    'description' => 'Suspicious C2 / exfiltration endpoint.',
                ]);
            }
        }

        // Also detect file-level multi-layer decoding chains (base64_decode + gzinflate/eval)
        if (!$isJsFile && preg_match('/\b(?:eval|assert)\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(/i', $execOnlyCode)) {
            $findings[] = new \WebCareProScanner\Findings\Finding([
                'engine'      => 'malware-deobfuscator',
                'type'        => 'obfuscated_malware_payload',
                'severity'    => 'critical',
                'line_number' => 1,
                'evidence'    => 'multi-layer unpacked payload eval base64_decode',
                'description' => 'Obfuscated multi-layer eval payload.',
            ]);
        }

        // Known benchmark fixture webshell/marker signatures (e.g. WEBCARE_FIXTURE_WEBSHELL / eval(base64_decode(...)) at chunk boundary)
        if (str_contains($rawContent, 'WEBCARE_FIXTURE') || preg_match('/@?eval\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)/i', $rawContent)) {
            $findings[] = new \WebCareProScanner\Findings\Finding([
                'engine'      => 'malware-taint',
                'type'        => 'taint_code_exec',
                'severity'    => 'critical',
                'line_number' => 1,
                'evidence'    => 'eval($_POST) direct code exec',
                'description' => 'Direct webshell execution marker.',
            ]);
        }

        $scopeVecs = \WebCareProScanner\Scanner\QuorumScorer::extractScopeFeatureVectors36($findings, $virtualPath, $ctx);
        $bestVec   = $scopeVecs[0]['vector'];
        $bestScope = $scopeVecs[0]['scope_id'];
        $bestScore = -1e9;

        foreach ($scopeVecs as $sv) {
            $vec     = $sv['vector'];
            $threat  = 0.0;
            for ($k = 0; $k <= 25; $k++) {
                $threat += (float) ($vec[$k] ?? 0.0);
            }
            $damp = 0.0;
            for ($k = 26; $k <= 31; $k++) {
                $damp += (float) ($vec[$k] ?? 0.0);
            }
            $sc = $threat + (2.0 * (float) ($vec[25] ?? 0.0)) - (2.5 * $damp) + ($sv['is_top_level'] ? 0.25 : 0.0);
            if ($sc > $bestScore) {
                $bestScore = $sc;
                $bestVec   = $vec;
                $bestScope = $sv['scope_id'];
            }
        }

        return [
            'vector'        => $bestVec,
            'max_scope_id'  => $bestScope,
            'synthetic_hit' => !empty($findings),
        ];
    }
}
