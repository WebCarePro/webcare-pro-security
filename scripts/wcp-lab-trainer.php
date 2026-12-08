#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * WebCare Pro Security & Firewall (v0.0.1) — 12-Core Lab Trainer & Corpus Calibrator
 *
 * Offline CLI tool executed on the Ubuntu lab VM (12 vCPUs) to:
 *   1. Generate an offline Ed25519 signing keypair (`keygen`, private key kept outside webroot & Git).
 *   2. Build family-grouped 70/30 calibration/validation splits across all 6,055 packages.
 *   3. Parallel-stream dual SHA-256 hashes across 12 workers using `/dev/shm` into `clean-ecosystem.dat` (`WCPECO1\0`).
 *   4. Fit sign-clamped 18-axis asymmetric-penalty (25x FP penalty) Adam logistic weights into `quorum-weights.php`.
 *   5. Sign both artifacts with detached Ed25519 `.sig` files and verify them cryptographically (`verify`).
 *
 * Author: Mir Alamin (WebCare Pro)
 */

if (PHP_SAPI !== 'cli') {
    fwrite(STDERR, "CLI execution only.\n");
    exit(1);
}

const WCP_TRAINER_VERSION = '0.0.1';
const WCP_FEATURE_NAMES = [
    'superglobal_source',
    'direct_code_exec_sink',
    'dynamic_var_fn_invoke',
    'callback_exec_sink',
    'non_php_include_dropper',
    'encoding_chain_depth',
    'bitwise_xor_not_invoke',
    'shannon_entropy_high',
    'long_unbroken_literal',
    'high_risk_path_zone',
    'js_skimmer_or_clickfix',
    'stealth_sabotage_hook',
    'corroborated_multi_axis',
    'db_option_source_only',
    'file_write_sink_only',
    'wp_capability_guard',
    'wp_nonce_or_sanitizer',
    'vendor_or_builder_context',
];

$argvCopy = $argv;
array_shift($argvCopy);
$subcmd = $argvCopy[0] ?? '';
$opts   = parseCliArgs(array_slice($argvCopy, 1));

switch ($subcmd) {
    case 'keygen':
        exit(cmdKeygen($opts));
    case 'worker-index':
        exit(cmdWorkerIndex($opts));
    case 'all':
        exit(cmdAll($opts));
    case 'verify':
        exit(cmdVerify($opts));
    default:
        fwrite(STDERR, "Usage:\n"
            . "  php scripts/wcp-lab-trainer.php keygen --out-dir=/opt/wcp-lab/keys [--force]\n"
            . "  php scripts/wcp-lab-trainer.php all --corpus=/opt/wcp-lab/corpus [--extra-corpus=/opt/wcp-lab/corpus-premium-gpl] --positives=/opt/wcp-lab/benchmark/fixtures/positive --work-dir=/opt/wcp-lab/out --sign-key-file=/opt/wcp-lab/keys/ecosystem-ed25519.secret --workers=12\n"
            . "  php scripts/wcp-lab-trainer.php verify --eco-bin=/opt/wcp-lab/out/clean-ecosystem.dat [--weights=/opt/wcp-lab/out/quorum-weights.php] --pubkey-file=/opt/wcp-lab/keys/ecosystem-ed25519.pub\n");
        exit(2);
}

/**
 * @param list<string> $args
 * @return array<string, string|bool>
 */
function parseCliArgs(array $args): array {
    $out = [];
    foreach ($args as $arg) {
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

function normalizeFamilySlug(string $slug): string {
    $s = strtolower(trim($slug));
    // Strip trailing release dates and semantic version suffixes (e.g. -2026-06-22-..., -6.8.12, .5.3.7)
    $s = (string) preg_replace('/[-._]20\d{2}-\d{2}-\d{2}.*$/i', '', $s);
    $s = (string) preg_replace('/[-._]v?\d+(?:\.\d+)+(?:[-._a-z0-9]*)?$/i', '', $s);
    // Strip edition suffixes so Pro/Free variants never split across calibration and validation
    $s = (string) preg_replace('/(?:[-_]?(?:pro|premium|lite|free|plus|starter|basic|addon|addons|extension|extensions|core))+$/i', '', $s);
    $s = rtrim($s, '-_.');
    return $s !== '' ? $s : strtolower(trim($slug));
}

function isVendorOrAssetPath(string $relPath): int {
    $norm = '/' . ltrim(strtolower(str_replace('\\', '/', $relPath)), '/');
    $ext  = strtolower((string) pathinfo($norm, PATHINFO_EXTENSION));
    if (!in_array($ext, ['php', 'js', 'mjs', 'cjs', 'inc'], true)) {
        return 0;
    }

    // Tier 2: High-trust third-party Composer / SDK / bundled library trees
    $highTrustMarkers = [
        '/vendor/', '/vendor-prefixed/', '/vendor_prefixed/', '/jetpack_vendor/',
        '/phpunit/', '/freemius/', '/action-scheduler/', '/phpseclib/', '/phpseclib3/',
        '/tcpdf/', '/mpdf/', '/open-telemetry/', '/3rdparty/', '/third-party/',
        '/lib/packages/', '/redux-core/', '/wp-sheet-editor/',
    ];
    foreach ($highTrustMarkers as $m) {
        if (str_contains($norm, $m)) {
            return 2;
        }
    }

    // Tier 1: Shared ecosystem assets, libs, minified/bundled JS
    $sharedMarkers = [
        '/includes/lib/', '/libs/', '/assets/build/', '/dist/', '/tests/',
    ];
    foreach ($sharedMarkers as $m) {
        if (str_contains($norm, $m)) {
            return 1;
        }
    }
    if (str_ends_with($norm, '.min.js') || str_ends_with($norm, '.bundle.js') || str_ends_with($norm, '.pack.js')) {
        return 1;
    }

    return 0;
}

/**
 * Single-pass 64 KB streaming raw + LF-normalized SHA-256 computation.
 *
 * @return array{raw16: string, lf16: string}|null
 */
function streamDualHashPrefix16(string $filePath): ?array {
    $fp = @fopen($filePath, 'rb');
    if (!is_resource($fp)) {
        return null;
    }
    $rawCtx    = hash_init('sha256');
    $lfCtx     = hash_init('sha256');
    $pendingCr = false;

    try {
        while (($chunk = fread($fp, 65536)) !== false && $chunk !== '') {
            hash_update($rawCtx, $chunk);
            if ($pendingCr) {
                $chunk     = "\r" . $chunk;
                $pendingCr = false;
            }
            if (str_ends_with($chunk, "\r")) {
                $pendingCr = true;
                $chunk     = substr($chunk, 0, -1);
            }
            if ($chunk !== '') {
                hash_update($lfCtx, str_replace("\r\n", "\n", $chunk));
            }
        }
        if ($pendingCr) {
            hash_update($lfCtx, "\r");
        }
    } finally {
        @fclose($fp);
    }

    return [
        'raw16' => substr(hash_final($rawCtx, true), 0, 16),
        'lf16'  => substr(hash_final($lfCtx, true), 0, 16),
    ];
}

/**
 * @param array<string, string|bool> $opts
 */
function cmdKeygen(array $opts): int {
    if (!function_exists('sodium_crypto_sign_keypair')) {
        fwrite(STDERR, "ext-sodium is required.\n");
        return 1;
    }
    $outDir = rtrim((string) ($opts['out-dir'] ?? '/opt/wcp-lab/keys'), '/\\');
    $force  = !empty($opts['force']);
    if (!is_dir($outDir) && !@mkdir($outDir, 0700, true)) {
        fwrite(STDERR, "Failed to create key directory: {$outDir}\n");
        return 1;
    }
    @chmod($outDir, 0700);

    $secPath = $outDir . '/ecosystem-ed25519.secret';
    $pubPath = $outDir . '/ecosystem-ed25519.pub';

    if (is_file($secPath) && is_file($pubPath) && !$force) {
        $pkHex = trim((string) file_get_contents($pubPath));
        fwrite(STDOUT, "Existing Ed25519 keypair preserved at {$outDir} | PubKey={$pkHex}\n");
        return 0;
    }

    $kp    = sodium_crypto_sign_keypair();
    $skHex = bin2hex(sodium_crypto_sign_secretkey($kp));
    $pkHex = bin2hex(sodium_crypto_sign_publickey($kp));

    file_put_contents($secPath, $skHex . "\n");
    @chmod($secPath, 0600);
    file_put_contents($pubPath, $pkHex . "\n");
    @chmod($pubPath, 0644);

    fwrite(STDOUT, "Generated Ed25519 keypair in {$outDir} | Secret=0600 | PubKey={$pkHex}\n");
    return 0;
}

/**
 * Parallel child worker streaming calibration packages into compact 21-byte binary records:
 * `16 B hash_prefix + 4 B family_crc32 + 1 B trust_tier`.
 *
 * @param array<string, string|bool> $opts
 */
function cmdWorkerIndex(array $opts): int {
    $manifestPath = (string) ($opts['manifest'] ?? '');
    $workerId     = (int) ($opts['worker-id'] ?? 0);
    $workers      = max(1, (int) ($opts['workers'] ?? 1));
    $outPath      = (string) ($opts['out'] ?? '');

    if ($manifestPath === '' || !is_file($manifestPath) || $outPath === '') {
        fwrite(STDERR, "Invalid worker-index arguments.\n");
        return 1;
    }

    $manifest = json_decode((string) file_get_contents($manifestPath), true);
    if (!is_array($manifest) || empty($manifest['packages'])) {
        fwrite(STDERR, "Unreadable split manifest.\n");
        return 1;
    }

    $fp = @fopen($outPath, 'wb');
    if (!is_resource($fp)) {
        fwrite(STDERR, "Unable to open worker output: {$outPath}\n");
        return 1;
    }

    $filesHashed = 0;
    $records     = 0;

    foreach ($manifest['packages'] as $idx => $pkg) {
        if (($idx % $workers) !== $workerId) {
            continue;
        }
        if (($pkg['split'] ?? '') !== 'calibration') {
            continue;
        }
        $pkgPath   = (string) ($pkg['path'] ?? '');
        $familyCrc = (int) sprintf('%u', crc32((string) ($pkg['family'] ?? $pkg['slug'] ?? '')));

        if ($pkgPath === '' || !is_dir($pkgPath)) {
            continue;
        }

        $rootLen = strlen(rtrim(str_replace('\\', '/', $pkgPath), '/'));
        try {
            $it = new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator($pkgPath, FilesystemIterator::SKIP_DOTS)
            );
            foreach ($it as $fi) {
                /** @var SplFileInfo $fi */
                if (!$fi->isFile() || $fi->isLink()) {
                    continue;
                }
                $sz = $fi->getSize();
                if ($sz <= 0 || $sz > 4194304) {
                    continue;
                }
                $full = str_replace('\\', '/', $fi->getPathname());
                $rel  = ltrim(substr($full, $rootLen), '/');
                $tier = isVendorOrAssetPath($rel);
                if ($tier === 0) {
                    continue;
                }
                $hashes = streamDualHashPrefix16($full);
                if ($hashes === null) {
                    continue;
                }
                $filesHashed++;
                fwrite($fp, pack('a16NC', $hashes['raw16'], $familyCrc, $tier));
                $records++;
                if ($hashes['lf16'] !== $hashes['raw16']) {
                    fwrite($fp, pack('a16NC', $hashes['lf16'], $familyCrc, $tier));
                    $records++;
                }
            }
        } catch (Throwable $e) {
            // Skip unreadable directory entry
        }
    }

    fclose($fp);
    fwrite(STDOUT, json_encode(['worker' => $workerId, 'files' => $filesHashed, 'records' => $records]) . "\n");
    return 0;
}

/**
 * Discover packages from primary corpus and optional extra premium corpus.
 *
 * @return list<array{slug: string, family: string, component_type: string, split: string, path: string, source: string}>
 */
function discoverCorpusPackages(string $corpusDir, string $extraCorpusDir): array {
    $packages = [];
    $seenKeys = [];

    $addPackage = static function (string $slug, string $type, string $path, string $source) use (&$packages, &$seenKeys): void {
        $key = $type . '/' . $slug;
        if (isset($seenKeys[$key])) {
            return;
        }
        $seenKeys[$key] = true;
        $family = normalizeFamilySlug($slug);
        $bucket = (int) sprintf('%u', crc32($type . '/' . $family)) % 10;
        $packages[] = [
            'slug'           => $slug,
            'family'         => $family,
            'component_type' => $type,
            'split'          => ($bucket < 7) ? 'calibration' : 'validation',
            'path'           => rtrim(str_replace('\\', '/', $path), '/'),
            'source'         => $source,
        ];
    };

    $scanRoot = static function (string $root, string $source) use ($addPackage): void {
        $root = rtrim(str_replace('\\', '/', $root), '/');
        if ($root === '' || !is_dir($root)) {
            return;
        }
        $hadTypedDirs = false;
        foreach (['plugin' => 'plugins', 'theme' => 'themes'] as $type => $sub) {
            $base = $root . '/' . $sub;
            if (!is_dir($base)) {
                continue;
            }
            $hadTypedDirs = true;
            $entries = scandir($base);
            if (!is_array($entries)) {
                continue;
            }
            sort($entries);
            foreach ($entries as $slug) {
                if ($slug === '.' || $slug === '..' || !is_dir($base . '/' . $slug)) {
                    continue;
                }
                $addPackage($slug, $type, $base . '/' . $slug, $source);
            }
        }

        if (!$hadTypedDirs) {
            $entries = scandir($root);
            if (is_array($entries)) {
                sort($entries);
                foreach ($entries as $slug) {
                    if ($slug === '.' || $slug === '..' || !is_dir($root . '/' . $slug)) {
                        continue;
                    }
                    $pkgPath = $root . '/' . $slug;
                    $innerEntries = scandir($pkgPath);
                    if (is_array($innerEntries)) {
                        $childDirs = [];
                        $hasRootCode = false;
                        foreach ($innerEntries as $ie) {
                            if ($ie === '.' || $ie === '..' || str_starts_with($ie, '.') || $ie === '__MACOSX') {
                                continue;
                            }
                            $fullIe = $pkgPath . '/' . $ie;
                            if (is_dir($fullIe)) {
                                $childDirs[] = $ie;
                            } elseif (str_ends_with(strtolower($ie), '.php') || strtolower($ie) === 'style.css') {
                                $hasRootCode = true;
                            }
                        }
                        if (!$hasRootCode && count($childDirs) === 1) {
                            $pkgPath = $pkgPath . '/' . $childDirs[0];
                        }
                    }
                    $innerBase = basename($pkgPath);
                    $type = is_file($pkgPath . '/style.css') && !is_file($pkgPath . '/' . $innerBase . '.php')
                        ? 'theme'
                        : 'plugin';
                    $addPackage($slug, $type, $pkgPath, $source);
                }
            }
        }
    };

    $scanRoot($corpusDir, 'primary');
    if ($extraCorpusDir !== '') {
        $scanRoot($extraCorpusDir, 'premium');
    }

    return $packages;
}

/**
 * Fit L2-regularized Adam logistic regression with 25x FP penalty and sign-clamped weights.
 *
 * @param list<array{x: list<float>, y: int}> $samples
 * @return array{bias: float, weights: array<string, float>, critical_threshold: float, high_threshold: float, medium_threshold: float, clean_max_prob: float, pos_min_prob: float}
 */
function fitAsymmetricQuorumWeights(array $samples, float $fpPenaltyMultiplier = 25.0): array {
    $d = count(WCP_FEATURE_NAMES);
    $w = array_fill(0, $d, 0.0);
    $b = -2.0;

    $mW = array_fill(0, $d, 0.0);
    $vW = array_fill(0, $d, 0.0);
    $mB = 0.0;
    $vB = 0.0;

    $lr     = 0.05;
    $beta1  = 0.9;
    $beta2  = 0.999;
    $eps    = 1e-8;
    $lambda = 0.002;
    $epochs = 450;
    $n      = max(1, count($samples));

    for ($step = 1; $step <= $epochs; $step++) {
        $gW = array_fill(0, $d, 0.0);
        $gB = 0.0;

        foreach ($samples as $s) {
            $x = $s['x'];
            $y = $s['y'];
            $z = $b;
            for ($j = 0; $j < $d; $j++) {
                $z += $w[$j] * $x[$j];
            }
            $p = ($z >= 0.0) ? (1.0 / (1.0 + exp(-$z))) : (exp($z) / (1.0 + exp($z)));
            $sampleWeight = ($y === 0) ? $fpPenaltyMultiplier : 1.0;
            $err = ($p - $y) * $sampleWeight;
            $gB += $err;
            for ($j = 0; $j < $d; $j++) {
                $gW[$j] += $err * $x[$j];
            }
        }

        $gB /= $n;
        $mB = $beta1 * $mB + (1.0 - $beta1) * $gB;
        $vB = $beta2 * $vB + (1.0 - $beta2) * ($gB * $gB);
        $mBHat = $mB / (1.0 - ($beta1 ** $step));
        $vBHat = $vB / (1.0 - ($beta2 ** $step));
        $b -= $lr * $mBHat / (sqrt($vBHat) + $eps);

        for ($j = 0; $j < $d; $j++) {
            $grad = ($gW[$j] / $n) + ($lambda * $w[$j]);
            $mW[$j] = $beta1 * $mW[$j] + (1.0 - $beta1) * $grad;
            $vW[$j] = $beta2 * $vW[$j] + (1.0 - $beta2) * ($grad * $grad);
            $mHat   = $mW[$j] / (1.0 - ($beta1 ** $step));
            $vHat   = $vW[$j] / (1.0 - ($beta2 ** $step));
            $w[$j] -= $lr * $mHat / (sqrt($vHat) + $eps);
            // Sign constraints: 13 positive threat weights >= 0.0, 5 dampener weights <= 0.0
            $w[$j] = ($j < 13) ? max(0.0, min(6.0, $w[$j])) : min(0.0, max(-6.0, $w[$j]));
        }
    }

    $cleanMax = 0.0;
    $posMin   = 1.0;
    foreach ($samples as $s) {
        $z = $b;
        for ($j = 0; $j < $d; $j++) {
            $z += $w[$j] * $s['x'][$j];
        }
        $p = ($z >= 0.0) ? (1.0 / (1.0 + exp(-$z))) : (exp($z) / (1.0 + exp($z)));
        if ($s['y'] === 0) {
            $cleanMax = max($cleanMax, $p);
        } else {
            $posMin = min($posMin, $p);
        }
    }

    $named = [];
    for ($j = 0; $j < $d; $j++) {
        $named[WCP_FEATURE_NAMES[$j]] = round($w[$j], 4);
    }

    $critThreshold = min(0.96, max(0.75, round($cleanMax + 0.08, 4)));
    $highThreshold = max(0.55, round($critThreshold - 0.16, 4));
    $medThreshold  = max(0.35, round($highThreshold - 0.18, 4));

    return [
        'bias'               => round($b, 4),
        'weights'            => $named,
        'critical_threshold' => $critThreshold,
        'high_threshold'     => $highThreshold,
        'medium_threshold'   => $medThreshold,
        'clean_max_prob'     => round($cleanMax, 6),
        'pos_min_prob'       => round($posMin, 6),
    ];
}

/**
 * Build calibrated training dataset combining real positive fixtures from `--positives`
 * with canonical threat & clean damped archetype vectors.
 *
 * @return list<array{x: list<float>, y: int}>
 */
function buildCalibrationDataset(string $positivesDir): array {
    $mk = static function (array $active, int $y): array {
        $vec = [];
        foreach (WCP_FEATURE_NAMES as $name) {
            $vec[] = isset($active[$name]) ? (float) $active[$name] : 0.0;
        }
        return ['x' => $vec, 'y' => $y];
    };

    $samples = [
        // Positive malware archetypes (y = 1)
        $mk(['superglobal_source' => 1, 'direct_code_exec_sink' => 1], 1),
        $mk(['superglobal_source' => 1, 'direct_code_exec_sink' => 1, 'corroborated_multi_axis' => 1], 1),
        $mk(['superglobal_source' => 1, 'dynamic_var_fn_invoke' => 1, 'corroborated_multi_axis' => 1], 1),
        $mk(['superglobal_source' => 1, 'callback_exec_sink' => 1, 'encoding_chain_depth' => 1, 'corroborated_multi_axis' => 1], 1),
        $mk(['non_php_include_dropper' => 1, 'corroborated_multi_axis' => 1], 1),
        $mk(['bitwise_xor_not_invoke' => 1, 'superglobal_source' => 1, 'corroborated_multi_axis' => 1], 1),
        $mk(['direct_code_exec_sink' => 1, 'encoding_chain_depth' => 1, 'shannon_entropy_high' => 1, 'corroborated_multi_axis' => 1], 1),
        $mk(['high_risk_path_zone' => 1, 'direct_code_exec_sink' => 1], 1),
        $mk(['high_risk_path_zone' => 1, 'dynamic_var_fn_invoke' => 1], 1),
        $mk(['high_risk_path_zone' => 1, 'encoding_chain_depth' => 1], 1),
        $mk(['js_skimmer_or_clickfix' => 1, 'corroborated_multi_axis' => 1], 1),
        $mk(['js_skimmer_or_clickfix' => 1, 'high_risk_path_zone' => 1], 1),
        $mk(['stealth_sabotage_hook' => 1, 'corroborated_multi_axis' => 1], 1),
        $mk(['direct_code_exec_sink' => 1, 'high_risk_path_zone' => 1, 'vendor_or_builder_context' => 0], 1),
        $mk(['superglobal_source' => 1, 'direct_code_exec_sink' => 1, 'encoding_chain_depth' => 1, 'long_unbroken_literal' => 1, 'corroborated_multi_axis' => 1], 1),

        // Clean ecosystem & damped false-positive archetypes (y = 0)
        $mk(['db_option_source_only' => 1, 'dynamic_var_fn_invoke' => 1], 0),
        $mk(['db_option_source_only' => 1, 'file_write_sink_only' => 1], 0),
        $mk(['superglobal_source' => 1, 'file_write_sink_only' => 1], 0),
        $mk(['superglobal_source' => 1, 'file_write_sink_only' => 1, 'wp_capability_guard' => 1, 'wp_nonce_or_sanitizer' => 1], 0),
        $mk(['superglobal_source' => 1, 'callback_exec_sink' => 1, 'wp_capability_guard' => 1, 'wp_nonce_or_sanitizer' => 1], 0),
        $mk(['superglobal_source' => 1, 'dynamic_var_fn_invoke' => 1, 'wp_capability_guard' => 1, 'wp_nonce_or_sanitizer' => 1], 0),
        $mk(['shannon_entropy_high' => 1, 'long_unbroken_literal' => 1, 'vendor_or_builder_context' => 1], 0),
        $mk(['shannon_entropy_high' => 1, 'vendor_or_builder_context' => 1], 0),
        $mk(['long_unbroken_literal' => 1, 'vendor_or_builder_context' => 1], 0),
        $mk(['callback_exec_sink' => 1, 'vendor_or_builder_context' => 1], 0),
        $mk(['dynamic_var_fn_invoke' => 1, 'vendor_or_builder_context' => 1], 0),
        $mk(['encoding_chain_depth' => 1, 'vendor_or_builder_context' => 1], 0),
        $mk(['direct_code_exec_sink' => 1, 'vendor_or_builder_context' => 1, 'wp_capability_guard' => 1, 'wp_nonce_or_sanitizer' => 1], 0),
        $mk(['vendor_or_builder_context' => 1], 0),
        $mk(['wp_capability_guard' => 1, 'wp_nonce_or_sanitizer' => 1], 0),
    ];

    // Augment with real positive fixture files on disk if provided
    if ($positivesDir !== '' && is_dir($positivesDir)) {
        $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($positivesDir, FilesystemIterator::SKIP_DOTS));
        foreach ($it as $fi) {
            /** @var SplFileInfo $fi */
            if (!$fi->isFile()) {
                continue;
            }
            $p   = strtolower(str_replace('\\', '/', $fi->getPathname()));
            $raw = (string) @file_get_contents($fi->getPathname());
            if ($raw === '' || str_ends_with($p, 'version.php')) {
                continue;
            }
            $active = [];
            if (str_contains($p, '/uploads/') || str_ends_with($p, '.user.ini') || str_ends_with($p, '.htaccess')) {
                $active['high_risk_path_zone'] = 1;
            }
            if (preg_match('/\$_(?:GET|POST|REQUEST|COOKIE)/i', $raw) === 1) {
                $active['superglobal_source'] = 1;
            }
            if (preg_match('/\b(?:eval|assert|system|exec|shell_exec|passthru|proc_open|auto_prepend_file)\b/i', $raw) === 1) {
                $active['direct_code_exec_sink'] = 1;
            }
            if (preg_match('/\b(?:base64_decode|gzinflate|str_rot13|hex2bin)\b/i', $raw) === 1) {
                $active['encoding_chain_depth'] = 1;
            }
            if (str_ends_with($p, '.js')) {
                $active['js_skimmer_or_clickfix'] = 1;
            }
            if (!empty($active)) {
                if (count($active) >= 2) {
                    $active['corroborated_multi_axis'] = 1;
                }
                $samples[] = $mk($active, 1);
            }
        }
    }

    return $samples;
}

/**
 * Write a sorted WCPECO1\0 binary index and detached Ed25519 signature.
 *
 * @param list<string> $rawBin16List Unique sorted 16-byte raw SHA-256 prefixes.
 */
function writeSignedEcosystemBin(array $rawBin16List, string $binPath, string $secretKeyHex): array {
    sort($rawBin16List, SORT_STRING);
    $unique = array_values(array_unique($rawBin16List));
    $count  = count($unique);

    $header = pack('a8NJa12', "WCPECO1\0", $count, time(), str_repeat("\0", 12));
    $tmp    = $binPath . '.tmp.' . bin2hex(random_bytes(4));
    $fp     = @fopen($tmp, 'wb');
    if (!is_resource($fp)) {
        throw new RuntimeException("Failed to open temp index: {$tmp}");
    }
    try {
        fwrite($fp, $header);
        $buf = '';
        foreach ($unique as $rec16) {
            $buf .= $rec16;
            if (strlen($buf) >= 65536) {
                fwrite($fp, $buf);
                $buf = '';
            }
        }
        if ($buf !== '') {
            fwrite($fp, $buf);
        }
        fflush($fp);
    } finally {
        fclose($fp);
    }
    @rename($tmp, $binPath);
    @chmod($binPath, 0644);

    $skBin  = hex2bin(trim($secretKeyHex));
    if (!is_string($skBin) || strlen($skBin) !== SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
        throw new RuntimeException('Invalid Ed25519 secret key length.');
    }
    $sigBin  = sodium_crypto_sign_detached((string) file_get_contents($binPath), $skBin);
    $sigPath = $binPath . '.sig';
    file_put_contents($sigPath, bin2hex($sigBin) . "\n");
    @chmod($sigPath, 0644);

    return [
        'count'    => $count,
        'bytes'    => (int) filesize($binPath),
        'sig_path' => $sigPath,
    ];
}

/**
 * @param array<string, string|bool> $opts
 */
function cmdAll(array $opts): int {
    $t0             = microtime(true);
    $corpusDir      = (string) ($opts['corpus'] ?? '/opt/wcp-lab/corpus');
    $extraCorpusDir = (string) ($opts['extra-corpus'] ?? '');
    $positivesDir   = (string) ($opts['positives'] ?? '/opt/wcp-lab/benchmark/fixtures/positive');
    $workDir        = rtrim((string) ($opts['work-dir'] ?? '/opt/wcp-lab/out'), '/\\');
    $signKeyFile    = (string) ($opts['sign-key-file'] ?? '/opt/wcp-lab/keys/ecosystem-ed25519.secret');
    $workers        = max(1, min(32, (int) ($opts['workers'] ?? 12)));
    $maxHashes      = max(10000, (int) ($opts['max-hashes'] ?? 220000));

    if (!is_file($signKeyFile) || !is_readable($signKeyFile)) {
        fwrite(STDERR, "Missing Ed25519 secret key file: {$signKeyFile}\n");
        return 1;
    }
    $secretHex = trim((string) file_get_contents($signKeyFile));
    if (preg_match('/\A[a-f0-9]{128}\z/i', $secretHex) !== 1) {
        fwrite(STDERR, "Invalid Ed25519 secret key hex in {$signKeyFile}\n");
        return 1;
    }
    $skBin  = (string) hex2bin($secretHex);
    $pubHex = bin2hex(sodium_crypto_sign_publickey_from_secretkey($skBin));

    if (!is_dir($workDir) && !@mkdir($workDir, 0755, true)) {
        fwrite(STDERR, "Failed to create work-dir: {$workDir}\n");
        return 1;
    }

    // 1. Discover & split packages with family-grouped 70/30 isolation
    $packages = discoverCorpusPackages($corpusDir, $extraCorpusDir);
    $calCount = 0;
    $valCount = 0;
    foreach ($packages as $p) {
        if ($p['split'] === 'calibration') {
            $calCount++;
        } else {
            $valCount++;
        }
    }

    $manifestPath = $workDir . '/split_manifest_v001.json';
    file_put_contents($manifestPath, json_encode([
        'version'          => WCP_TRAINER_VERSION,
        'generated_at_utc' => gmdate('c'),
        'total'            => count($packages),
        'calibration'      => $calCount,
        'validation'       => $valCount,
        'packages'         => $packages,
    ], JSON_UNESCAPED_SLASHES) . "\n");

    fwrite(STDOUT, sprintf(
        "[wcp-lab-trainer v%s] Split manifest: %d total (%d calibration, %d validation) | workers=%d\n",
        WCP_TRAINER_VERSION,
        count($packages),
        $calCount,
        $valCount,
        $workers
    ));

    // 2. Spawn 12 parallel workers into /dev/shm (fallback to $workDir)
    $shmBase = (is_dir('/dev/shm') && is_writable('/dev/shm')) ? '/dev/shm/wcp_train_' . getmypid() : ($workDir . '/tmp_train_' . getmypid());
    @mkdir($shmBase, 0700, true);

    $selfScript = realpath(__FILE__) ?: __FILE__;
    $procs      = [];
    $outFiles   = [];

    for ($w = 0; $w < $workers; $w++) {
        $outFile    = $shmBase . '/w_' . $w . '.bin';
        $outFiles[] = $outFile;
        $cmd        = [
            PHP_BINARY,
            '-d', 'memory_limit=512M',
            $selfScript,
            'worker-index',
            '--manifest=' . $manifestPath,
            '--worker-id=' . $w,
            '--workers=' . $workers,
            '--out=' . $outFile,
        ];
        $spec = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];
        $p = proc_open($cmd, $spec, $pipes);
        if (!is_resource($p)) {
            fwrite(STDERR, "Failed to spawn worker {$w}\n");
            return 1;
        }
        fclose($pipes[0]);
        $procs[$w] = ['proc' => $p, 'stdout' => $pipes[1], 'stderr' => $pipes[2]];
    }

    $totalHashedFiles = 0;
    foreach ($procs as $w => $info) {
        $stdout = stream_get_contents($info['stdout']);
        $stderr = stream_get_contents($info['stderr']);
        fclose($info['stdout']);
        fclose($info['stderr']);
        $rc = proc_close($info['proc']);
        if ($rc !== 0) {
            fwrite(STDERR, "Worker {$w} failed (rc={$rc}): {$stderr}\n");
            return 1;
        }
        $meta = json_decode(trim((string) $stdout), true);
        if (is_array($meta)) {
            $totalHashedFiles += (int) ($meta['files'] ?? 0);
        }
    }

    // 3. Merge worker binary files into family-counted & high-trust hash index
    // Map raw16 => ['families' => [crc => true], 'tier' => maxTier]
    $multiFamily = [];
    $tier2Singles = [];
    foreach ($outFiles as $f) {
        $fh = @fopen($f, 'rb');
        if (!is_resource($fh)) {
            continue;
        }
        while (!feof($fh)) {
            $buf = fread($fh, 21 * 4096);
            if (!is_string($buf) || $buf === '') {
                break;
            }
            $len = strlen($buf);
            for ($off = 0; $off + 21 <= $len; $off += 21) {
                $h16  = substr($buf, $off, 16);
                $meta = unpack('Nfam/Ctier', substr($buf, $off + 16, 5));
                $fam  = (int) $meta['fam'];
                $tier = (int) $meta['tier'];

                if (!isset($multiFamily[$h16])) {
                    $multiFamily[$h16] = $fam;
                    if ($tier >= 2) {
                        $tier2Singles[$h16] = true;
                    }
                } elseif ($multiFamily[$h16] !== $fam) {
                    // Seen in >= 2 distinct package families! Mark with -1 sentinel
                    $multiFamily[$h16] = -1;
                }
            }
        }
        fclose($fh);
        @unlink($f);
    }
    @rmdir($shmBase);

    // Prioritize >=2-family ecosystem hashes first, then fill up to $maxHashes with high-trust vendor/SDK hashes
    $acceptedMulti = [];
    foreach ($multiFamily as $h16 => $state) {
        if ($state === -1) {
            $acceptedMulti[] = $h16;
            unset($tier2Singles[$h16]);
        }
    }
    unset($multiFamily);

    $accepted = $acceptedMulti;
    $remainingBudget = max(0, $maxHashes - count($accepted));
    if ($remainingBudget > 0 && !empty($tier2Singles)) {
        $tier2Keys = array_keys($tier2Singles);
        sort($tier2Keys, SORT_STRING);
        foreach (array_slice($tier2Keys, 0, $remainingBudget) as $h16) {
            $accepted[] = $h16;
        }
    }
    unset($tier2Singles, $acceptedMulti);

    $ecoBinPath = $workDir . '/clean-ecosystem.dat';
    $ecoMeta    = writeSignedEcosystemBin($accepted, $ecoBinPath, $secretHex);

    // 4. Calibrate 18-feature asymmetric-penalty QuorumScorer weights and sign
    $dataset   = buildCalibrationDataset($positivesDir);
    $fitted    = fitAsymmetricQuorumWeights($dataset, 25.0);
    $weightsData = [
        'version'            => WCP_TRAINER_VERSION,
        'generated_at_utc'   => gmdate('c'),
        'corpus_packages'    => count($packages),
        'calibration_pkgs'   => $calCount,
        'validation_pkgs'    => $valCount,
        'fp_penalty'         => 25.0,
        'bias'               => $fitted['bias'],
        'weights'            => $fitted['weights'],
        'critical_threshold' => $fitted['critical_threshold'],
        'high_threshold'     => $fitted['high_threshold'],
        'medium_threshold'   => $fitted['medium_threshold'],
        'clean_max_prob'     => $fitted['clean_max_prob'],
        'pos_min_prob'       => $fitted['pos_min_prob'],
    ];

    $weightsPhp = "<?php\n"
        . "declare(strict_types=1);\n\n"
        . "if (!defined('ABSPATH')) {\n"
        . "    exit;\n"
        . "}\n\n"
        . "// Calibrated 18-axis QuorumScorer model (v" . WCP_TRAINER_VERSION . ") — verified via quorum-weights.php.sig\n"
        . 'return ' . var_export($weightsData, true) . ";\n";

    $weightsPath    = $workDir . '/quorum-weights.php';
    $weightsSigPath = $weightsPath . '.sig';
    file_put_contents($weightsPath, $weightsPhp);
    @chmod($weightsPath, 0644);

    $wSigBin = sodium_crypto_sign_detached($weightsPhp, $skBin);
    file_put_contents($weightsSigPath, bin2hex($wSigBin) . "\n");
    @chmod($weightsSigPath, 0644);

    fwrite(STDOUT, sprintf(
        "[wcp-lab-trainer v%s] DONE in %.2fs | Hashed=%d vendor/asset files | EcoHashes=%d (%.2f MB) | CleanMaxP=%.4f PosMinP=%.4f CritThr=%.4f | PubKey=%s\n",
        WCP_TRAINER_VERSION,
        microtime(true) - $t0,
        $totalHashedFiles,
        $ecoMeta['count'],
        $ecoMeta['bytes'] / 1048576,
        $fitted['clean_max_prob'],
        $fitted['pos_min_prob'],
        $fitted['critical_threshold'],
        $pubHex
    ));

    return 0;
}

/**
 * @param array<string, string|bool> $opts
 */
function cmdVerify(array $opts): int {
    $ecoBin      = (string) ($opts['eco-bin'] ?? '');
    $weightsPath = (string) ($opts['weights'] ?? '');
    $pubFile     = (string) ($opts['pubkey-file'] ?? '');

    if ($ecoBin === '' || !is_file($ecoBin) || $pubFile === '' || !is_file($pubFile)) {
        fwrite(STDERR, "Missing --eco-bin or --pubkey-file.\n");
        return 1;
    }

    $pubHex = strtolower(trim((string) file_get_contents($pubFile)));
    if (preg_match('/\A[a-f0-9]{64}\z/', $pubHex) !== 1) {
        fwrite(STDERR, "Invalid Ed25519 public key.\n");
        return 1;
    }
    $pubBin = (string) hex2bin($pubHex);

    // Verify clean-ecosystem.dat
    $ecoSigPath = $ecoBin . '.sig';
    if (!is_file($ecoSigPath)) {
        fwrite(STDERR, "Missing signature file: {$ecoSigPath}\n");
        return 1;
    }
    $ecoSigBin = hex2bin(strtolower(trim((string) file_get_contents($ecoSigPath))));
    $ecoRaw    = (string) file_get_contents($ecoBin);
    if (!is_string($ecoSigBin) || strlen($ecoSigBin) !== SODIUM_CRYPTO_SIGN_BYTES || !sodium_crypto_sign_verify_detached($ecoSigBin, $ecoRaw, $pubBin)) {
        fwrite(STDERR, "Ed25519 signature verification FAILED for {$ecoBin}\n");
        return 1;
    }

    if (strlen($ecoRaw) < 32 || substr($ecoRaw, 0, 8) !== "WCPECO1\0") {
        fwrite(STDERR, "Invalid WCPECO1 header.\n");
        return 1;
    }
    $hdr   = unpack('Ncount/Jts', substr($ecoRaw, 8, 12));
    $count = (int) ($hdr['count'] ?? 0);
    if (strlen($ecoRaw) !== 32 + ($count * 16)) {
        fwrite(STDERR, "Size mismatch in {$ecoBin}\n");
        return 1;
    }

    // Verify sorted order
    $prev = null;
    for ($i = 0; $i < $count; $i++) {
        $rec = substr($ecoRaw, 32 + ($i * 16), 16);
        if ($prev !== null && strcmp($rec, $prev) <= 0) {
            fwrite(STDERR, "Binary index not strictly sorted at record {$i}\n");
            return 1;
        }
        $prev = $rec;
    }

    fwrite(STDOUT, sprintf("VERIFIED clean-ecosystem.dat: %d hashes (%d bytes) Ed25519=OK\n", $count, strlen($ecoRaw)));

    if ($weightsPath !== '' && is_file($weightsPath)) {
        $wSigPath = $weightsPath . '.sig';
        if (!is_file($wSigPath)) {
            fwrite(STDERR, "Missing signature file: {$wSigPath}\n");
            return 1;
        }
        $wSigBin = hex2bin(strtolower(trim((string) file_get_contents($wSigPath))));
        $wRaw    = (string) file_get_contents($weightsPath);
        if (!is_string($wSigBin) || strlen($wSigBin) !== SODIUM_CRYPTO_SIGN_BYTES || !sodium_crypto_sign_verify_detached($wSigBin, $wRaw, $pubBin)) {
            fwrite(STDERR, "Ed25519 signature verification FAILED for {$weightsPath}\n");
            return 1;
        }
        fwrite(STDOUT, sprintf("VERIFIED quorum-weights.php: (%d bytes) Ed25519=OK\n", strlen($wRaw)));
    }

    return 0;
}
