#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * WebCare Pro Security & Firewall (v0.0.1) — 50K Behavioral & Route Genome Miner
 *
 * 12-worker AST behavioral extractor for Project 50K & Context-Adaptive Firewall (CAF).
 * Walks local corpus dirs, extracted commercial packages, and (via --stream-missing)
 * missing WP.org packages streamed through `/dev/shm` so disk is never exhausted.
 *
 * Populates:
 *   - `route_genomes` (REST / AJAX / admin_post / wc_ajax parameter & sink contracts)
 *   - `package_behaviors` (8-dimensional CAF behavioral genome: ecosystems, capabilities,
 *     nonce actions, legitimate complex payload bitmask, complex routes, cron hooks,
 *     registered option keys, serialized classes, and outbound API domains)
 *
 * Author: Mir Alamin (WebCare Pro)
 */

require_once __DIR__ . '/WcpLabCommon.php';

const WCP_FLAG_BUILDER_HTML_CSS_SVG = 0x001;
const WCP_FLAG_JSON_AST_TREE        = 0x002;
const WCP_FLAG_SERIALIZED_LEGACY    = 0x004;
const WCP_FLAG_EMAIL_MARKUP_HTML    = 0x008;
const WCP_FLAG_CODE_SNIPPET_RAW     = 0x010;
const WCP_FLAG_SQL_KEYWORD_UI_QUERY = 0x020;
const WCP_FLAG_CHUNKED_UPLOAD       = 0x040;
const WCP_FLAG_BINARY_DOWNLOAD      = 0x080;
const WCP_FLAG_WEBHOOK_HMAC         = 0x100;
const WCP_FLAG_ADMIN_SETTINGS       = 0x200;

$opts           = WcpLabCommon::parseArgs($argv);
$warehousePath  = (string) ($opts['warehouse'] ?? '/opt/wcp-lab/warehouse/catalog.sqlite');
$localDirs      = (string) ($opts['local-dirs'] ?? '');
$commercialDirs = (string) ($opts['commercial-dirs'] ?? '');
$streamMissing  = !empty($opts['stream-missing']);
$minInstalls    = max(0, (int) ($opts['min-installs'] ?? 0));
$limit          = max(0, (int) ($opts['limit'] ?? 0));
$skipExisting   = !empty($opts['skip-existing']);
$resetTables    = !empty($opts['reset']);
$workers        = max(1, min(24, (int) ($opts['workers'] ?? 12)));
$chunkSize      = max(50, min(2000, (int) ($opts['chunk-size'] ?? 300)));
$reportOut      = (string) ($opts['report-out'] ?? '/opt/wcp-lab/reports/0day-route-candidates.ndjson');
$workerMode     = !empty($opts['worker-job']);

if ($workerMode) {
    exit(runMinerWorker((string) ($opts['worker-job'] ?? ''), (string) ($opts['worker-out'] ?? '')));
}

WcpLabCommon::assertMinFreeDisk(dirname($warehousePath));

$t0  = microtime(true);
$pdo = WcpLabCommon::openWarehouse($warehousePath);

if ($resetTables) {
    $pdo->exec('DELETE FROM route_genomes');
    $pdo->exec('DELETE FROM package_behaviors');
}

$pkgRows    = $pdo->query('SELECT package_id, component_type, slug, source_origin, active_installs FROM packages')->fetchAll();
$pkgByCanon = [];
foreach ($pkgRows as $row) {
    $pkgByCanon[strtolower((string) $row['component_type'] . ':' . (string) $row['slug'])] = [
        'package_id'      => (int) $row['package_id'],
        'type'            => (string) $row['component_type'],
        'slug'            => strtolower((string) $row['slug']),
        'source'          => (string) $row['source_origin'],
        'active_installs' => (int) $row['active_installs'],
    ];
}

$alreadyMined = [];
if ($skipExisting) {
    $qDone = $pdo->query('SELECT package_id FROM package_behaviors');
    if ($qDone !== false) {
        foreach ($qDone as $r) {
            $alreadyMined[(int) $r['package_id']] = true;
        }
    }
}

/** @var array<int, array<string, mixed>> $jobsByPid */
$jobsByPid = [];

// 1. Discover extracted commercial directories (/opt/wcp-lab/corpus-premium-gpl/extracted)
if ($commercialDirs !== '' && is_dir($commercialDirs)) {
    foreach (discoverCommercialBehaviorDirs($commercialDirs) as $dirJob) {
        $canon = $dirJob['type'] . ':' . $dirJob['slug'];
        if (!isset($pkgByCanon[$canon])) {
            continue;
        }
        $pid = $pkgByCanon[$canon]['package_id'];
        if ($skipExisting && isset($alreadyMined[$pid])) {
            continue;
        }
        $jobsByPid[$pid] = [
            'mode'       => 'dir',
            'package_id' => $pid,
            'canon'      => $canon,
            'type'       => $dirJob['type'],
            'slug'       => $dirJob['slug'],
            'path'       => $dirJob['path'],
            'source'     => 'ast_local_commercial',
        ];
    }
}

// 2. Discover local WP.org corpus directories (/opt/wcp-lab/corpus/{plugins,themes})
if ($localDirs !== '' && is_dir($localDirs)) {
    foreach (['plugins' => 'plugin', 'themes' => 'theme'] as $sub => $ctype) {
        $base = rtrim($localDirs, '/') . '/' . $sub;
        if (!is_dir($base)) {
            continue;
        }
        foreach (scandir($base) ?: [] as $slug) {
            if ($slug === '.' || $slug === '..' || str_starts_with($slug, '.')) {
                continue;
            }
            $dir = $base . '/' . $slug;
            if (!is_dir($dir)) {
                continue;
            }
            $canon = $ctype . ':' . strtolower($slug);
            if (!isset($pkgByCanon[$canon])) {
                continue;
            }
            $pid = $pkgByCanon[$canon]['package_id'];
            if (isset($jobsByPid[$pid]) || ($skipExisting && isset($alreadyMined[$pid]))) {
                continue;
            }
            $jobsByPid[$pid] = [
                'mode'       => 'dir',
                'package_id' => $pid,
                'canon'      => $canon,
                'type'       => $ctype,
                'slug'       => strtolower($slug),
                'path'       => $dir,
                'source'     => 'ast_local_wporg',
            ];
        }
    }
}

// 3. Stream missing WP.org packages via /dev/shm ordered by active_installs DESC
if ($streamMissing) {
    $sql = <<<'SQL'
SELECT p.package_id, p.component_type, p.slug, p.canonical_id, p.active_installs,
       (SELECT pv.version_norm
        FROM package_versions pv
        WHERE pv.package_id = p.package_id
        ORDER BY pv.ingested_at_utc DESC, pv.version_id DESC
        LIMIT 1) AS latest_ver
FROM packages p
LEFT JOIN package_behaviors pb ON pb.package_id = p.package_id
WHERE p.source_origin = 'wporg'
  AND pb.package_id IS NULL
  AND p.active_installs >= :min_installs
ORDER BY p.active_installs DESC, p.package_id ASC
SQL;
    $st = $pdo->prepare($sql);
    $st->execute([':min_installs' => $minInstalls]);
    $streamAdded = 0;
    while ($row = $st->fetch()) {
        $pid = (int) $row['package_id'];
        $ver = ltrim(trim((string) ($row['latest_ver'] ?? '')), 'vV');
        if (isset($jobsByPid[$pid]) || $ver === '') {
            continue;
        }
        $ctype = ($row['component_type'] === 'theme') ? 'theme' : 'plugin';
        $slug  = strtolower((string) $row['slug']);
        $url   = sprintf('https://downloads.wordpress.org/%s/%s.%s.zip', $ctype, rawurlencode($slug), rawurlencode($ver));
        $jobsByPid[$pid] = [
            'mode'       => 'wporg_url',
            'package_id' => $pid,
            'canon'      => $ctype . ':' . $slug,
            'type'       => $ctype,
            'slug'       => $slug,
            'version'    => $ver,
            'url'        => $url,
            'source'     => 'ast_stream_wporg',
        ];
        $streamAdded++;
        if ($limit > 0 && $streamAdded >= $limit) {
            break;
        }
    }
}

$jobs = array_values($jobsByPid);
if (empty($jobs)) {
    fwrite(STDOUT, "[wcp-route-genome-miner] 0 pending packages to mine.\n");
    exit(0);
}

$waves     = array_chunk($jobs, $chunkSize);
$waveTotal = count($waves);
fwrite(STDOUT, sprintf(
    "[wcp-route-genome-miner] Queued %d packages across %d wave(s) x %d workers...\n",
    count($jobs),
    $waveTotal,
    $workers
));

$shmDir = (is_dir('/dev/shm') && is_writable('/dev/shm') ? '/dev/shm' : sys_get_temp_dir()) . '/wcp-rgm-' . getmypid();
mkdir($shmDir, 0700, true);

$repDir = dirname($reportOut);
if (!is_dir($repDir)) {
    mkdir($repDir, 0755, true);
}
$repFp = fopen($reportOut, $resetTables ? 'wb' : 'ab');

$stmtDelRoutes = $pdo->prepare('DELETE FROM route_genomes WHERE package_id = :pid');
$stmtInsRoute  = $pdo->prepare(<<<'SQL'
INSERT INTO route_genomes (
    package_id, version_mask, surface_kind, route_key, http_methods_mask,
    requires_cap, requires_nonce, int_only_params, slug_only_params, dangerous_sink
) VALUES (
    :pid, :mask, :kind, :rkey, :mmask, :rcap, :rnonce, :intp, :slugp, :sink
)
SQL);
$stmtUpsertBeh = $pdo->prepare(<<<'SQL'
INSERT INTO package_behaviors (
    package_id, ecosystem_tags, capabilities_json, nonce_actions_json, payload_flags,
    complex_routes, cron_hooks_json, option_keys_json, serialized_classes, egress_domains,
    confidence, source_pass, mined_at_utc
) VALUES (
    :pid, :ecos, :caps, :nonces, :pflags,
    :croutes, :crons, :opts, :classes, :egress,
    :conf, :spass, :ts
)
ON CONFLICT(package_id) DO UPDATE SET
    ecosystem_tags     = excluded.ecosystem_tags,
    capabilities_json  = excluded.capabilities_json,
    nonce_actions_json = excluded.nonce_actions_json,
    payload_flags      = excluded.payload_flags,
    complex_routes     = excluded.complex_routes,
    cron_hooks_json    = excluded.cron_hooks_json,
    option_keys_json   = excluded.option_keys_json,
    serialized_classes = excluded.serialized_classes,
    egress_domains     = excluded.egress_domains,
    confidence         = excluded.confidence,
    source_pass        = excluded.source_pass,
    mined_at_utc       = excluded.mined_at_utc
SQL);

$totalPkgs   = 0;
$totalRoutes = 0;
$zeroDayCand = 0;
$now         = time();

foreach ($waves as $waveIdx => $waveJobs) {
    $shards = array_fill(0, $workers, []);
    foreach ($waveJobs as $idx => $job) {
        $shards[$idx % $workers][] = $job;
    }

    $procs = [];
    for ($w = 0; $w < $workers; $w++) {
        if (empty($shards[$w])) {
            continue;
        }
        $jobFile = $shmDir . "/jobs_{$w}.json";
        $outFile = $shmDir . "/out_{$w}.ndjson";
        @unlink($outFile);
        file_put_contents($jobFile, json_encode($shards[$w], JSON_UNESCAPED_SLASHES));

        $cmd = sprintf(
            '%s %s --warehouse=%s --worker-job=%s --worker-out=%s',
            escapeshellarg(PHP_BINARY),
            escapeshellarg(__FILE__),
            escapeshellarg($warehousePath),
            escapeshellarg($jobFile),
            escapeshellarg($outFile)
        );
        $proc = proc_open($cmd, [0 => ['pipe', 'r'], 1 => STDOUT, 2 => STDERR], $pipes);
        if (is_resource($proc)) {
            fclose($pipes[0]);
            $procs[$w] = ['proc' => $proc, 'job' => $jobFile, 'out' => $outFile];
        }
    }

    foreach ($procs as $w => $p) {
        $rc = proc_close($p['proc']);
        if ($rc !== 0) {
            fwrite(STDERR, "[wcp-route-genome-miner] Wave " . ($waveIdx + 1) . " worker {$w} exited rc={$rc}\n");
        }
    }

    $wavePkgs   = 0;
    $waveRoutes = 0;
    $pdo->beginTransaction();

    foreach ($procs as $p) {
        if (is_file($p['out'])) {
            $fh = fopen($p['out'], 'rb');
            if (is_resource($fh)) {
                while (($line = fgets($fh)) !== false) {
                    $line = trim($line);
                    if ($line === '') {
                        continue;
                    }
                    $rec = json_decode($line, true);
                    if (!is_array($rec) || empty($rec['package_id'])) {
                        continue;
                    }
                    $pid = (int) $rec['package_id'];
                    $stmtDelRoutes->execute([':pid' => $pid]);

                    foreach ($rec['routes'] ?? [] as $rg) {
                        $stmtInsRoute->execute([
                            ':pid'    => $pid,
                            ':mask'   => 0xFFFF,
                            ':kind'   => (string) ($rg['surface_kind'] ?? 'ajax_priv'),
                            ':rkey'   => (string) ($rg['route_key'] ?? ''),
                            ':mmask'  => (int) ($rg['http_methods_mask'] ?? 0x03),
                            ':rcap'   => (int) ($rg['requires_cap'] ?? 0),
                            ':rnonce' => (int) ($rg['requires_nonce'] ?? 0),
                            ':intp'   => json_encode($rg['int_only_params'] ?? [], JSON_UNESCAPED_SLASHES),
                            ':slugp'  => json_encode($rg['slug_only_params'] ?? [], JSON_UNESCAPED_SLASHES),
                            ':sink'   => $rg['dangerous_sink'] ?? null,
                        ]);
                        $totalRoutes++;
                        $waveRoutes++;
                        if (!empty($rg['dangerous_sink']) && is_resource($repFp)) {
                            $zeroDayCand++;
                            fwrite($repFp, json_encode(array_merge(['package' => $rec['canon']], $rg), JSON_UNESCAPED_SLASHES) . "\n");
                        }
                    }

                    $b = $rec['behavior'] ?? [];
                    $stmtUpsertBeh->execute([
                        ':pid'     => $pid,
                        ':ecos'    => json_encode($b['ecosystem_tags'] ?? [], JSON_UNESCAPED_SLASHES),
                        ':caps'    => json_encode($b['capabilities'] ?? [], JSON_UNESCAPED_SLASHES),
                        ':nonces'  => json_encode($b['nonce_actions'] ?? [], JSON_UNESCAPED_SLASHES),
                        ':pflags'  => (int) ($b['payload_flags'] ?? 0),
                        ':croutes' => json_encode($b['complex_routes'] ?? [], JSON_UNESCAPED_SLASHES),
                        ':crons'   => json_encode($b['cron_hooks'] ?? [], JSON_UNESCAPED_SLASHES),
                        ':opts'    => json_encode($b['option_keys'] ?? [], JSON_UNESCAPED_SLASHES),
                        ':classes' => json_encode($b['serialized_classes'] ?? [], JSON_UNESCAPED_SLASHES),
                        ':egress'  => json_encode($b['egress_domains'] ?? [], JSON_UNESCAPED_SLASHES),
                        ':conf'    => (float) ($b['confidence'] ?? 0.0),
                        ':spass'   => (string) ($rec['source'] ?? 'ast_v2'),
                        ':ts'      => $now,
                    ]);
                    $totalPkgs++;
                    $wavePkgs++;
                }
                fclose($fh);
            }
        }
        @unlink($p['job']);
        @unlink($p['out']);
    }

    $pdo->commit();
    fwrite(STDOUT, sprintf(
        "[wcp-route-genome-miner] Wave %d/%d committed (+%d pkgs, +%d routes, elapsed=%.1fs)\n",
        $waveIdx + 1,
        $waveTotal,
        $wavePkgs,
        $waveRoutes,
        microtime(true) - $t0
    ));
}

@rmdir($shmDir);
if (is_resource($repFp)) {
    fclose($repFp);
}

$totalBeh = (int) $pdo->query('SELECT COUNT(*) FROM package_behaviors')->fetchColumn();
$totalRg  = (int) $pdo->query('SELECT COUNT(*) FROM route_genomes')->fetchColumn();
fwrite(STDOUT, sprintf(
    "[wcp-route-genome-miner] DONE in %.2fs | Mined %d pkgs (%d routes, %d sink candidates) | DB Totals: package_behaviors=%d route_genomes=%d\n",
    microtime(true) - $t0,
    $totalPkgs,
    $totalRoutes,
    $zeroDayCand,
    $totalBeh,
    $totalRg
));
exit(0);

// -----------------------------------------------------------------------------
// Worker Execution
// -----------------------------------------------------------------------------

function runMinerWorker(string $jobFile, string $outFile): int {
    if ($jobFile === '' || $outFile === '' || !is_file($jobFile)) {
        return 1;
    }
    $jobs = json_decode((string) file_get_contents($jobFile), true);
    if (!is_array($jobs)) {
        return 1;
    }
    $fp = fopen($outFile, 'wb');
    if (!is_resource($fp)) {
        return 1;
    }

    $workerTmp = (is_dir('/dev/shm') && is_writable('/dev/shm') ? '/dev/shm' : sys_get_temp_dir())
        . '/wcp-rgm-w-' . getmypid();
    @mkdir($workerTmp, 0700, true);

    foreach ($jobs as $job) {
        if (!is_array($job) || empty($job['package_id'])) {
            continue;
        }
        $mode = (string) ($job['mode'] ?? 'dir');
        $res  = null;
        if ($mode === 'dir' && !empty($job['path']) && is_dir((string) $job['path'])) {
            $res = minePackageDirectory((string) $job['path']);
        } elseif ($mode === 'wporg_url' && !empty($job['url'])) {
            $zipPath = $workerTmp . '/pkg.zip';
            if (streamDownloadZip((string) $job['url'], $zipPath)) {
                $res = minePackageZipFile($zipPath);
            }
            @unlink($zipPath);
        }
        if ($res !== null) {
            fwrite($fp, json_encode([
                'package_id' => (int) $job['package_id'],
                'canon'      => (string) ($job['canon'] ?? ''),
                'source'     => (string) ($job['source'] ?? 'ast_v2'),
                'routes'     => $res['routes'],
                'behavior'   => $res['behavior'],
            ], JSON_UNESCAPED_SLASHES) . "\n");
        }
    }

    @rmdir($workerTmp);
    fclose($fp);
    return 0;
}

function streamDownloadZip(string $url, string $destPath): bool {
    if (!str_starts_with($url, 'https://downloads.wordpress.org/')) {
        return false;
    }
    $ctx = stream_context_create([
        'http' => [
            'timeout'         => 20,
            'follow_location' => 0,
            'user_agent'      => 'WebCarePro-50K-BehaviorMiner/0.0.1',
        ],
    ]);
    $in = @fopen($url, 'rb', false, $ctx);
    if (!is_resource($in)) {
        return false;
    }
    $out = @fopen($destPath, 'wb');
    if (!is_resource($out)) {
        fclose($in);
        return false;
    }
    $copied = 0;
    $max    = 268435456;
    while (!feof($in)) {
        $buf = fread($in, 65536);
        if (!is_string($buf) || $buf === '') {
            break;
        }
        $copied += strlen($buf);
        if ($copied > $max) {
            fclose($in);
            fclose($out);
            @unlink($destPath);
            return false;
        }
        fwrite($out, $buf);
    }
    fclose($in);
    fclose($out);
    return $copied > 100;
}

/**
 * Discover extracted commercial directories matching harvester slug rules.
 *
 * @return list<array{type: string, slug: string, path: string}>
 */
function discoverCommercialBehaviorDirs(string $rootDir, int $depth = 0): array {
    $out = [];
    if ($depth > 4 || !is_dir($rootDir)) {
        return $out;
    }
    $entries = scandir($rootDir);
    if (!is_array($entries)) {
        return $out;
    }
    foreach ($entries as $entry) {
        if ($entry === '.' || $entry === '..' || $entry === '__MACOSX' || str_starts_with($entry, '.')) {
            continue;
        }
        $low = strtolower($entry);
        if (in_array($low, ['documentation', 'licensing', 'licences', 'importer', 'sidebar-generator'], true)) {
            continue;
        }
        $full = rtrim($rootDir, '/') . '/' . $entry;
        if (!is_dir($full)) {
            continue;
        }
        $matched = false;
        $style   = $full . '/style.css';
        if (is_file($style)) {
            $head = (string) @file_get_contents($style, false, null, 0, 8192);
            if (preg_match('/^\s*\*?\s*Theme\s+Name\s*:/mi', $head) === 1) {
                $out[]   = ['type' => 'theme', 'slug' => $low, 'path' => $full];
                $matched = true;
            }
        }
        if (!$matched) {
            foreach (glob($full . '/*.php') ?: [] as $php) {
                $head = (string) @file_get_contents($php, false, null, 0, 8192);
                if (preg_match('/^\s*\*?\s*Plugin\s+Name\s*:/mi', $head) === 1) {
                    $out[]   = ['type' => 'plugin', 'slug' => $low, 'path' => $full];
                    $matched = true;
                    break;
                }
            }
        }
        if ($matched) {
            foreach (['plugins', 'bundled-plugins', 'inc/plugins'] as $bundleSub) {
                $bundleDir = $full . '/' . $bundleSub;
                if (is_dir($bundleDir)) {
                    foreach (discoverCommercialBehaviorDirs($bundleDir, $depth + 1) as $sub) {
                        $out[] = $sub;
                    }
                }
            }
            continue;
        }
        foreach (discoverCommercialBehaviorDirs($full, $depth + 1) as $sub) {
            $out[] = $sub;
        }
    }
    return $out;
}

// -----------------------------------------------------------------------------
// Package-Wide Behavioral AST Analyzer
// -----------------------------------------------------------------------------

/**
 * @return array{routes: list<array<string, mixed>>, behavior: array<string, mixed>}
 */
function minePackageDirectory(string $dir): array {
    $phpFiles = [];
    try {
        $it = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS)
        );
        foreach ($it as $item) {
            if ($item->isLink() || !$item->isFile()) {
                continue;
            }
            if (strtolower($item->getExtension()) !== 'php') {
                continue;
            }
            $size = $item->getSize();
            if ($size <= 0 || $size > 786432) {
                continue;
            }
            $rel = str_replace('\\', '/', substr($item->getPathname(), strlen(rtrim($dir, '/')) + 1));
            if (str_starts_with($rel, 'vendor/composer/') || str_contains($rel, '/tests/')) {
                continue;
            }
            $code = @file_get_contents($item->getPathname());
            if (is_string($code) && str_contains($code, '<?')) {
                $phpFiles[$rel] = $code;
            }
            if (count($phpFiles) >= 4500) {
                break;
            }
        }
    } catch (\Throwable $e) {
        // Return partial analysis cleanly
    }
    // Sort non-vendor files first so core plugin handlers always take priority
    uksort($phpFiles, static function (string $a, string $b): int {
        $av = (str_starts_with($a, 'vendor/') || str_contains($a, '/vendor/')) ? 1 : 0;
        $bv = (str_starts_with($b, 'vendor/') || str_contains($b, '/vendor/')) ? 1 : 0;
        return $av !== $bv ? ($av <=> $bv) : strcmp($a, $b);
    });
    return analyzePackagePhpMap($phpFiles);
}

/**
 * @return array{routes: list<array<string, mixed>>, behavior: array<string, mixed>}
 */
function minePackageZipFile(string $zipPath): array {
    if (!class_exists('\ZipArchive')) {
        return analyzePackagePhpMap([]);
    }
    $zip = new \ZipArchive();
    if ($zip->open($zipPath) !== true) {
        return analyzePackagePhpMap([]);
    }
    $phpFiles = [];
    $limit    = min($zip->numFiles, 6000);
    for ($i = 0; $i < $limit; $i++) {
        $name = str_replace('\\', '/', (string) $zip->getNameIndex($i));
        if (!str_ends_with(strtolower($name), '.php') || str_contains($name, '/vendor/composer/') || str_contains($name, '/tests/')) {
            continue;
        }
        $stat = $zip->statIndex($i);
        $sz   = is_array($stat) ? (int) ($stat['size'] ?? 0) : 0;
        if ($sz <= 0 || $sz > 786432) {
            continue;
        }
        $code = $zip->getFromIndex($i);
        if (is_string($code) && str_contains($code, '<?')) {
            $phpFiles[$name] = $code;
        }
        if (count($phpFiles) >= 4500) {
            break;
        }
    }
    $zip->close();
    return analyzePackagePhpMap($phpFiles);
}

/**
 * Perform cross-file AST/pattern behavioral contract mining across all PHP files of a package.
 *
 * @param array<string, string> $phpFiles relPath => source
 * @return array{routes: list<array<string, mixed>>, behavior: array<string, mixed>}
 */
function analyzePackagePhpMap(array $phpFiles): array {
    $routes        = [];
    $seenRoutes    = [];
    $complexRoutes = [];
    $seenComplex   = [];
    $ecoVotes      = [];
    $capabilities  = [];
    $nonceActions  = [];
    $cronHooks     = [];
    $optionKeys    = [];
    $classes       = [];
    $egressHosts   = [];
    $webhookHdrs   = [];
    $pkgFlags      = 0;

    // 1. Index cross-file function/method bodies & extract global behavioral signals
    $fnBodies = [];
    foreach ($phpFiles as $rel => $code) {
        $relLow = strtolower($rel);
        $isVendor = str_contains($relLow, '/vendor/') || str_starts_with($relLow, 'vendor/');

        // Ecosystem signals (skip third-party composer internals, vote by distinct file count)
        if (!$isVendor) {
            if (preg_match('/register_block_type|elementor\/|et_pb_|bricks_|breakdance_|fl_builder|wpb_|fusion_builder|salient_|uncode_/i', $code) === 1) {
                $ecoVotes['page_builder'] = ($ecoVotes['page_builder'] ?? 0) + 1;
            }
            if (preg_match('/class\s+WC_|WC_Payment_Gateway|woocommerce_(?:checkout|cart|order_status|api_)|wc_get_order|edd_get_download|surecart/i', $code) === 1) {
                $ecoVotes['commerce'] = ($ecoVotes['commerce'] ?? 0) + 1;
            }
            if (preg_match('/wpcf7|gform_|wpforms|fluentform|formidable|frm_form|forminator|ninja_forms/i', $code) === 1) {
                $ecoVotes['forms'] = ($ecoVotes['forms'] ?? 0) + 1;
            }
            if (preg_match('/learndash|sfwd|tutor_utils|memberpress|pmpro_|rcp_|lifterlms/i', $code) === 1) {
                $ecoVotes['lms_membership'] = ($ecoVotes['lms_membership'] ?? 0) + 1;
            }
            if (preg_match('/bbp_|bp_core|buddyboss|wpforo|asgarosforum/i', $code) === 1) {
                $ecoVotes['community_forum'] = ($ecoVotes['community_forum'] ?? 0) + 1;
            }
            if (preg_match('/wpseo|rank_math|aioseo|fluentcrm|mailpoet/i', $code) === 1) {
                $ecoVotes['seo_marketing'] = ($ecoVotes['seo_marketing'] ?? 0) + 1;
            }
            if (preg_match('/wp_mail_smtp|fluent_smtp|post_smtp|mailer/i', $code) === 1) {
                $ecoVotes['email_smtp'] = ($ecoVotes['email_smtp'] ?? 0) + 1;
            }
            if (preg_match('/updraftplus|duplicator|backuply|ai1wm|mysqldump/i', $code) === 1) {
                $ecoVotes['backup_migration'] = ($ecoVotes['backup_migration'] ?? 0) + 1;
            }
        }

        // Package-wide capability literals
        if (preg_match_all('/\bcurrent_user_can\s*\(\s*[\'"]([a-zA-Z0-9_\-]+)[\'"]/i', $code, $cm)) {
            foreach ($cm[1] as $cap) {
                if (count($capabilities) < 24) {
                    $capabilities[strtolower($cap)] = true;
                }
            }
        }

        // Nonce action literals
        if (preg_match_all('/\b(?:check_ajax_referer|check_admin_referer|wp_verify_nonce)\s*\(\s*[^,\)]*[\'"]([a-zA-Z0-9_\-\.:]+)[\'"]/i', $code, $nm)) {
            foreach ($nm[1] as $na) {
                $naLow = strtolower($na);
                if (strlen($naLow) >= 3 && strlen($naLow) <= 64 && count($nonceActions) < 32) {
                    $nonceActions[$naLow] = true;
                }
            }
        }

        // Cron hooks (skip recurrence strings in 2nd arg of wp_schedule_event by capturing arg 3 or single_event arg 2)
        if (preg_match_all('/\bwp_schedule_event\s*\([^,]+,\s*[^,]+,\s*[\'"]([a-zA-Z0-9_\-\/]+)[\'"]/i', $code, $chm)) {
            foreach ($chm[1] as $hook) {
                $hl = strtolower($hook);
                if (!in_array($hl, ['hourly', 'twicedaily', 'daily', 'weekly', 'monthly'], true) && count($cronHooks) < 40) {
                    $cronHooks[$hl] = true;
                }
            }
        }
        if (preg_match_all('/\bwp_schedule_single_event\s*\([^,]+,\s*[\'"]([a-zA-Z0-9_\-\/]+)[\'"]/i', $code, $chm2)) {
            foreach ($chm2[1] as $hook) {
                $hl = strtolower($hook);
                if (count($cronHooks) < 40) {
                    $cronHooks[$hl] = true;
                }
            }
        }

        // Registered options
        if (preg_match_all('/\bregister_setting\s*\(\s*[\'"][^\'"]+[\'"]\s*,\s*[\'"]([a-zA-Z0-9_\-]+)[\'"]/i', $code, $om)) {
            foreach ($om[1] as $opt) {
                if (count($optionKeys) < 48) {
                    $optionKeys[strtolower($opt)] = true;
                }
            }
        }

        // Declared class names (non-vendor, useful for SerializedDataScanner allowlists)
        if (!$isVendor && preg_match_all('/^\s*(?:final\s+|readonly\s+|abstract\s+)*class\s+([A-Za-z_][A-Za-z0-9_]*)/m', $code, $clm)) {
            foreach ($clm[1] as $cls) {
                if (strlen($cls) >= 4 && count($classes) < 64) {
                    $classes[$cls] = true;
                }
            }
        }

        // Outbound API hosts
        if (!$isVendor && preg_match_all('#https://([a-z0-9\-\.]+\.[a-z]{2,12})(?:/|[\'"])#i', $code, $hm)) {
            foreach ($hm[1] as $host) {
                $h = strtolower($host);
                if (
                    !str_contains($h, 'wordpress.org')
                    && !str_contains($h, 'w.org')
                    && !str_contains($h, 'schema.org')
                    && !str_contains($h, 'w3.org')
                    && !str_contains($h, 'gnu.org')
                    && !str_contains($h, 'example.')
                    && count($egressHosts) < 32
                ) {
                    $egressHosts[$h] = true;
                }
            }
        }

        // Webhook signature headers
        if (preg_match_all('/HTTP_X_[A-Z0-9_]+|X-[A-Za-z0-9\-]*Signature[A-Za-z0-9\-]*/', $code, $whm)) {
            foreach ($whm[0] as $hdr) {
                $hl = strtolower(str_replace(['HTTP_', '_'], ['', '-'], $hdr));
                if (str_contains($hl, 'sig') || str_contains($hl, 'hmac') || str_contains($hl, 'webhook') || str_contains($hl, 'stripe') || str_contains($hl, 'paypal')) {
                    if (count($webhookHdrs) < 16) {
                        $webhookHdrs[$hl] = true;
                    }
                }
            }
        }

        // Package-wide payload flags
        $fileFlags = detectCodePayloadFlags($code);
        if (!$isVendor) {
            $pkgFlags |= $fileFlags;
        }

        // Index function definitions for cross-file callback resolution (brace-balanced body slice)
        if (
            str_contains($code, 'function ')
            && preg_match_all('/function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)[^{;]*\{/', $code, $fm, PREG_OFFSET_CAPTURE)
        ) {
            foreach ($fm[1] as $idx => $match) {
                $fnLow = strtolower($match[0]);
                if (!isset($fnBodies[$fnLow]) && strlen($fnLow) >= 3 && !in_array($fnLow, ['__construct', 'init', 'register', 'run', 'render', 'get_instance'], true)) {
                    $fnBodies[$fnLow] = [
                        'snippet' => extractBraceBalancedBody($code, (int) $fm[0][$idx][1]),
                        'file'    => $relLow,
                    ];
                }
            }
        }
    }

    $ecosystems = [];
    foreach ($ecoVotes as $eco => $votes) {
        if ($votes >= 2 || ($votes === 1 && count($phpFiles) <= 15)) {
            $ecosystems[$eco] = true;
        }
    }

    // 2. Extract route contracts and correlate with resolved handler snippets
    foreach ($phpFiles as $rel => $code) {
        if (
            !str_contains($code, 'wp_ajax_')
            && !str_contains($code, 'admin_post_')
            && !str_contains($code, 'register_rest_route')
            && !str_contains($code, 'woocommerce_api_')
            && !str_contains($code, 'wc-ajax')
            && !str_contains($code, 'WC_AJAX')
        ) {
            continue;
        }

        // A. AJAX & admin_post & WooCommerce gateway hooks
        if (preg_match_all('/add_action\s*\(\s*[\'"](wp_ajax_nopriv_|wp_ajax_|admin_post_nopriv_|admin_post_|woocommerce_api_)([a-zA-Z0-9_\-\.]+)[\'"]\s*,\s*(?:[\'"]([a-zA-Z0-9_\\\\]+)[\'"]|\[\s*[^,\]]+,\s*[\'"]([a-zA-Z0-9_]+)[\'"]\s*\])/i', $code, $m, PREG_SET_ORDER)) {
            foreach ($m as $hit) {
                $prefix = strtolower($hit[1]);
                $action = strtolower($hit[2]);
                $cbName = strtolower(!empty($hit[4]) ? $hit[4] : (!empty($hit[3]) ? basename(str_replace('\\', '/', $hit[3])) : ''));
                $kind   = match ($prefix) {
                    'wp_ajax_nopriv_'    => 'ajax_nopriv',
                    'admin_post_nopriv_' => 'admin_post_nopriv',
                    'admin_post_'        => 'admin_post_priv',
                    'woocommerce_api_'   => 'wc_api',
                    default              => 'ajax_priv',
                };
                $body = resolveCallbackBody($code, $cbName, $fnBodies);
                $rg   = analyzeHandlerSnippet($kind, $action, 0x03, $body, in_array($kind, ['ajax_nopriv', 'admin_post_nopriv', 'wc_api'], true));
                recordMinedRoute($rg, $seenRoutes, $routes, $seenComplex, $complexRoutes, $capabilities, $webhookHdrs);
            }
        }

        // B. WC_AJAX add_ajax_event / direct wc_ajax hooks / WooCommerce ajax_events array
        if (preg_match_all('/(?:wc_ajax_nopriv_|wc_ajax_|add_ajax_event\s*\(\s*[\'"])([a-zA-Z0-9_\-\.]+)[\'"]/i', $code, $wcm, PREG_SET_ORDER)) {
            foreach ($wcm as $hit) {
                $action = strtolower($hit[1]);
                $body   = resolveCallbackBody($code, $action, $fnBodies);
                $rg     = analyzeHandlerSnippet('wc_ajax', $action, 0x03, $body, true);
                recordMinedRoute($rg, $seenRoutes, $routes, $seenComplex, $complexRoutes, $capabilities, $webhookHdrs);
            }
        }
        if (preg_match('/\$ajax_events\s*=\s*\[([\s\S]{1,4000}?)\]\s*;/i', $code, $aem) === 1) {
            if (preg_match_all('/[\'"]([a-zA-Z0-9_\-]+)[\'"]\s*=>\s*(true|false)/i', $aem[1], $evMatches, PREG_SET_ORDER)) {
                foreach ($evMatches as $em) {
                    $action = strtolower($em[1]);
                    $nopriv = strtolower($em[2]) === 'true';
                    $body   = resolveCallbackBody($code, $action, $fnBodies);
                    $rg     = analyzeHandlerSnippet('wc_ajax', $action, 0x03, $body, $nopriv);
                    recordMinedRoute($rg, $seenRoutes, $routes, $seenComplex, $complexRoutes, $capabilities, $webhookHdrs);
                }
            }
        }

        // C. REST routes (including $this->namespace / self::NAMESPACE resolution)
        $localNs = '';
        if (preg_match('/(?:const\s+NAMESPACE|\$(?:this->)?namespace)\s*=\s*[\'"]([a-zA-Z0-9_\-\/]+)[\'"]/i', $code, $nsm) === 1) {
            $localNs = trim($nsm[1], '/');
        }
        if (preg_match_all('/register_rest_route\s*\(\s*(?:[\'"]([a-zA-Z0-9_\-\/]+)[\'"]|(?:\$this->namespace|\$namespace|self::NAMESPACE|static::NAMESPACE))\s*,\s*[\'"]([a-zA-Z0-9_\-\/\(\)\?\<\>\\\\\+\[\]\.\^$]+)[\'"]\s*,\s*(\[[\s\S]{1,1800}?\])\s*\)/i', $code, $rm, PREG_SET_ORDER)) {
            foreach ($rm as $hit) {
                $nsPart = !empty($hit[1]) ? trim($hit[1], '/') : $localNs;
                if ($nsPart === '') {
                    continue;
                }
                $routeKey = strtolower('/' . $nsPart . '/' . ltrim($hit[2], '/'));
                $routeKey = (string) preg_replace('#/+#', '/', $routeKey);
                $argsBlob = $hit[3];
                $isPublic = str_contains($argsBlob, '__return_true');
                $cbName   = '';
                if (preg_match('/[\'"]callback[\'"]\s*=>\s*(?:[\'"]([a-zA-Z0-9_\\\\]+)[\'"]|\[\s*[^,\]]+,\s*[\'"]([a-zA-Z0-9_]+)[\'"]\s*\])/i', $argsBlob, $cm) === 1) {
                    $cbName = strtolower(!empty($cm[2]) ? $cm[2] : basename(str_replace('\\', '/', $cm[1])));
                }
                $permName = '';
                if (preg_match('/[\'"]permission_callback[\'"]\s*=>\s*(?:[\'"]([a-zA-Z0-9_\\\\]+)[\'"]|\[\s*[^,\]]+,\s*[\'"]([a-zA-Z0-9_]+)[\'"]\s*\])/i', $argsBlob, $pm) === 1) {
                    $permName = strtolower(!empty($pm[2]) ? $pm[2] : basename(str_replace('\\', '/', $pm[1])));
                }
                $body     = resolveCallbackBody($code, $cbName, $fnBodies);
                $permBody = $permName !== '' ? resolveCallbackBody($code, $permName, $fnBodies) : $argsBlob;
                $mmask    = detectRestMethodsMask($argsBlob);
                $rg       = analyzeHandlerSnippet('rest_route', $routeKey, $mmask, $body . "\n" . $permBody, $isPublic);
                recordMinedRoute($rg, $seenRoutes, $routes, $seenComplex, $complexRoutes, $capabilities, $webhookHdrs);
            }
        }
    }

    // Confidence score scales with inspected PHP depth and extracted surface coverage
    $fileCount = count($phpFiles);
    $conf      = 0.0;
    if ($fileCount > 0) {
        $conf = min(1.0, 0.35 + min(0.35, $fileCount / 40.0) + (count($routes) > 0 ? 0.20 : 0.0) + ($pkgFlags > 0 ? 0.10 : 0.0));
    }

    return [
        'routes'   => array_slice($routes, 0, 96),
        'behavior' => [
            'ecosystem_tags'     => array_values(array_keys($ecosystems)),
            'capabilities'       => array_values(array_keys($capabilities)),
            'nonce_actions'      => array_values(array_keys($nonceActions)),
            'payload_flags'      => $pkgFlags,
            'complex_routes'     => array_slice($complexRoutes, 0, 48),
            'cron_hooks'         => array_values(array_keys($cronHooks)),
            'option_keys'        => array_values(array_keys($optionKeys)),
            'serialized_classes' => array_values(array_keys($classes)),
            'egress_domains'     => array_values(array_keys($egressHosts)),
            'confidence'         => round($conf, 3),
        ],
    ];
}

function resolveCallbackBody(string $localCode, string $cbName, array $fnBodies): string {
    if ($cbName !== '') {
        $q = preg_quote($cbName, '/');
        if (preg_match('/function\s+' . $q . '\s*\([^)]*\)[^{;]*\{/i', $localCode, $m, PREG_OFFSET_CAPTURE) === 1) {
            return extractBraceBalancedBody($localCode, (int) $m[0][1]);
        }
        if (isset($fnBodies[$cbName])) {
            return (string) $fnBodies[$cbName]['snippet'];
        }
    }
    return '';
}

function extractBraceBalancedBody(string $code, int $startOffset, int $maxBytes = 8000): string {
    $len   = min(strlen($code), $startOffset + $maxBytes);
    $brace = strpos($code, '{', $startOffset);
    if ($brace === false || $brace >= $len) {
        return substr($code, $startOffset, $maxBytes);
    }
    $depth = 0;
    for ($i = $brace; $i < $len; $i++) {
        $ch = $code[$i];
        if ($ch === '{') {
            $depth++;
        } elseif ($ch === '}') {
            $depth--;
            if ($depth === 0) {
                return substr($code, $startOffset, ($i - $startOffset) + 1);
            }
        }
    }
    return substr($code, $startOffset, $len - $startOffset);
}

function detectRestMethodsMask(string $argsBlob): int {
    $mask = 0;
    if (stripos($argsBlob, 'READABLE') !== false || stripos($argsBlob, "'GET'") !== false || stripos($argsBlob, '"GET"') !== false) {
        $mask |= 0x01;
    }
    if (stripos($argsBlob, 'CREATABLE') !== false || stripos($argsBlob, 'EDITABLE') !== false || stripos($argsBlob, 'ALLMETHODS') !== false || stripos($argsBlob, "'POST'") !== false || stripos($argsBlob, '"POST"') !== false || stripos($argsBlob, "'PUT'") !== false || stripos($argsBlob, "'PATCH'") !== false) {
        $mask |= 0x02;
    }
    if (stripos($argsBlob, 'DELETABLE') !== false || stripos($argsBlob, "'DELETE'") !== false || stripos($argsBlob, '"DELETE"') !== false) {
        $mask |= 0x04;
    }
    return $mask > 0 ? $mask : 0x03;
}

function detectCodePayloadFlags(string $code): int {
    $flags = 0;
    if (preg_match('/wp_kses_post|<svg|custom_css|_elementor_data|et_pb_|bricks_|breakdance_|inline_style|render_content/i', $code) === 1) {
        $flags |= WCP_FLAG_BUILDER_HTML_CSS_SVG;
    }
    if (preg_match('/json_decode\s*\(\s*(?:file_get_contents\s*\(\s*[\'"]php:\/\/input|\$_(?:POST|REQUEST))/i', $code) === 1 || str_contains($code, 'get_json_params')) {
        $flags |= WCP_FLAG_JSON_AST_TREE;
    }
    if (preg_match('/\b(?:maybe_unserialize|maybe_serialize|serialize)\s*\(/i', $code) === 1) {
        $flags |= WCP_FLAG_SERIALIZED_LEGACY;
    }
    if (preg_match('/wp_mail\s*\(|email_content|email_body|campaign_body|newsletter/i', $code) === 1) {
        $flags |= WCP_FLAG_EMAIL_MARKUP_HTML;
    }
    if (preg_match('/unfiltered_html|custom_js|header_scripts|footer_scripts|tracking_code|code_snippet/i', $code) === 1) {
        $flags |= WCP_FLAG_CODE_SNIPPET_RAW;
    }
    if (preg_match('/order_by|orderby|meta_query|tax_query|sql_query|export_query/i', $code) === 1) {
        $flags |= WCP_FLAG_SQL_KEYWORD_UI_QUERY;
    }
    if (preg_match('/wp_handle_upload|wp_handle_sideload|chunk(?:_index|s)?|plupload|ZipArchive/i', $code) === 1) {
        $flags |= WCP_FLAG_CHUNKED_UPLOAD;
    }
    if (preg_match('/Content-Disposition\s*:\s*attachment|download_file|application\/(?:zip|pdf|octet-stream)/i', $code) === 1) {
        $flags |= WCP_FLAG_BINARY_DOWNLOAD;
    }
    if (preg_match('/hash_hmac\s*\(|X_STRIPE_SIGNATURE|X_WC_WEBHOOK_SIGNATURE|webhook_secret/i', $code) === 1) {
        $flags |= WCP_FLAG_WEBHOOK_HMAC;
    }
    if (preg_match('/register_setting\s*\(|manage_options/i', $code) === 1) {
        $flags |= WCP_FLAG_ADMIN_SETTINGS;
    }
    return $flags;
}

function recordMinedRoute(
    array $rg,
    array &$seenRoutes,
    array &$routes,
    array &$seenComplex,
    array &$complexRoutes,
    array &$capabilities,
    array $webhookHdrs
): void {
    $dedup = $rg['surface_kind'] . '|' . $rg['route_key'];
    if (!isset($seenRoutes[$dedup])) {
        $seenRoutes[$dedup] = true;
        $routes[]           = $rg;
    }
    foreach ($rg['cap_names'] ?? [] as $cn) {
        if (count($capabilities) < 24) {
            $capabilities[$cn] = true;
        }
    }
    $pflags = (int) ($rg['payload_flags'] ?? 0);
    if ($pflags !== 0 || $rg['requires_cap'] === 1 || $rg['requires_nonce'] === 1 || $rg['surface_kind'] === 'wc_ajax' || $rg['surface_kind'] === 'wc_api') {
        if (!isset($seenComplex[$dedup])) {
            $seenComplex[$dedup] = true;
            $complexRoutes[]     = [
                'kind'          => $rg['surface_kind'],
                'key'           => $rg['route_key'],
                'methods_mask'  => $rg['http_methods_mask'],
                'requires_cap'  => $rg['requires_cap'],
                'cap_names'     => $rg['cap_names'] ?? [],
                'requires_nonce'=> $rg['requires_nonce'],
                'payload_flags' => $pflags,
                'fields'        => $rg['complex_fields'] ?? [],
                'webhook'       => ($pflags & WCP_FLAG_WEBHOOK_HMAC) !== 0 || $rg['surface_kind'] === 'wc_api' ? array_values(array_keys($webhookHdrs)) : [],
                'int_params'    => $rg['int_only_params'],
                'slug_params'   => $rg['slug_only_params'],
            ];
        }
    }
}

/**
 * @return array<string, mixed>
 */
function analyzeHandlerSnippet(string $kind, string $routeKey, int $methodMask, string $body, bool $isNoprivSurface): array {
    $requiresCap   = (preg_match('/\b(?:current_user_can|is_super_admin|user_can)\s*\(/i', $body) === 1) ? 1 : 0;
    $requiresNonce = (preg_match('/\b(?:check_ajax_referer|check_admin_referer|wp_verify_nonce)\s*\(/i', $body) === 1) ? 1 : 0;

    $capNames = [];
    if ($body !== '' && preg_match_all('/\bcurrent_user_can\s*\(\s*[\'"]([a-zA-Z0-9_\-]+)[\'"]/i', $body, $cm)) {
        foreach ($cm[1] as $c) {
            $capNames[strtolower($c)] = true;
        }
    }

    $intParams     = [];
    $slugParams    = [];
    $complexFields = [];
    $payloadFlags  = $body !== '' ? detectCodePayloadFlags($body) : 0;

    if ($body !== '') {
        if (preg_match_all('/(?:absint|intval|\(\s*int\s*\))\s*\(?\s*(?:\$_(?:GET|POST|REQUEST)\s*\[\s*[\'"]([a-zA-Z0-9_\-]+)[\'"]\s*\]|\$[a-zA-Z_][a-zA-Z0-9_]*->get_param\s*\(\s*[\'"]([a-zA-Z0-9_\-]+)[\'"]\s*\))/i', $body, $im, PREG_SET_ORDER)) {
            foreach ($im as $h) {
                $p = strtolower(!empty($h[1]) ? $h[1] : ($h[2] ?? ''));
                if ($p !== '' && $p !== 'action') {
                    $intParams[$p] = true;
                }
            }
        }
        if (preg_match_all('/(?:sanitize_key|sanitize_title)\s*\(\s*(?:wp_unslash\s*\(\s*)?(?:\$_(?:GET|POST|REQUEST)\s*\[\s*[\'"]([a-zA-Z0-9_\-]+)[\'"]\s*\]|\$[a-zA-Z_][a-zA-Z0-9_]*->get_param\s*\(\s*[\'"]([a-zA-Z0-9_\-]+)[\'"]\s*\))/i', $body, $sm, PREG_SET_ORDER)) {
            foreach ($sm as $h) {
                $p = strtolower(!empty($h[1]) ? $h[1] : ($h[2] ?? ''));
                if ($p !== '' && $p !== 'action') {
                    $slugParams[$p] = true;
                }
            }
        }
        // Identify named fields read through json_decode / wp_kses_post / wp_unslash (legitimate rich payload fields)
        if (preg_match_all('/(?:json_decode|wp_kses_post|wp_kses|stripslashes_deep|wp_unslash)\s*\([^;\n]{0,60}\$_(?:POST|REQUEST)\s*\[\s*[\'"]([a-zA-Z0-9_\-]+)[\'"]\s*\]/i', $body, $fm)) {
            foreach ($fm[1] as $fn) {
                $fl = strtolower($fn);
                if ($fl !== 'action' && $fl !== 'nonce' && $fl !== '_wpnonce' && count($complexFields) < 12) {
                    $complexFields[$fl] = true;
                }
            }
        }
        foreach (array_keys($intParams) as $ip) {
            if (preg_match('/(?:wp_kses|sanitize_text_field|sanitize_textarea_field|json_decode)\s*\([^;\n]*[\'"]' . preg_quote($ip, '/') . '[\'"]/i', $body) === 1) {
                unset($intParams[$ip]);
            }
        }
    }

    $sink = null;
    if ($isNoprivSurface && $requiresCap === 0 && $body !== '') {
        if (preg_match('/\$wpdb->query\s*\([^;\n]*\$_(?:GET|POST|REQUEST)/i', $body) === 1 && !str_contains($body, '->prepare(')) {
            $sink = 'unprepared_wpdb_query';
        } elseif (preg_match('/\bupdate_option\s*\([^;\n]*\$_(?:GET|POST|REQUEST)/i', $body) === 1) {
            $sink = 'arbitrary_update_option';
        } elseif (preg_match('/\bfile_put_contents\s*\([^;\n]*\$_(?:GET|POST|REQUEST)/i', $body) === 1) {
            $sink = 'arbitrary_file_write';
        } elseif (preg_match('/\bunserialize\s*\([^;\n]*\$_(?:GET|POST|REQUEST)/i', $body) === 1 && !str_contains($body, 'allowed_classes')) {
            $sink = 'unsafe_unserialize';
        } elseif (preg_match('/\b(?:eval|system|exec|passthru|shell_exec)\s*\([^;\n]*\$_(?:GET|POST|REQUEST)/i', $body) === 1) {
            $sink = 'rce_sink';
        }
    }

    return [
        'surface_kind'      => $kind,
        'route_key'         => $routeKey,
        'http_methods_mask' => $methodMask,
        'requires_cap'      => $requiresCap,
        'cap_names'         => array_values(array_keys($capNames)),
        'requires_nonce'    => $requiresNonce,
        'payload_flags'     => $payloadFlags,
        'complex_fields'    => array_values(array_keys($complexFields)),
        'int_only_params'   => array_values(array_keys($intParams)),
        'slug_only_params'  => array_values(array_keys($slugParams)),
        'dangerous_sink'    => $sink,
    ];
}
