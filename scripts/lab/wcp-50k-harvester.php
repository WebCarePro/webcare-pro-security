#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * WebCare Pro Security & Firewall (v0.0.1) — Project 50K In-RAM Harvester & SQLite WAL Warehouse
 *
 * Ingests:
 *   1. Existing local WP.org corpus directories (`--local-dirs=/opt/wcp-lab/corpus`)
 *   2. Commercial/premium plugin & theme ZIP archives (`--commercial-zips=/opt/wcp-lab/corpus-premium-gpl`)
 *   3. Remote WordPress.org Plugin & Theme 1.2 APIs (`--crawl-wporg --max-plugins=40000 --max-themes=10000 --versions-per-pkg=16`)
 *      streaming each ZIP into `/dev/shm/wcp-worker-<id>/pkg.zip` and immediately evicting it
 *      after hashing/AST extraction so ext4 disk space and inodes are never exhausted.
 *
 * Author: Mir Alamin (WebCare Pro)
 */

require_once __DIR__ . '/WcpLabCommon.php';

$opts           = WcpLabCommon::parseArgs($argv);
$warehousePath  = (string) ($opts['warehouse'] ?? '/opt/wcp-lab/warehouse/catalog.sqlite');
$localDirs      = (string) ($opts['local-dirs'] ?? '');
$commercialZips = (string) ($opts['commercial-zips'] ?? '');
$commercialDirs = (string) ($opts['commercial-dirs'] ?? '');
$crawlWpOrg     = !empty($opts['crawl-wporg']);
$browseOpt  = (string) ($opts['browse'] ?? 'popular');
$browseMode = in_array($browseOpt, ['popular', 'updated', 'new'], true)
    ? $browseOpt
    : 'popular';
$maxPlugins       = max(0, (int) ($opts['max-plugins'] ?? 40000));
$maxThemes        = max(0, (int) ($opts['max-themes'] ?? 10000));
$pluginPageStart  = max(1, (int) ($opts['plugin-page-start'] ?? 1));
$themePageStart   = max(1, (int) ($opts['theme-page-start'] ?? 1));
$versionsPerPkg   = max(1, min(16, (int) ($opts['versions-per-pkg'] ?? 12)));
$workers          = max(1, min(24, (int) ($opts['workers'] ?? 12)));
$chunkSize        = max(50, min(2000, (int) ($opts['chunk-size'] ?? 300)));
$featuresOut      = (string) ($opts['features-out'] ?? '/opt/wcp-lab/warehouse/clean-features.ndjson');
$featuresOnly     = !empty($opts['features-only']);
$skipFeatures     = !empty($opts['skip-features']) && !$featuresOnly;
$skipExisting     = !empty($opts['skip-existing']);
$workerMode       = !empty($opts['worker-job']);

WcpLabCommon::assertMinFreeDisk(dirname($warehousePath));

// --- Sub-process Worker Mode ---
if ($workerMode) {
    $jobFile = (string) ($opts['worker-job'] ?? '');
    $outFile = (string) ($opts['worker-out'] ?? '');
    $featOut = (string) ($opts['worker-feat'] ?? '');
    exit(runHarvestWorker($jobFile, $outFile, $featOut, $featuresOnly, $skipFeatures));
}

$t0  = microtime(true);
$pdo = $featuresOnly ? null : WcpLabCommon::openWarehouse($warehousePath);

/** @var list<array<string, mixed>> $jobs */
$jobs = [];

// 1. Discover local extracted corpus directories (/opt/wcp-lab/corpus/{plugins,themes})
if ($localDirs !== '' && is_dir($localDirs)) {
    foreach (['plugins' => 'plugin', 'themes' => 'theme'] as $sub => $ctype) {
        $base = rtrim($localDirs, '/') . '/' . $sub;
        if (!is_dir($base)) {
            continue;
        }
        $entries = scandir($base);
        if (!is_array($entries)) {
            continue;
        }
        foreach ($entries as $slug) {
            if ($slug === '.' || $slug === '..') {
                continue;
            }
            $dir = $base . '/' . $slug;
            if (!is_dir($dir)) {
                continue;
            }
            $jobs[] = [
                'mode'   => 'dir',
                'type'   => $ctype,
                'slug'   => strtolower($slug),
                'source' => 'wporg',
                'path'   => $dir,
            ];
        }
    }
}

// 2. Discover local commercial/premium ZIP archives (/opt/wcp-lab/corpus-premium-gpl/*.zip)
if ($commercialZips !== '' && is_dir($commercialZips)) {
    $zips = glob(rtrim($commercialZips, '/') . '/*.zip');
    if (is_array($zips)) {
        sort($zips, SORT_STRING);
        foreach ($zips as $zipPath) {
            if (!is_file($zipPath)) {
                continue;
            }
            $base = strtolower(basename($zipPath));
            if (str_starts_with($base, 'unzip-first-')) {
                continue;
            }
            $jobs[] = [
                'mode'   => 'zip',
                'type'   => 'auto',
                'slug'   => '',
                'source' => 'commercial',
                'path'   => $zipPath,
            ];
        }
    }
}

// 2B. Discover extracted commercial plugin/theme directories & nested zips (--commercial-dirs=/opt/wcp-lab/corpus-premium-gpl/extracted)
if ($commercialDirs !== '' && is_dir($commercialDirs)) {
    foreach (discoverCommercialExtractedJobs($commercialDirs) as $cJob) {
        $jobs[] = $cJob;
    }
}

// 3. Optional remote WordPress.org Plugin & Theme 1.2 multi-version streaming crawl (/dev/shm ephemeral)
if ($crawlWpOrg) {
    $discovered = discoverWpOrgPackages($maxPlugins, $maxThemes, $versionsPerPkg, $pluginPageStart, $themePageStart, $browseMode);
    foreach ($discovered as $d) {
        $jobs[] = $d;
    }
}

// Skip already-ingested (canonical_id, version_norm) pairs when --skip-existing is set
$skippedExisting = 0;
if ($skipExisting && $pdo !== null && !empty($jobs)) {
    $knownVersions = [];
    $qKnown = $pdo->query('SELECT p.canonical_id, pv.version_norm FROM package_versions pv JOIN packages p ON p.package_id = pv.package_id');
    if ($qKnown !== false) {
        foreach ($qKnown as $row) {
            $knownVersions[strtolower((string) $row['canonical_id']) . '@' . ltrim(trim((string) $row['version_norm']), 'vV')] = true;
        }
    }
    $filtered = [];
    foreach ($jobs as $job) {
        if (($job['mode'] ?? '') === 'wporg_url' && !empty($job['slug']) && !empty($job['version'])) {
            $k = strtolower((string) $job['type'] . ':' . (string) $job['slug']) . '@' . ltrim(trim((string) $job['version']), 'vV');
            if (isset($knownVersions[$k])) {
                $skippedExisting++;
                continue;
            }
        }
        $filtered[] = $job;
    }
    $jobs = $filtered;
}

if (empty($jobs)) {
    if ($skippedExisting > 0) {
        fwrite(STDOUT, sprintf("[wcp-50k-harvester] All %d discovered pkg-versions already exist in warehouse (0 new downloads needed).\n", $skippedExisting));
        exit(0);
    }
    fwrite(STDERR, "No harvest jobs discovered. Pass --local-dirs, --commercial-zips, or --crawl-wporg.\n");
    exit(1);
}

$totalJobs = count($jobs);
$waves     = $featuresOnly ? [$jobs] : array_chunk($jobs, $chunkSize);
$waveTotal = count($waves);
fwrite(STDOUT, sprintf(
    "[wcp-50k-harvester] Discovered %d new ingestion jobs (skipped_existing=%d) across %d wave(s) x %d workers...\n",
    $totalJobs,
    $skippedExisting,
    $waveTotal,
    $workers
));

$shmDir = (is_dir('/dev/shm') && is_writable('/dev/shm') ? '/dev/shm' : sys_get_temp_dir()) . '/wcp-harvest-' . getmypid();
mkdir($shmDir, 0700, true);

$featFp = null;
if (!$skipFeatures) {
    $featDir = dirname($featuresOut);
    if (!is_dir($featDir)) {
        mkdir($featDir, 0755, true);
    }
    $featFp = fopen($featuresOut, 'wb');
}

$stmtUpsertPkg  = null;
$stmtFindPkg    = null;
$stmtFindVer    = null;
$stmtMaxSlot    = null;
$stmtInsVer     = null;
$stmtUpsertFile = null;

if (!$featuresOnly && $pdo !== null) {
    $stmtUpsertPkg = $pdo->prepare(<<<'SQL'
INSERT INTO packages (component_type, slug, canonical_id, shard_hex, source_origin, active_installs, family_group, updated_at_utc)
VALUES (:ctype, :slug, :canon, :shard, :origin, :installs, :family, :ts)
ON CONFLICT(canonical_id) DO UPDATE SET
    active_installs = MAX(packages.active_installs, excluded.active_installs),
    updated_at_utc  = excluded.updated_at_utc
SQL);
    $stmtFindPkg = $pdo->prepare('SELECT package_id, source_origin FROM packages WHERE canonical_id = :canon');
    $stmtFindVer = $pdo->prepare('SELECT slot_index, zip_sha256, total_files FROM package_versions WHERE package_id = :pid AND version_norm = :ver');
    $stmtMaxSlot = $pdo->prepare('SELECT COALESCE(MAX(slot_index), -1) FROM package_versions WHERE package_id = :pid');
    $stmtInsVer  = $pdo->prepare(<<<'SQL'
INSERT INTO package_versions (package_id, version_norm, slot_index, zip_sha256, total_files, exec_files, ingested_at_utc)
VALUES (:pid, :ver, :slot, :zsha, :total, :exec, :ts)
SQL);
    $stmtUpsertFile = $pdo->prepare(<<<'SQL'
INSERT INTO package_unique_files (package_id, rel_path, path_hash64, content_hash128, version_mask, flags, ast_skeleton64)
VALUES (:pid, :rel, :ph64, :ch128, :mask, :flags, :skel)
ON CONFLICT(package_id, rel_path, content_hash128) DO UPDATE SET
    version_mask   = (package_unique_files.version_mask | excluded.version_mask),
    flags          = excluded.flags,
    ast_skeleton64 = COALESCE(excluded.ast_skeleton64, package_unique_files.ast_skeleton64)
SQL);
}

$ingestedPkgs  = 0;
$ingestedFiles = 0;
$featLines     = 0;
$now           = time();

foreach ($waves as $waveIdx => $waveJobs) {
    // Partition this wave's jobs round-robin across workers
    $shards = array_fill(0, $workers, []);
    foreach ($waveJobs as $idx => $job) {
        $shards[$idx % $workers][] = $job;
    }

    $procs = [];
    for ($w = 0; $w < $workers; $w++) {
        if (empty($shards[$w])) {
            continue;
        }
        $jobFile  = $shmDir . "/jobs_{$w}.json";
        $outFile  = $shmDir . "/out_{$w}.ndjson";
        $featFile = $shmDir . "/feat_{$w}.ndjson";
        @unlink($outFile);
        @unlink($featFile);
        file_put_contents($jobFile, json_encode($shards[$w], JSON_UNESCAPED_SLASHES));

        $cmd = sprintf(
            '%s %s --warehouse=%s --worker-job=%s --worker-out=%s --worker-feat=%s%s%s',
            escapeshellarg(PHP_BINARY),
            escapeshellarg(__FILE__),
            escapeshellarg($warehousePath),
            escapeshellarg($jobFile),
            escapeshellarg($outFile),
            escapeshellarg($featFile),
            $featuresOnly ? ' --features-only' : '',
            $skipFeatures ? ' --skip-features' : ''
        );
        $proc = proc_open($cmd, [0 => ['pipe', 'r'], 1 => STDOUT, 2 => STDERR], $pipes);
        if (is_resource($proc)) {
            fclose($pipes[0]);
            $procs[$w] = ['proc' => $proc, 'job' => $jobFile, 'out' => $outFile, 'feat' => $featFile];
        }
    }

    $workerFailure = count($procs) !== count(array_filter($shards));
    foreach ($procs as $w => $p) {
        $rc = proc_close($p['proc']);
        if ($rc !== 0) {
            $workerFailure = true;
            fwrite(STDERR, "[wcp-50k-harvester] Wave " . ($waveIdx + 1) . " worker {$w} exited with status {$rc}\n");
        }
    }

    if ($workerFailure) {
        throw new RuntimeException('Inventory worker failed. No memberships from this wave were imported.');
    }

    if ($featuresOnly) {
        foreach ($procs as $p) {
            if (is_file($p['feat']) && is_resource($featFp)) {
                $r = fopen($p['feat'], 'rb');
                if (is_resource($r)) {
                    while (($ln = fgets($r)) !== false) {
                        fwrite($featFp, $ln);
                        $featLines++;
                    }
                    fclose($r);
                }
            }
            @unlink($p['job']);
            @unlink($p['out']);
            @unlink($p['feat']);
        }
        continue;
    }

    if ($pdo === null) {
        continue;
    }

    $waveIngested = 0;
    $pdo->beginTransaction();
    $batchCounter = 0;

    foreach ($procs as $p) {
        if (!$skipFeatures && is_file($p['feat']) && is_resource($featFp)) {
            $r = fopen($p['feat'], 'rb');
            if (is_resource($r)) {
                stream_copy_to_stream($r, $featFp);
                fclose($r);
            }
        }
        if (is_file($p['out'])) {
            $fh = fopen($p['out'], 'rb');
            if (is_resource($fh)) {
                while (($line = fgets($fh)) !== false) {
                    $line = trim($line);
                    if ($line === '') {
                        continue;
                    }
                    $rec = json_decode($line, true);
                    if (!is_array($rec) || empty($rec['slug']) || empty($rec['version'])) {
                        throw new RuntimeException('Invalid worker inventory. Rebuild the affected snapshot.');
                    }
                    $ctype  = ($rec['type'] === 'theme') ? 'theme' : 'plugin';
                    $slug   = strtolower((string) $rec['slug']);
                    $canon  = $ctype . ':' . $slug;
                    $shard  = substr(hash('sha256', $canon), 0, 3);
                    $family = WcpLabCommon::normalizeFamilySlug($slug);

                    $stmtUpsertPkg->execute([
                        ':ctype'    => $ctype,
                        ':slug'     => $slug,
                        ':canon'    => $canon,
                        ':shard'    => $shard,
                        ':origin'   => (string) ($rec['source'] ?? 'wporg'),
                        ':installs' => (int) ($rec['active_installs'] ?? 0),
                        ':family'   => $family,
                        ':ts'       => $now,
                    ]);
                    $stmtFindPkg->execute([':canon' => $canon]);
                    $package = $stmtFindPkg->fetch(PDO::FETCH_ASSOC);
                    $pid = (int) ($package['package_id'] ?? 0);
                    if ($pid <= 0 || $package['source_origin'] !== (string) ($rec['source'] ?? 'wporg')) {
                        throw new RuntimeException('Conflicting catalog origin. Isolate the input and review its provenance.');
                    }

                    $verNorm = ltrim(trim((string) $rec['version']), 'vV');
                    $stmtFindVer->execute([':pid' => $pid, ':ver' => $verNorm]);
                    $existing = $stmtFindVer->fetch(PDO::FETCH_ASSOC);
                    $digest = (string) ($rec['zip_sha256'] ?? '');
                    if (!preg_match('/^[a-f0-9]{64}$/D', $digest) || trim($digest, '0') === ''
                        || !is_array($rec['files'] ?? null) || count($rec['files']) !== ($rec['total_files'] ?? null)) {
                        throw new RuntimeException('Incomplete catalog version. Stop before merging any memberships.');
                    }
                    $zipShaBin = hex2bin($digest);
                    if ($existing !== false) {
                        // A version slot is immutable. OR-ing different inventories into it retains stale files.
                        if (!hash_equals((string) $existing['zip_sha256'], $zipShaBin)
                            || (int) $existing['total_files'] !== $rec['total_files']) {
                            throw new RuntimeException('Conflicting content for an existing release. Reconcile it in a separate snapshot.');
                        }
                        ++$skippedExisting;
                        continue;
                    }
                    $stmtMaxSlot->execute([':pid' => $pid]);
                    $slot = ((int) $stmtMaxSlot->fetchColumn()) + 1;
                    if ($slot > 15) {
                        throw new RuntimeException('No free version slot. Start a separate snapshot.');
                    }
                    $stmtInsVer->execute([
                        ':pid'   => $pid,
                        ':ver'   => $verNorm,
                        ':slot'  => $slot,
                        ':zsha'  => $zipShaBin,
                        ':total' => (int) ($rec['total_files'] ?? 0),
                        ':exec'  => (int) ($rec['exec_files'] ?? 0),
                        ':ts'    => $now,
                    ]);

                    $maskBit = 1 << $slot;
                    $seenPaths = [];
                    foreach ($rec['files'] as $fe) {
                        $rel = (string) ($fe['rel'] ?? '');
                        if ($rel === '' || isset($seenPaths[$rel]) || !preg_match('/^[a-f0-9]{32}$/D', (string) ($fe['ch128'] ?? ''))
                            || ($fe['ph64'] ?? '') !== substr(hash('sha256', strtolower($rel)), 0, 16)) {
                            throw new RuntimeException('Duplicate or invalid file identity. Review the source listing.');
                        }
                        $seenPaths[$rel] = true;
                        $ph64 = hex2bin($fe['ph64']);
                        $ch128 = hex2bin($fe['ch128']);
                        $skel = (!empty($fe['skel']) && is_string($fe['skel'])) ? (hex2bin($fe['skel']) ?: null) : null;
                        $stmtUpsertFile->execute([
                            ':pid'   => $pid,
                            ':rel'   => (string) $fe['rel'],
                            ':ph64'  => $ph64,
                            ':ch128' => $ch128,
                            ':mask'  => $maskBit,
                            ':flags' => (int) $fe['flags'],
                            ':skel'  => $skel,
                        ]);
                        $ingestedFiles++;
                    }

                    unset($seenPaths);
                    $ingestedPkgs++;
                    $waveIngested++;
                    $batchCounter++;
                    if ($batchCounter >= 150) {
                        $pdo->commit();
                        $pdo->beginTransaction();
                        $batchCounter = 0;
                    }
                }
                fclose($fh);
            }
        }
        // Immediately reclaim /dev/shm after each worker file merges
        @unlink($p['job']);
        @unlink($p['out']);
        @unlink($p['feat']);
    }

    if ($pdo->inTransaction()) {
        $pdo->commit();
    }

    if ($waveTotal > 1) {
        $wPkgs = (int) $pdo->query('SELECT COUNT(*) FROM packages')->fetchColumn();
        $wVers = (int) $pdo->query('SELECT COUNT(*) FROM package_versions')->fetchColumn();
        fwrite(STDOUT, sprintf(
            "[wcp-50k-harvester] Wave %d/%d committed (+%d pkg-versions, elapsed=%.1fs) | Warehouse: packages=%d versions=%d\n",
            $waveIdx + 1,
            $waveTotal,
            $waveIngested,
            microtime(true) - $t0,
            $wPkgs,
            $wVers
        ));
    }
}

if (is_resource($featFp)) {
    fclose($featFp);
}

// Cleanup /dev/shm scratch
foreach (glob($shmDir . '/*') ?: [] as $f) {
    @unlink($f);
}
@rmdir($shmDir);

if ($featuresOnly) {
    fwrite(STDOUT, sprintf(
        "[wcp-50k-harvester] FEATURES-ONLY DONE in %.2fs | FeatureRows=%d -> %s\n",
        microtime(true) - $t0,
        $featLines,
        $featuresOut
    ));
    exit(0);
}

$pkgCount = (int) $pdo->query('SELECT COUNT(*) FROM packages')->fetchColumn();
$verCount = (int) $pdo->query('SELECT COUNT(*) FROM package_versions')->fetchColumn();
$ufCount  = (int) $pdo->query('SELECT COUNT(*) FROM package_unique_files')->fetchColumn();

fwrite(STDOUT, sprintf(
    "[wcp-50k-harvester] DONE in %.2fs | Ingested=%d pkg-versions (%d file entries) | Warehouse Totals: packages=%d versions=%d unique_files=%d\n",
    microtime(true) - $t0,
    $ingestedPkgs,
    $ingestedFiles,
    $pkgCount,
    $verCount,
    $ufCount
));
exit(0);

/**
 * Worker process: process assigned local dirs, commercial zips, or ephemeral /dev/shm WP.org zips.
 */
function runHarvestWorker(string $jobFile, string $outFile, string $featFile, bool $featuresOnly = false, bool $skipFeatures = false): int {
    $jobs = json_decode((string) file_get_contents($jobFile), true);
    if (!is_array($jobs)) {
        return 1;
    }

    $outFp  = $featuresOnly ? null : fopen($outFile, 'wb');
    $featFp = $skipFeatures ? null : fopen($featFile, 'wb');
    if ((!$featuresOnly && !is_resource($outFp)) || (!$skipFeatures && !is_resource($featFp))) {
        return 2;
    }

    $shmTmp = (is_dir('/dev/shm') && is_writable('/dev/shm') ? '/dev/shm' : sys_get_temp_dir())
        . '/wcp-zip-' . getmypid() . '.zip';

    foreach ($jobs as $job) {
        $mode = (string) ($job['mode'] ?? '');
        $res  = null;
        if ($mode === 'dir') {
            $res = processLocalDirectory($job, $featFp, $featuresOnly, $skipFeatures);
        } elseif ($mode === 'zip') {
            $res = processZipArchive((string) $job['path'], $job, $featFp, $featuresOnly, $skipFeatures);
        } elseif ($mode === 'wporg_url') {
            $url = (string) ($job['url'] ?? '');
            if ($url !== '' && downloadToShm($url, $shmTmp)) {
                try {
                    $res = processZipArchive($shmTmp, $job, $featFp, $featuresOnly, $skipFeatures);
                } finally {
                    @unlink($shmTmp);
                }
            }
        }

        if (!$featuresOnly && is_resource($outFp) && is_array($res) && !empty($res['files'])) {
            $line = json_encode($res, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n";
            if (fwrite($outFp, $line) !== strlen($line)) {
                return 1;
            }
            unset($line);
        }
    }

    if (is_resource($outFp)) {
        fclose($outFp);
    }
    if (is_resource($featFp)) {
        fclose($featFp);
    }
    @unlink($shmTmp);
    return 0;
}

/**
 * @param array<string, mixed> $job
 * @param resource|null        $featFp
 * @return array<string, mixed>|null
 */
function processLocalDirectory(array $job, $featFp, bool $featuresOnly = false, bool $skipFeatures = false): ?array {
    $dir   = rtrim(str_replace('\\', '/', (string) $job['path']), '/');
    $ctype = (string) $job['type'];
    $slug  = strtolower((string) $job['slug']);
    if (!is_dir($dir)) {
        return null;
    }

    $version    = detectVersionFromDirectory($dir, $ctype, $slug);
    $files      = [];
    $totalFiles = 0;
    $execFiles  = 0;
    $family     = WcpLabCommon::normalizeFamilySlug($slug);
    $sampled    = 0;

    try {
        $it = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS)
        );
        foreach ($it as $item) {
            if ($item->isLink() || !$item->isFile()) {
                continue;
            }
            $abs = str_replace('\\', '/', $item->getPathname());
            $rel = ltrim(substr($abs, strlen($dir) + 1), '/');
            if ($rel === '' || str_contains($rel, '../') || str_starts_with($rel, '.git/')) {
                continue;
            }
            $size = $item->getSize();
            if ($size > 10485760) {
                continue;
            }
            $relLower = strtolower($rel);
            $ext = strtolower((string) pathinfo($relLower, PATHINFO_EXTENSION));
            if ($featuresOnly && ($ext !== 'php' || $size > 524288)) {
                continue;
            }
            $content = @file_get_contents($abs);
            if (!is_string($content)) {
                continue;
            }

            $h       = WcpLabCommon::hashContentCanonical($content, $relLower);
            $ph64    = substr(hash('sha256', $relLower, true), 0, 8);
            $skelHex = null;

            if ($ext === 'php' && $size <= 524288 && str_contains($content, '<?')) {
                $vPath = "/var/www/html/wp-content/{$ctype}s/{$slug}/{$rel}";
                $ctx   = \WebCareProScanner\Scanner\ParsedFileContext::fromContent($vPath, $content);
                if (!$featuresOnly) {
                    $skel = $ctx->computeAstSkeletonHash64();
                    if (strlen($skel) === 8) {
                        $skelHex = bin2hex($skel);
                    }
                }

                // Export feature rows for hard-negative candidates + stratified clean baseline (capped per package)
                if (!$skipFeatures && is_resource($featFp)) {
                    $interesting = preg_match('/\b(?:eval|assert|system|exec|passthru|shell_exec|call_user_func|base64_decode|gzinflate|file_put_contents|unserialize|ReflectionFunction|wp_insert_user)\s*\(|\$_(?:GET|POST|REQUEST|COOKIE)/i', $content) === 1;
                    if ($interesting || ($sampled < 2 && $ctx->nonTriviaTokenCount >= 25)) {
                        $extRes = WcpLabCommon::extractOfflineFeatureVector36($vPath, $content);
                        if ($extRes['synthetic_hit'] || $sampled < 2) {
                            $sampled++;
                            fwrite($featFp, json_encode([
                                'label'   => 0,
                                'family'  => $family,
                                'slug'    => $slug,
                                'rel'     => $rel,
                                'ch128'   => bin2hex($h['hash128']),
                                'vector'  => $extRes['vector'],
                            ], JSON_UNESCAPED_SLASHES) . "\n");
                        }
                    }
                }
            }
            if ($featuresOnly) {
                continue;
            }

            $files[] = [
                'rel'   => $rel,
                'ph64'  => bin2hex($ph64),
                'ch128' => bin2hex($h['hash128']),
                'flags' => $h['flags'],
                'skel'  => $skelHex,
            ];
            $totalFiles++;
            if ($h['is_exec']) {
                $execFiles++;
            }
        }
    } catch (\Throwable $e) {
        return null;
    }

    // Directory identity is case-sensitive and independent of filesystem enumeration order.
    usort($files, static fn(array $a, array $b): int => strcmp($a['rel'], $b['rel']));
    $hashCtx = hash_init('sha256');
    foreach ($files as $file) {
        hash_update($hashCtx, pack('N', strlen($file['rel'])) . $file['rel'] . hex2bin($file['ch128']));
    }

    return [
        'type'            => $ctype,
        'slug'            => $slug,
        'version'         => $version,
        'source'          => (string) ($job['source'] ?? 'wporg'),
        'active_installs' => (int) ($job['active_installs'] ?? 0),
        'zip_sha256'      => hash_final($hashCtx),
        'total_files'     => $totalFiles,
        'exec_files'      => $execFiles,
        'files'           => $files,
    ];
}

/**
 * Process a `.zip` archive strictly in RAM via `\ZipArchive` without writing extracted files to disk.
 *
 * @param array<string, mixed> $job
 * @param resource             $featFp
 * @return array<string, mixed>|null
 */
function processZipArchive(string $zipPath, array $job, $featFp, bool $featuresOnly = false, bool $skipFeatures = false): ?array {
    if (!is_file($zipPath) || !class_exists('\ZipArchive')) {
        return null;
    }
    $zip = new \ZipArchive();
    if ($zip->open($zipPath) !== true) {
        return null;
    }

    $zipSha256  = hash_file('sha256', $zipPath) ?: str_repeat('00', 32);
    $topFolders = [];
    $entryCount = $zip->numFiles;

    for ($i = 0; $i < $entryCount; $i++) {
        $name = str_replace('\\', '/', (string) $zip->getNameIndex($i));
        if ($name === '' || str_starts_with($name, '__MACOSX/')) {
            continue;
        }
        $first = explode('/', ltrim($name, '/'), 2)[0];
        if ($first !== '' && $first !== '.') {
            $topFolders[$first] = ($topFolders[$first] ?? 0) + 1;
        }
    }

    $stripPrefix = '';
    if (count($topFolders) === 1) {
        $onlyTop = (string) array_key_first($topFolders);
        if (!str_ends_with(strtolower($onlyTop), '.php')) {
            $stripPrefix = $onlyTop . '/';
        }
    }

    $ctype   = (string) ($job['type'] ?? 'auto');
    $slug    = strtolower((string) ($job['slug'] ?? ''));
    $version = ltrim(trim((string) ($job['version'] ?? '')), 'vV');

    if ($slug === '' && $stripPrefix !== '') {
        $slug = strtolower(rtrim($stripPrefix, '/'));
    }
    if ($slug === '') {
        $base = strtolower(pathinfo($zipPath, PATHINFO_FILENAME));
        $slug = (string) preg_replace('/[._-]\d+(?:\.\d+)+.*$/', '', $base);
    }

    $detectedType = ($ctype === 'plugin' || $ctype === 'theme') ? $ctype : 'plugin';
    $detectedVer  = $version;

    // First pass for metadata if auto-detecting commercial zips
    if ($ctype === 'auto' || $detectedVer === '') {
        for ($i = 0; $i < $entryCount; $i++) {
            $rawName = str_replace('\\', '/', (string) $zip->getNameIndex($i));
            if ($rawName === '' || str_ends_with($rawName, '/') || str_starts_with($rawName, '__MACOSX/')) {
                continue;
            }
            $rel = ($stripPrefix !== '' && str_starts_with($rawName, $stripPrefix))
                ? substr($rawName, strlen($stripPrefix))
                : ltrim($rawName, '/');
            if (str_contains($rel, '/')) {
                continue;
            }
            $relLow = strtolower($rel);
            if ($relLow === 'style.css') {
                $head = (string) $zip->getFromIndex($i, 8192);
                if (preg_match('/^\s*\*?\s*Theme\s+Name\s*:/mi', $head) === 1) {
                    $detectedType = 'theme';
                    if ($detectedVer === '' && preg_match('/^\s*\*?\s*Version\s*:\s*([^\r\n]+)/mi', $head, $vm) === 1) {
                        $detectedVer = normalizeHeaderVersion($vm[1]);
                    }
                    break;
                }
            } elseif (str_ends_with($relLow, '.php')) {
                $head = (string) $zip->getFromIndex($i, 8192);
                if (preg_match('/^\s*\*?\s*Plugin\s+Name\s*:/mi', $head) === 1) {
                    $detectedType = 'plugin';
                    if ($detectedVer === '' && preg_match('/^\s*\*?\s*Version\s*:\s*([^\r\n]+)/mi', $head, $vm) === 1) {
                        $detectedVer = normalizeHeaderVersion($vm[1]);
                    }
                }
            }
        }
    }

    if ($detectedVer === '') {
        if (preg_match('/[._-](\d+\.\d+(?:\.\d+){0,2})/', basename($zipPath), $fm) === 1) {
            $detectedVer = $fm[1];
        } else {
            $detectedVer = '1.0.0';
        }
    }

    $files      = [];
    $totalFiles = 0;
    $execFiles  = 0;
    $family     = WcpLabCommon::normalizeFamilySlug($slug);
    $sampled    = 0;

    for ($i = 0; $i < $entryCount; $i++) {
        $rawName = str_replace('\\', '/', (string) $zip->getNameIndex($i));
        if ($rawName === '' || str_ends_with($rawName, '/') || str_starts_with($rawName, '__MACOSX/')) {
            continue;
        }
        $rel = ($stripPrefix !== '' && str_starts_with($rawName, $stripPrefix))
            ? substr($rawName, strlen($stripPrefix))
            : ltrim($rawName, '/');
        if ($rel === '' || str_contains($rel, '../') || str_starts_with($rel, '/') || preg_match('/[\x00-\x1f]/', $rel) === 1) {
            continue;
        }
        $stat = $zip->statIndex($i);
        $fSize = is_array($stat) ? (int) ($stat['size'] ?? 0) : 0;
        if ($fSize > 10485760) {
            continue;
        }
        $relLower = strtolower($rel);
        $ext      = strtolower((string) pathinfo($relLower, PATHINFO_EXTENSION));
        if ($featuresOnly && ($ext !== 'php' || $fSize > 524288)) {
            continue;
        }
        $content = $zip->getFromIndex($i);
        if (!is_string($content)) {
            continue;
        }

        $h       = WcpLabCommon::hashContentCanonical($content, $relLower);
        $ph64    = substr(hash('sha256', $relLower, true), 0, 8);
        $skelHex = null;

        if ($ext === 'php' && strlen($content) <= 524288 && str_contains($content, '<?')) {
            $vPath = "/var/www/html/wp-content/{$detectedType}s/{$slug}/{$rel}";
            $ctx   = \WebCareProScanner\Scanner\ParsedFileContext::fromContent($vPath, $content);
            if (!$featuresOnly) {
                $skel = $ctx->computeAstSkeletonHash64();
                if (strlen($skel) === 8) {
                    $skelHex = bin2hex($skel);
                }
            }
            if (!$skipFeatures && is_resource($featFp)) {
                $interesting = preg_match('/\b(?:eval|assert|system|exec|passthru|shell_exec|call_user_func|base64_decode|gzinflate|file_put_contents|unserialize|ReflectionFunction|wp_insert_user)\s*\(|\$_(?:GET|POST|REQUEST|COOKIE)/i', $content) === 1;
                if ($interesting || ($sampled < 2 && $ctx->nonTriviaTokenCount >= 25)) {
                    $extRes = WcpLabCommon::extractOfflineFeatureVector36($vPath, $content);
                    if ($extRes['synthetic_hit'] || $sampled < 2) {
                        $sampled++;
                        fwrite($featFp, json_encode([
                            'label'  => 0,
                            'family' => $family,
                            'slug'   => $slug,
                            'rel'    => $rel,
                            'ch128'  => bin2hex($h['hash128']),
                            'vector' => $extRes['vector'],
                        ], JSON_UNESCAPED_SLASHES) . "\n");
                    }
                }
            }
        }
        if ($featuresOnly) {
            continue;
        }

        $files[] = [
            'rel'   => $rel,
            'ph64'  => bin2hex($ph64),
            'ch128' => bin2hex($h['hash128']),
            'flags' => $h['flags'],
            'skel'  => $skelHex,
        ];
        $totalFiles++;
        if ($h['is_exec']) {
            $execFiles++;
        }
    }

    $zip->close();

    return [
        'type'            => $detectedType,
        'slug'            => $slug,
        'version'         => $detectedVer,
        'source'          => (string) ($job['source'] ?? 'commercial'),
        'active_installs' => (int) ($job['active_installs'] ?? 0),
        'zip_sha256'      => $zipSha256,
        'total_files'     => $totalFiles,
        'exec_files'      => $execFiles,
        'files'           => $files,
    ];
}

function detectVersionFromDirectory(string $dir, string $ctype, string $slug): string {
    if ($ctype === 'theme') {
        $style = $dir . '/style.css';
        if (is_file($style)) {
            $head = (string) @file_get_contents($style, false, null, 0, 8192);
            if (preg_match('/^\s*\*?\s*Version\s*:\s*([^\r\n]+)/mi', $head, $m) === 1) {
                return normalizeHeaderVersion($m[1]);
            }
        }
    } else {
        $candidates = glob($dir . '/*.php') ?: [];
        // Prefer <slug>.php first
        usort($candidates, static function (string $a, string $b) use ($slug): int {
            $aMatch = (strtolower(basename($a)) === $slug . '.php') ? 0 : 1;
            $bMatch = (strtolower(basename($b)) === $slug . '.php') ? 0 : 1;
            return $aMatch <=> $bMatch;
        });
        foreach ($candidates as $php) {
            $head = (string) @file_get_contents($php, false, null, 0, 8192);
            if (preg_match('/^\s*\*?\s*Plugin\s+Name\s*:/mi', $head) === 1 && preg_match('/^\s*\*?\s*Version\s*:\s*([^\r\n]+)/mi', $head, $m) === 1) {
                return normalizeHeaderVersion($m[1]);
            }
        }
        $readme = $dir . '/readme.txt';
        if (is_file($readme)) {
            $head = (string) @file_get_contents($readme, false, null, 0, 4096);
            if (preg_match('/^\s*Stable\s+tag\s*:\s*([^\r\n]+)/mi', $head, $m) === 1) {
                $st = normalizeHeaderVersion($m[1]);
                if ($st !== '' && strtolower($st) !== 'trunk') {
                    return $st;
                }
            }
        }
    }
    return '1.0.0';
}

function normalizeHeaderVersion(string $raw): string {
    $v = trim($raw);
    $v = (string) preg_replace('/\s.*$/', '', $v);
    $v = ltrim($v, 'vV');
    return $v !== '' ? $v : '1.0.0';
}

/**
 * Recursively discover genuine commercial plugin/theme directories and nested release ZIPs inside
 * `/opt/wcp-lab/corpus-premium-gpl/extracted` (handling `somepluginspro`, `unzip-*`, and `*-wp-package`).
 *
 * @return list<array<string, mixed>>
 */
function discoverCommercialExtractedJobs(string $rootDir, int $depth = 0): array {
    $jobs = [];
    if ($depth > 4 || !is_dir($rootDir)) {
        return $jobs;
    }

    $entries = scandir($rootDir);
    if (!is_array($entries)) {
        return $jobs;
    }

    foreach ($entries as $entry) {
        if ($entry === '.' || $entry === '..' || $entry === '__MACOSX' || str_starts_with($entry, '.')) {
            continue;
        }
        $entryLow = strtolower($entry);
        if (in_array($entryLow, ['documentation', 'licensing', 'licences', 'importer', 'sidebar-generator'], true)) {
            continue;
        }
        $full = rtrim($rootDir, '/') . '/' . $entry;
        if (is_file($full) && str_ends_with($entryLow, '.zip')) {
            // Skip duplicate nested ZIPs when their unpacked sibling directory is already present.
            $stem      = substr($entry, 0, -4);
            $alphaStem = strtolower((string) preg_replace('/[._-]\d.*$/', '', $stem));
            $hasSiblingDir = is_dir($rootDir . '/' . $stem)
                || ($alphaStem !== '' && (is_dir($rootDir . '/' . $alphaStem) || (is_dir($rootDir . '/LayerSlider') && str_contains($alphaStem, 'layerslider'))));
            if ($depth > 0 && $hasSiblingDir) {
                continue;
            }
            if ($depth === 0) {
                continue;
            }
            $jobs[] = [
                'mode'   => 'zip',
                'type'   => 'auto',
                'slug'   => '',
                'source' => 'commercial',
                'path'   => $full,
            ];
            continue;
        }
        if (!is_dir($full)) {
            continue;
        }

        // Check if $full itself is a theme root (style.css with Theme Name:)
        $matchedRoot = false;
        $style       = $full . '/style.css';
        if (is_file($style)) {
            $head = (string) @file_get_contents($style, false, null, 0, 8192);
            if (preg_match('/^\s*\*?\s*Theme\s+Name\s*:/mi', $head) === 1) {
                $jobs[] = [
                    'mode'   => 'dir',
                    'type'   => 'theme',
                    'slug'   => $entryLow,
                    'source' => 'commercial',
                    'path'   => $full,
                ];
                $matchedRoot = true;
            }
        }

        // Check if $full itself is a plugin root (*.php with Plugin Name:)
        if (!$matchedRoot) {
            foreach (glob($full . '/*.php') ?: [] as $php) {
                $head = (string) @file_get_contents($php, false, null, 0, 8192);
                if (preg_match('/^\s*\*?\s*Plugin\s+Name\s*:/mi', $head) === 1) {
                    $jobs[] = [
                        'mode'   => 'dir',
                        'type'   => 'plugin',
                        'slug'   => $entryLow,
                        'source' => 'commercial',
                        'path'   => $full,
                    ];
                    $matchedRoot = true;
                    break;
                }
            }
        }

        if ($matchedRoot) {
            // Also inspect bundled plugin/child-theme containers inside theme/plugin packages (e.g., salient/plugins, woodmart/inc/plugins).
            foreach (['plugins', 'bundled-plugins', 'inc/plugins'] as $bundleSub) {
                $bundleDir = $full . '/' . $bundleSub;
                if (is_dir($bundleDir)) {
                    foreach (discoverCommercialExtractedJobs($bundleDir, $depth + 1) as $subJob) {
                        $jobs[] = $subJob;
                    }
                }
            }
            continue;
        }

        // Otherwise descend into wrapper directory (e.g., unzip-first-*, *-wp-package, Plugins)
        foreach (discoverCommercialExtractedJobs($full, $depth + 1) as $subJob) {
            $jobs[] = $subJob;
        }
    }

    return $jobs;
}

/**
 * Query WordPress.org Plugin & Theme 1.2 APIs and select up to 16 stable tags (Latest-12 + 4 Major-LTS).
 *
 * @return list<array<string, mixed>>
 */
function discoverWpOrgPackages(int $maxPlugins, int $maxThemes, int $versionsPerPkg, int $pluginPageStart = 1, int $themePageStart = 1, string $browseMode = 'popular'): array {
    $jobs = [];
    $ctx  = stream_context_create([
        'http' => [
            'timeout'    => 15,
            'user_agent' => 'WebCarePro-50K-LabHarvester/0.0.1',
        ],
    ]);

    // Plugins
    $seenPlugins = [];
    $pages       = $maxPlugins > 0 ? (int) ceil($maxPlugins / 250) : 0;
    $lastPPage   = $pluginPageStart + $pages - 1;
    for ($page = $pluginPageStart; $page <= $lastPPage && count($seenPlugins) < $maxPlugins; $page++) {
        $url = "https://api.wordpress.org/plugins/info/1.2/?action=query_plugins&request[browse]={$browseMode}&request[per_page]=250&request[page]={$page}&request[fields][versions]=1&request[fields][active_installs]=1&request[fields][sections]=0&request[fields][description]=0";
        $raw = @file_get_contents($url, false, $ctx);
        if (!is_string($raw) || $raw === '') {
            break;
        }
        $dec = json_decode($raw, true);
        if (!is_array($dec) || empty($dec['plugins']) || !is_array($dec['plugins'])) {
            break;
        }
        foreach ($dec['plugins'] as $p) {
            if (count($seenPlugins) >= $maxPlugins) {
                break;
            }
            $slug = strtolower(trim((string) ($p['slug'] ?? '')));
            if ($slug === '' || isset($seenPlugins[$slug])) {
                continue;
            }
            $seenPlugins[$slug] = true;
            $installs = (int) ($p['active_installs'] ?? 0);
            $versions = is_array($p['versions'] ?? null) ? $p['versions'] : [];
            $selected = selectStableVersions($versions, $versionsPerPkg);
            foreach ($selected as $ver => $dlUrl) {
                $jobs[] = [
                    'mode'            => 'wporg_url',
                    'type'            => 'plugin',
                    'slug'            => $slug,
                    'version'         => $ver,
                    'url'             => $dlUrl,
                    'source'          => 'wporg',
                    'active_installs' => $installs,
                ];
            }
        }
    }

    // Themes
    $seenThemes = [];
    $tPages     = $maxThemes > 0 ? (int) ceil($maxThemes / 250) : 0;
    $lastTPage  = $themePageStart + $tPages - 1;
    for ($page = $themePageStart; $page <= $lastTPage && count($seenThemes) < $maxThemes; $page++) {
        $url = "https://api.wordpress.org/themes/info/1.2/?action=query_themes&request[browse]={$browseMode}&request[per_page]=250&request[page]={$page}&request[fields][versions]=1&request[fields][active_installs]=1&request[fields][sections]=0&request[fields][description]=0";
        $raw = @file_get_contents($url, false, $ctx);
        if (!is_string($raw) || $raw === '') {
            break;
        }
        $dec = json_decode($raw, true);
        if (!is_array($dec) || empty($dec['themes']) || !is_array($dec['themes'])) {
            break;
        }
        foreach ($dec['themes'] as $th) {
            if (count($seenThemes) >= $maxThemes) {
                break;
            }
            $slug = strtolower(trim((string) ($th['slug'] ?? '')));
            if ($slug === '' || isset($seenThemes[$slug])) {
                continue;
            }
            $seenThemes[$slug] = true;
            $installs = (int) ($th['active_installs'] ?? 0);
            $versions = is_array($th['versions'] ?? null) ? $th['versions'] : [];
            if (empty($versions) && !empty($th['version']) && !empty($th['download_link'])) {
                $versions[(string) $th['version']] = (string) $th['download_link'];
            }
            $selected = selectStableVersions($versions, $versionsPerPkg);
            foreach ($selected as $ver => $dlUrl) {
                $jobs[] = [
                    'mode'            => 'wporg_url',
                    'type'            => 'theme',
                    'slug'            => $slug,
                    'version'         => $ver,
                    'url'             => $dlUrl,
                    'source'          => 'wporg',
                    'active_installs' => $installs,
                ];
            }
        }
    }

    return $jobs;
}

/**
 * Select up to `$limit` stable semantic versions (latest tags + highest patch of prior major branches).
 *
 * @param array<string, string> $versionsMap
 * @return array<string, string>
 */
function selectStableVersions(array $versionsMap, int $limit): array {
    $stable = [];
    foreach ($versionsMap as $ver => $url) {
        if (!is_string($ver) || !is_string($url) || !str_starts_with($url, 'https://')) {
            continue;
        }
        $vLow = strtolower(trim($ver));
        if ($vLow === 'trunk' || preg_match('/(?:alpha|beta|rc|dev)/i', $vLow) === 1 || preg_match('/\A\d+(?:\.\d+)*\z/', ltrim($vLow, 'v')) !== 1) {
            continue;
        }
        $stable[ltrim($vLow, 'v')] = $url;
    }

    $keys = array_keys($stable);
    usort($keys, static fn(string $a, string $b): int => version_compare($b, $a));

    $selected = [];
    $primaryLimit = min(12, $limit);
    foreach (array_slice($keys, 0, $primaryLimit) as $k) {
        $selected[$k] = $stable[$k];
    }

    if (count($selected) < $limit && count($keys) > $primaryLimit) {
        $seenMajors = [];
        foreach (array_keys($selected) as $sk) {
            $seenMajors[explode('.', $sk, 2)[0]] = true;
        }
        foreach (array_slice($keys, $primaryLimit) as $k) {
            $maj = explode('.', $k, 2)[0];
            if (!isset($seenMajors[$maj])) {
                $seenMajors[$maj] = true;
                $selected[$k]     = $stable[$k];
                if (count($selected) >= $limit) {
                    break;
                }
            }
        }
    }

    return $selected;
}

function downloadToShm(string $url, string $destPath): bool {
    if (!str_starts_with($url, 'https://downloads.wordpress.org/')) {
        return false;
    }
    $ctx = stream_context_create([
        'http' => [
            'timeout'          => 20,
            'follow_location'  => 0,
            'user_agent'       => 'WebCarePro-50K-LabHarvester/0.0.1',
        ],
    ]);
    $in  = @fopen($url, 'rb', false, $ctx);
    if (!is_resource($in)) {
        return false;
    }
    $out = @fopen($destPath, 'wb');
    if (!is_resource($out)) {
        fclose($in);
        return false;
    }
    $copied = 0;
    $max    = 268435456; // 256 MB cap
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
