#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * WebCare Pro Security & Firewall (v0.0.1) — 4,096 `k`-Anonymous `WCPSHRD1` / `WCPPKG1` Shard Compiler
 *
 * Compiles all indexed packages, version slots (`uint16` bitmask), unique file tables, and TLV `0x02`
 * Route Genome profiles from `/opt/wcp-lab/warehouse/catalog.sqlite` into 4,096 offline Ed25519-signed
 * static shards (`staging-pages/v1/shards/{0..f}/{000..fff}.dat`), copies & signs
 * `v1/advisories/advisories-live.json` (`.sig`), generates `.nojekyll` + static `index.html`,
 * and writes + signs `v1/meta.json` (`.sig`) with `shards_merkle_root_sha256`.
 *
 * Author: Mir Alamin (WebCare Pro)
 */

require_once __DIR__ . '/WcpLabCommon.php';
require_once dirname(__DIR__, 2) . '/includes/Scanner/SelectiveIntelSync.php';

use WebCareProScanner\Scanner\SelectiveIntelSync;

$opts           = WcpLabCommon::parseArgs($argv);
$warehousePath  = (string) ($opts['warehouse'] ?? '/opt/wcp-lab/warehouse/catalog.sqlite');
$stagingDir     = rtrim((string) ($opts['staging-dir'] ?? '/opt/wcp-lab/staging-pages'), '/');
$signKeyFile    = (string) ($opts['sign-key-file'] ?? '/opt/wcp-lab/keys/ecosystem-ed25519.secret');
$pubKeyFile     = (string) ($opts['pubkey-file'] ?? '/opt/wcp-lab/keys/ecosystem-ed25519.pub');
$advisorySeed   = (string) ($opts['advisories-in'] ?? dirname(__DIR__, 2) . '/intelligence/advisories-seed.json');
$cafSynPath     = (string) ($opts['caf-in'] ?? '/opt/wcp-lab/warehouse/caf-synthesized.json');
$epoch          = (int) ($opts['epoch'] ?? (int) gmdate('Ymd') . '01');

$t0           = microtime(true);
$skBin        = WcpLabCommon::loadEd25519SecretKey($signKeyFile);
$pubKey       = WcpLabCommon::loadEd25519PublicKey($pubKeyFile);
$pdo          = WcpLabCommon::openWarehouse($warehousePath);
$cafContracts = [];
if ($cafSynPath !== '' && is_file($cafSynPath)) {
    $synDec = json_decode((string) file_get_contents($cafSynPath), true);
    if (is_array($synDec) && is_array($synDec['contracts'] ?? null)) {
        $cafContracts = $synDec['contracts'];
    }
}

$v1Dir       = $stagingDir . '/v1';
$shardsRoot  = $v1Dir . '/shards';
$advDir      = $v1Dir . '/advisories';

foreach ([$stagingDir, $v1Dir, $shardsRoot, $advDir] as $d) {
    if (!is_dir($d)) {
        mkdir($d, 0755, true);
    }
}
for ($h = 0; $h < 16; $h++) {
    $sub = $shardsRoot . '/' . dechex($h);
    if (!is_dir($sub)) {
        mkdir($sub, 0755, true);
    }
}

// 1. Write .nojekyll and minimal zero-JS static index.html
file_put_contents($stagingDir . '/.nojekyll', '');
file_put_contents($stagingDir . '/index.html', "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>WebCare Pro Intelligence CDN</title></head><body><h1>WebCare Pro Security &amp; Firewall — Static Signed Intelligence Feed (v1)</h1><p>All shards and manifests are Ed25519-signed offline by Mir Alamin (WebCare Pro).</p></body></html>\n");

// 2. Copy & Ed25519-sign v1/advisories/advisories-live.json
$advDest = $advDir . '/advisories-live.json';
if (is_file($advisorySeed)) {
    $advBytes = (string) file_get_contents($advisorySeed);
    file_put_contents($advDest, $advBytes);
    file_put_contents($advDest . '.sig', bin2hex(sodium_crypto_sign_detached($advBytes, $skBin)) . "\n");
} else {
    $emptyAdv = json_encode(['snapshot_version' => '0.0.1', 'generated_at' => time(), 'advisories' => []], JSON_PRETTY_PRINT) . "\n";
    file_put_contents($advDest, $emptyAdv);
    file_put_contents($advDest . '.sig', bin2hex(sodium_crypto_sign_detached($emptyAdv, $skBin)) . "\n");
}
$advSha256 = hash_file('sha256', $advDest) ?: '';

// 3. Load packages grouped by 3-hex shard bucket (000..fff)
$stmtPkgs  = $pdo->query('SELECT package_id, component_type, slug, canonical_id, shard_hex FROM packages ORDER BY shard_hex ASC, canonical_id ASC');
$stmtVers  = $pdo->prepare('SELECT version_norm, slot_index, total_files, exec_files FROM package_versions WHERE package_id = :pid ORDER BY slot_index ASC');
$stmtFiles = $pdo->prepare('SELECT path_hash64, content_hash128, version_mask, flags FROM package_unique_files WHERE package_id = :pid');
$stmtRgs   = $pdo->prepare('SELECT version_mask, surface_kind, route_key, int_only_params, slug_only_params FROM route_genomes WHERE package_id = :pid AND (int_only_params != \'[]\' OR slug_only_params != \'[]\')');

/** @var array<string, list<array<string, mixed>>> $byShard */
$byShard       = [];
$totalPackages = 0;
$totalVersions = 0;

foreach ($stmtPkgs->fetchAll() as $pRow) {
    $sh = strtolower((string) $pRow['shard_hex']);
    if (strlen($sh) !== 3) {
        continue;
    }
    $byShard[$sh][] = $pRow;
}

$now          = time();
$merkleCtx    = hash_init('sha256');
$totalBytes   = 0;
$nonEmptySh   = 0;
$digestIndex  = '';

for ($b = 0; $b < 4096; $b++) {
    $shardHex = sprintf('%03x', $b);
    $subdir   = $shardHex[0];
    $pkgItems = [];

    foreach (($byShard[$shardHex] ?? []) as $pRow) {
        $pid   = (int) $pRow['package_id'];
        $ctype = (string) $pRow['component_type'];
        $slug  = (string) $pRow['slug'];
        $canon = (string) $pRow['canonical_id'];

        $stmtVers->execute([':pid' => $pid]);
        $vRows = $stmtVers->fetchAll();
        if (empty($vRows)) {
            continue;
        }

        // Normalize contiguous slot order 0..V-1 and remap bitmask if gaps exist
        $versions  = [];
        $slotMap   = [];
        foreach ($vRows as $newIdx => $vr) {
            if ($newIdx >= 16) {
                break;
            }
            $oldSlot           = (int) $vr['slot_index'];
            $slotMap[$oldSlot] = $newIdx;
            $versions[]        = [
                'version'              => (string) $vr['version_norm'],
                'expected_total_files' => (int) $vr['total_files'],
                'expected_exec_files'  => (int) $vr['exec_files'],
            ];
        }

        $stmtFiles->execute([':pid' => $pid]);
        $files = [];
        foreach ($stmtFiles->fetchAll() as $fr) {
            $oldMask = (int) $fr['version_mask'];
            $newMask = 0;
            foreach ($slotMap as $oldSlot => $newIdx) {
                if (($oldMask & (1 << $oldSlot)) !== 0) {
                    $newMask |= (1 << $newIdx);
                }
            }
            if ($newMask === 0) {
                continue;
            }
            $files[] = [
                'path_hash64'     => (string) $fr['path_hash64'],
                'content_hash128' => (string) $fr['content_hash128'],
                'version_mask'    => $newMask,
                'flags'           => (int) $fr['flags'],
            ];
        }

        $stmtRgs->execute([':pid' => $pid]);
        $routeGenomes = [];
        foreach ($stmtRgs->fetchAll() as $rg) {
            $intP  = json_decode((string) $rg['int_only_params'], true);
            $slugP = json_decode((string) $rg['slug_only_params'], true);
            if (empty($intP) && empty($slugP)) {
                continue;
            }
            $routeGenomes[] = [
                'version_mask'     => (int) $rg['version_mask'],
                'surface_kind'     => (string) $rg['surface_kind'],
                'route_key'        => (string) $rg['route_key'],
                'int_only_params'  => is_array($intP) ? $intP : [],
                'slug_only_params' => is_array($slugP) ? $slugP : [],
            ];
        }

        $cafBehavior = null;
        if (isset($cafContracts[$canon]) && is_array($cafContracts[$canon])) {
            $c = $cafContracts[$canon];
            if (!empty($c['routes']) || !empty($c['nonces']) || !empty($c['crons']) || !empty($c['eco'])) {
                $cafBehavior = array_filter([
                    'e' => (int) ($c['eco'] ?? 0),
                    'f' => (int) ($c['flags'] ?? 0),
                    'n' => $c['nonces'] ?? [],
                    'c' => $c['crons'] ?? [],
                    'x' => $c['classes'] ?? [],
                    'r' => $c['routes'] ?? [],
                ], static fn($v): bool => !empty($v) || $v === 0);
            }
        }

        $pkgBytes = WcpLabCommon::packSignedPackageEnvelope(
            $ctype,
            $slug,
            $epoch,
            $versions,
            $files,
            $routeGenomes,
            $skBin,
            $cafBehavior
        );
        $idKey128 = substr(hash('sha256', $canon, true), 0, 16);
        $pkgItems[] = [
            'id_key128' => $idKey128,
            'pkg_bytes' => $pkgBytes,
        ];
        $totalPackages++;
        $totalVersions += count($versions);
    }

    if (!empty($pkgItems)) {
        $nonEmptySh++;
    }

    $shardBytes = WcpLabCommon::packSignedShard($b, $epoch, $now, $pkgItems, $skBin);
    $outPath    = "{$shardsRoot}/{$subdir}/{$shardHex}.dat";
    if (SelectiveIntelSync::verifyAndParseShard($shardBytes, $b, $pubKey['hex']) === null
        || file_put_contents($outPath, $shardBytes) !== strlen($shardBytes)
        || hash_file('sha256', $outPath, true) !== hash('sha256', $shardBytes, true)) {
        throw new RuntimeException("Shard {$shardHex} failed the client limit, write, or readback check.");
    }
    @chmod($outPath, 0644);
    $digestIndex .= hash('sha256', $shardBytes, true);

    $totalBytes += strlen($shardBytes);
    hash_update($merkleCtx, $shardHex . ':' . hash('sha256', $shardBytes) . "\n");
}

$merkleRoot = hash_final($merkleCtx);
if (file_put_contents($v1Dir . '/shard-digests.dat', $digestIndex) !== SelectiveIntelSync::SHARD_DIGEST_INDEX_BYTES
    || hash_file('sha256', $v1Dir . '/shard-digests.dat') !== hash('sha256', $digestIndex)) {
    throw new RuntimeException('Could not write the shard digest index.');
}

// 4. Write & Ed25519-sign v1/meta.json
$meta = [
    'schema_version'            => 1,
    'epoch'                     => $epoch,
    'generated_at'              => $now,
    'generated_at_iso'          => gmdate('Y-m-d\TH:i:s\Z', $now),
    'key_id'                    => 'wcp-eco-ed25519-v1',
    'pubkey_hex'                => $pubKey['hex'],
    'min_plugin_version'        => '0.0.1',
    'shard_count'               => 4096,
    'indexed_packages'          => $totalPackages,
    'indexed_versions'          => $totalVersions,
    'shards_merkle_root_sha256' => $merkleRoot,
    'shard_index_sha256'       => hash('sha256', $digestIndex),
    'advisories_sha256'         => $advSha256,
];
$metaJson = json_encode($meta, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
$metaPath = $v1Dir . '/meta.json';
$signature = bin2hex(sodium_crypto_sign_detached($metaJson, $skBin)) . "\n";
if (file_put_contents($metaPath, $metaJson) !== strlen($metaJson)
    || file_put_contents($metaPath . '.sig', $signature) !== strlen($signature)) {
    throw new RuntimeException('Could not write complete signed metadata.');
}

fwrite(STDOUT, sprintf(
    "[wcp-shard-compiler] DONE in %.2fs | epoch=%d | shards=4096 (non_empty=%d) | packages=%d | versions=%d | total=%.2f MB | merkle=%s\n",
    microtime(true) - $t0,
    $epoch,
    $nonEmptySh,
    $totalPackages,
    $totalVersions,
    $totalBytes / 1048576,
    substr($merkleRoot, 0, 16)
));
exit(0);
