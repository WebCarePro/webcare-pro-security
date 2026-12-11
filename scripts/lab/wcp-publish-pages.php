#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * WebCare Pro Security & Firewall (v0.0.1) — Fail-Closed Single-Commit GitHub Pages Publisher
 *
 * Pre-flight verifies:
 *   1. Zero leaked secrets, `.php`, `.zip`, `.sqlite`, `.parquet`, or non-whitelisted files in staging-pages.
 *   2. Valid Ed25519 detached signatures on `v1/meta.json` and `v1/advisories/advisories-live.json`.
 *   3. Valid outer `WCPSHRD1` Ed25519 signature across all 4,096 shards AND every inner `WCPPKG1\0`
 *      Ed25519 signature against `ecosystem-ed25519.pub`.
 * When `--push` is passed, creates a fresh single-commit orphan `gh-pages` branch and force-pushes
 * to `git@github.com:WebCarePro/webcare-intelligence.git` so `.git` history stays constant-size forever.
 *
 * Author: Mir Alamin (WebCare Pro)
 */

require_once __DIR__ . '/WcpLabCommon.php';
require_once dirname(__DIR__, 2) . '/includes/Scanner/SelectiveIntelSync.php';

use WebCareProScanner\Scanner\SelectiveIntelSync;

$opts       = WcpLabCommon::parseArgs($argv);
$stagingDir = rtrim((string) ($opts['staging-dir'] ?? '/opt/wcp-lab/staging-pages'), '/');
$pubKeyFile = (string) ($opts['pubkey-file'] ?? '/opt/wcp-lab/keys/ecosystem-ed25519.pub');
$remoteUrl  = (string) ($opts['remote'] ?? 'git@github.com:WebCarePro/webcare-intelligence.git');
$doPush     = !empty($opts['push']);

$t0     = microtime(true);
$pubKey = WcpLabCommon::loadEd25519PublicKey($pubKeyFile);
$pubBin = $pubKey['bin'];

if (!is_dir($stagingDir)) {
    fwrite(STDERR, "Staging directory not found: {$stagingDir}\n");
    exit(1);
}

// 1. Pre-Flight Leak Audit Gate
$forbiddenRe = '/\.(?:secret|key|pem|zip|tar|gz|sqlite|parquet|php|phtml|sh|env)$/i';
$allowedExts = ['dat' => true, 'json' => true, 'sig' => true, 'html' => true];
$fileCount   = 0;

$it = new \RecursiveIteratorIterator(
    new \RecursiveDirectoryIterator($stagingDir, \FilesystemIterator::SKIP_DOTS)
);
foreach ($it as $item) {
    if ($item->isDir()) {
        continue;
    }
    $rel  = ltrim(str_replace('\\', '/', substr($item->getPathname(), strlen($stagingDir))), '/');
    $base = basename($rel);
    if (str_starts_with($rel, '.git/')) {
        continue;
    }
    if (preg_match($forbiddenRe, $base) === 1) {
        fwrite(STDERR, "FATAL LEAK GATE: Forbidden artifact detected in staging-pages: {$rel}\n");
        exit(10);
    }
    if ($base !== '.nojekyll') {
        $ext = strtolower(pathinfo($base, PATHINFO_EXTENSION));
        if (!isset($allowedExts[$ext])) {
            fwrite(STDERR, "FATAL LEAK GATE: Unexpected extension in staging-pages: {$rel}\n");
            exit(11);
        }
    }
    $fileCount++;
}

if (!is_file($stagingDir . '/.nojekyll')) {
    fwrite(STDERR, "FATAL: Missing .nojekyll at root of staging-pages.\n");
    exit(12);
}

// 2. Verify meta.json & advisories-live.json detached Ed25519 signatures
foreach ([$stagingDir . '/v1/meta.json', $stagingDir . '/v1/advisories/advisories-live.json'] as $signedFile) {
    if (!is_file($signedFile) || !is_file($signedFile . '.sig')) {
        fwrite(STDERR, "FATAL: Missing signed feed artifact or .sig: {$signedFile}\n");
        exit(13);
    }
    $raw    = (string) file_get_contents($signedFile);
    $sigHex = strtolower(trim((string) file_get_contents($signedFile . '.sig')));
    $sigBin = (preg_match('/\A[a-f0-9]{128}\z/', $sigHex) === 1) ? hex2bin($sigHex) : false;
    if (!is_string($sigBin) || !sodium_crypto_sign_verify_detached($sigBin, $raw, $pubBin)) {
        fwrite(STDERR, "FATAL: Ed25519 signature verification FAILED for {$signedFile}\n");
        exit(14);
    }
}

$meta = json_decode((string) file_get_contents($stagingDir . '/v1/meta.json'), true);
if (!is_array($meta) || empty($meta['epoch'])) {
    fwrite(STDERR, "FATAL: Invalid v1/meta.json structure.\n");
    exit(15);
}
if (hash_file('sha256', $stagingDir . '/v1/advisories/advisories-live.json') !== ($meta['advisories_sha256'] ?? null)) {
    throw new RuntimeException('The advisory snapshot does not match signed generation metadata.');
}

// 3. Verify all 4,096 outer WCPSHRD1 signatures AND every inner WCPPKG1\0 signature
$digestIndex = file_get_contents($stagingDir . '/v1/shard-digests.dat', false, null, 0, SelectiveIntelSync::SHARD_DIGEST_INDEX_BYTES + 1);
if (!is_string($digestIndex) || strlen($digestIndex) !== SelectiveIntelSync::SHARD_DIGEST_INDEX_BYTES
    || !hash_equals((string) ($meta['shard_index_sha256'] ?? ''), hash('sha256', $digestIndex))) {
    throw new RuntimeException('The staging digest index does not match signed metadata.');
}
$verifiedVersions = 0;
$verifiedShards   = 0;
$verifiedPackages = 0;

for ($b = 0; $b < 4096; $b++) {
    $shHex  = sprintf('%03x', $b);
    $shPath = "{$stagingDir}/v1/shards/{$shHex[0]}/{$shHex}.dat";
    if (!is_file($shPath)) {
        fwrite(STDERR, "FATAL: Missing shard {$shHex}.dat\n");
        exit(16);
    }
    $bytes = (string) file_get_contents($shPath, false, null, 0, SelectiveIntelSync::MAX_SHARD_BYTES + 1);
    $shard = SelectiveIntelSync::verifyAndParseShard($bytes, $b, $pubKey['hex']);
    if ($shard === null || $shard['epoch'] !== (int) $meta['epoch']
        || !hash_equals(substr($digestIndex, $b * 32, 32), hash('sha256', $bytes, true))) {
        throw new RuntimeException("Shard {$shHex} failed released-client validation.");
    }

    foreach ($shard['directory'] as $entry) {
        $package = SelectiveIntelSync::verifyAndParsePackage(substr($bytes, $entry['offset'], $entry['length']), $pubKey['hex']);
        if ($package === null || $package['epoch'] !== $shard['epoch']) {
            throw new RuntimeException("Package in shard {$shHex} failed released-client validation.");
        }
        $address = SelectiveIntelSync::computeShardAddress($package['type_str'], $package['slug']);
        if ($address['bucket_id'] !== $b || !hash_equals($entry['id_key128'], $address['id_key128'])) {
            throw new RuntimeException("Package identity in shard {$shHex} does not match its index.");
        }
        $verifiedPackages++;
        $verifiedVersions += count($package['versions']);
    }
    $verifiedShards++;
}

if ($verifiedShards !== (int) ($meta['shard_count'] ?? 0)
    || $verifiedPackages !== (int) ($meta['indexed_packages'] ?? 0)
    || $verifiedVersions !== (int) ($meta['indexed_versions'] ?? 0)) {
    throw new RuntimeException('Verified feed totals do not match signed metadata.');
}

fwrite(STDOUT, sprintf(
    "[wcp-publish-pages] AUDIT PASSED in %.2fs | files=%d | verified_shards=%d/4096 | verified_packages=%d | epoch=%d\n",
    microtime(true) - $t0,
    $fileCount,
    $verifiedShards,
    $verifiedPackages,
    (int) $meta['epoch']
));

if (!$doPush) {
    fwrite(STDOUT, "[wcp-publish-pages] Staging directory verified and ready. Run with --push once {$remoteUrl} is live.\n");
    exit(0);
}

// 4. Single-commit orphan gh-pages push (zero .git history bloat; SHA-256 object format matches WebCarePro/webcare-intelligence)
$epochStr  = (string) ((int) $meta['epoch']);
$pkgStr    = (string) $verifiedPackages;
$objFormat = !empty($opts['sha1-git']) ? 'sha1' : 'sha256';
$cmds = [
    'rm -rf .git',
    'git init --object-format=' . $objFormat . ' -b gh-pages',
    'git config user.name "Mir Alamin (WebCare Pro)"',
    'git config user.email "security@webcarepro.dev"',
    'git add -A',
    'git commit -q -m ' . escapeshellarg("Publish WebCare Pro Intelligence Epoch {$epochStr} ({$pkgStr} packages)"),
    'git remote add origin ' . escapeshellarg($remoteUrl),
    'git push --force origin gh-pages:gh-pages',
    'rm -rf .git',
];

$fullCmd = 'cd ' . escapeshellarg($stagingDir) . ' && ' . implode(' && ', $cmds);
passthru($fullCmd, $rc);
if ($rc !== 0) {
    @exec('rm -rf ' . escapeshellarg($stagingDir . '/.git'));
    fwrite(STDERR, "[wcp-publish-pages] Push failed (exit={$rc}); staging files remain intact.\n");
    exit($rc);
}

fwrite(STDOUT, "[wcp-publish-pages] Single-commit orphan gh-pages deployed cleanly to {$remoteUrl}.\n");
exit(0);
