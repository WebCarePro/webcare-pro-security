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

// 3. Verify all 4,096 outer WCPSHRD1 signatures AND every inner WCPPKG1\0 signature
$verifiedShards   = 0;
$verifiedPackages = 0;

for ($b = 0; $b < 4096; $b++) {
    $shHex  = sprintf('%03x', $b);
    $shPath = "{$stagingDir}/v1/shards/{$shHex[0]}/{$shHex}.dat";
    if (!is_file($shPath)) {
        fwrite(STDERR, "FATAL: Missing shard {$shHex}.dat\n");
        exit(16);
    }
    $bytes = (string) file_get_contents($shPath);
    if (strlen($bytes) < 96 || substr($bytes, 0, 8) !== 'WCPSHRD1') {
        fwrite(STDERR, "FATAL: Corrupted shard header {$shHex}.dat\n");
        exit(17);
    }
    $hdr = unpack('nver/nbucket/Nepoch/Jgen_at/Npkg_count/Nres', substr($bytes, 8, 24));
    if ((int) $hdr['bucket'] !== $b) {
        fwrite(STDERR, "FATAL: Bucket ID mismatch in {$shHex}.dat\n");
        exit(18);
    }
    $outerSig = substr($bytes, 32, 64);
    $outerMsg = substr($bytes, 0, 32) . substr($bytes, 96);
    if (!sodium_crypto_sign_verify_detached($outerSig, $outerMsg, $pubBin)) {
        fwrite(STDERR, "FATAL: Outer WCPSHRD1 Ed25519 verification FAILED for {$shHex}.dat\n");
        exit(19);
    }

    $pCount = (int) $hdr['pkg_count'];
    for ($i = 0; $i < $pCount; $i++) {
        $dirOff = 96 + ($i * 24);
        $dMeta  = unpack('Npkg_off/Npkg_len', substr($bytes, $dirOff + 16, 8));
        $slice  = substr($bytes, (int) $dMeta['pkg_off'], (int) $dMeta['pkg_len']);
        if (strlen($slice) < 88 || substr($slice, 0, 8) !== "WCPPKG1\0") {
            fwrite(STDERR, "FATAL: Invalid inner WCPPKG1 header in {$shHex}.dat\n");
            exit(20);
        }
        $innerSig = substr($slice, 24, 64);
        $innerMsg = substr($slice, 0, 24) . substr($slice, 88);
        if (!sodium_crypto_sign_verify_detached($innerSig, $innerMsg, $pubBin)) {
            fwrite(STDERR, "FATAL: Inner WCPPKG1 Ed25519 verification FAILED in {$shHex}.dat\n");
            exit(21);
        }
        $verifiedPackages++;
    }
    $verifiedShards++;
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
