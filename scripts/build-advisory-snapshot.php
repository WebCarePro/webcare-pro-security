#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * WebCare Pro Security & Firewall (v0.0.1) — Signed Offline Advisory Snapshot Compiler
 *
 * Compiles a compact, canonically sorted CVE + declarative virtual-patch snapshot
 * (`advisories-seed.json` / `advisories-live.json`) from curated WordPress advisories,
 * CISA KEV, and optional local Wordfence/NVD JSON feeds, signs it with an offline
 * Ed25519 key (both embedded envelope for AdvisorySnapshotStore and detached `<out>.sig`
 * 128-hex signature for CleanHashFilter / AdvisoryMatcher), and verifies signatures.
 *
 * Usage:
 *   php scripts/build-advisory-snapshot.php --out=intelligence/advisories-seed.json --sign-key-file=/opt/wcp-lab/keys/ecosystem-ed25519.secret [--cisa-file=kev.json] [--seed-file=extra.json] [--key-id=wcp-ecosystem-ed25519]
 *   php scripts/build-advisory-snapshot.php --verify --in=intelligence/advisories-seed.json --pubkey-file=/opt/wcp-lab/keys/ecosystem-ed25519.pub
 *
 * Author: Mir Alamin (WebCare Pro)
 */

if (PHP_SAPI !== 'cli') {
    fwrite(STDERR, "CLI only.\n");
    exit(1);
}

$opts = getopt('', [
    'out:',
    'in:',
    'cisa-file::',
    'seed-file::',
    'sign-key-file::',
    'pubkey-file::',
    'key-id::',
    'verify',
    'no-network',
]);

if (!defined('ABSPATH')) {
    define('ABSPATH', dirname(__DIR__) . '/');
}
if (!defined('DAY_IN_SECONDS')) {
    define('DAY_IN_SECONDS', 86400);
}
require_once dirname(__DIR__) . '/includes/Firewall/CVEIntelligenceService.php';
require_once dirname(__DIR__) . '/includes/Firewall/AdvisorySnapshotStore.php';

// --- Verification Mode ---
if (array_key_exists('verify', $opts)) {
    $inFile  = isset($opts['in']) ? (string) $opts['in'] : '';
    $pubFile = isset($opts['pubkey-file']) ? (string) $opts['pubkey-file'] : '';
    if ($inFile === '' || !is_file($inFile) || $pubFile === '' || !is_file($pubFile)) {
        fwrite(STDERR, "Usage: php scripts/build-advisory-snapshot.php --verify --in=<file> --pubkey-file=<pub.hex>\n");
        exit(1);
    }
    $pubHex = strtolower(trim((string) file_get_contents($pubFile)));
    if (preg_match('/\A[a-f0-9]{64}\z/', $pubHex) !== 1) {
        fwrite(STDERR, "Invalid 64-char Ed25519 public key hex.\n");
        exit(1);
    }
    $pubBin = (string) hex2bin($pubHex);
    $raw    = (string) file_get_contents($inFile);
    $sigPath = $inFile . '.sig';
    if (!is_file($sigPath)) {
        fwrite(STDERR, "Missing detached signature file: {$sigPath}\n");
        exit(1);
    }
    $sigHex = strtolower(trim((string) file_get_contents($sigPath)));
    if (preg_match('/\A[a-f0-9]{128}\z/', $sigHex) !== 1) {
        fwrite(STDERR, "Invalid detached signature format in {$sigPath}\n");
        exit(1);
    }
    $sigBin = (string) hex2bin($sigHex);
    if (!sodium_crypto_sign_verify_detached($sigBin, $raw, $pubBin)) {
        fwrite(STDERR, "Detached Ed25519 signature verification FAILED for {$inFile}\n");
        exit(1);
    }
    $decoded = json_decode($raw, true);
    if (!is_array($decoded) || !is_array($decoded['advisories'] ?? null)) {
        fwrite(STDERR, "Invalid JSON snapshot structure.\n");
        exit(1);
    }
    $canonical = \WebCareProScanner\Firewall\AdvisorySnapshotStore::canonicalize_payload($decoded);
    $envSigBin = base64_decode((string) ($decoded['signature'] ?? ''), true);
    if (!is_string($envSigBin) || strlen($envSigBin) !== SODIUM_CRYPTO_SIGN_BYTES || !sodium_crypto_sign_verify_detached($envSigBin, $canonical, $pubBin)) {
        fwrite(STDERR, "Embedded envelope Ed25519 signature verification FAILED.\n");
        exit(1);
    }
    fwrite(STDOUT, sprintf(
        "VERIFIED %s: %d advisories (%d bytes) detached+envelope Ed25519=OK\n",
        basename($inFile),
        count($decoded['advisories']),
        strlen($raw)
    ));
    exit(0);
}

// --- Compilation & Signing Mode ---
$out         = isset($opts['out']) ? (string) $opts['out'] : '';
$cisaFile    = isset($opts['cisa-file']) ? (string) $opts['cisa-file'] : '';
$seedFile    = isset($opts['seed-file']) ? (string) $opts['seed-file'] : '';
$signKeyFile = isset($opts['sign-key-file']) ? (string) $opts['sign-key-file'] : '';
$keyId       = isset($opts['key-id']) && trim((string) $opts['key-id']) !== '' ? trim((string) $opts['key-id']) : 'wcp-ecosystem-ed25519';
$noNetwork   = array_key_exists('no-network', $opts);

if ($out === '') {
    fwrite(STDERR, "Usage: php scripts/build-advisory-snapshot.php --out=<advisories-seed.json> [--sign-key-file=<secret>] [--cisa-file=<kev.json>] [--seed-file=<extra.json>] [--key-id=<key_id>]\n");
    exit(1);
}

$signingKeyRaw = '';
if ($signKeyFile !== '') {
    if (!is_file($signKeyFile) || !is_readable($signKeyFile)) {
        fwrite(STDERR, "Unreadable --sign-key-file: {$signKeyFile}\n");
        exit(2);
    }
    $signingKeyRaw = trim((string) file_get_contents($signKeyFile));
} else {
    $envKey = getenv('WEBCARE_ADVISORY_SIGNING_KEY');
    if (is_string($envKey) && trim($envKey) !== '') {
        $signingKeyRaw = trim($envKey);
    }
}

if ($signingKeyRaw === '') {
    fwrite(STDERR, "Missing --sign-key-file or WEBCARE_ADVISORY_SIGNING_KEY environment variable.\n");
    exit(2);
}

$ed25519SecretBin = null;
$signingKeyForStore = $signingKeyRaw;
if (!str_contains($signingKeyRaw, '-----BEGIN ')) {
    if (preg_match('/\A[a-f0-9]{128}\z/i', $signingKeyRaw) === 1) {
        $ed25519SecretBin   = (string) hex2bin($signingKeyRaw);
        $signingKeyForStore = base64_encode($ed25519SecretBin);
    } else {
        $b64 = base64_decode($signingKeyRaw, true);
        if (is_string($b64) && strlen($b64) === SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
            $ed25519SecretBin   = $b64;
            $signingKeyForStore = $signingKeyRaw;
        }
    }
}

$now = time();

/**
 * Curated high-impact public WordPress ecosystem CVE baseline with exact semver bounds
 * and optional declarative Cloudflare/Origin virtual-patch Wirefilter expressions.
 *
 * @return list<array<string, mixed>>
 */
function buildCuratedSeedAdvisories(int $ts): array {
    return [
        [
            'id'               => 'CVE-2024-10924',
            'component_type'   => 'plugin',
            'slug'             => 'really-simple-ssl',
            'publisher'        => 'CISA KEV / NVD',
            'severity'         => 'critical',
            'cvss'             => 9.8,
            'kev'              => true,
            'fixed_version'    => '9.1.2',
            'source_timestamp' => $ts,
            'version_bounds'   => ['introduced' => '9.0.0', 'introduced_inclusive' => true, 'fixed' => '9.1.2'],
            'virtual_patch'    => [
                'id'         => 'VP-CVE-2024-10924',
                'wirefilter' => '(http.request.uri.path contains "/wp-json/reallysimplessl/v1/two_fa/skip_onboarding")',
            ],
            'summary'          => 'Authentication bypass via improper two-factor REST skip_onboarding check.',
        ],
        [
            'id'               => 'CVE-2024-27956',
            'component_type'   => 'plugin',
            'slug'             => 'wp-automatic',
            'publisher'        => 'NVD / Wordfence',
            'severity'         => 'critical',
            'cvss'             => 9.9,
            'kev'              => false,
            'fixed_version'    => '3.92.1',
            'source_timestamp' => $ts,
            'version_bounds'   => ['fixed' => '3.92.1'],
            'virtual_patch'    => [
                'id'         => 'VP-CVE-2024-27956',
                'wirefilter' => '(lower(http.request.uri.path) contains "/wp-content/plugins/wp-automatic/inc/csv.php")',
            ],
            'summary'          => 'Unauthenticated SQL injection in WP Automatic inc/csv.php endpoint.',
        ],
        [
            'id'               => 'CVE-2023-2982',
            'component_type'   => 'plugin',
            'slug'             => 'miniorange-login-openid',
            'publisher'        => 'CISA KEV / NVD',
            'severity'         => 'critical',
            'cvss'             => 9.8,
            'kev'              => true,
            'fixed_version'    => '7.6.5',
            'source_timestamp' => $ts,
            'version_bounds'   => ['fixed' => '7.6.5'],
            'virtual_patch'    => [
                'id'         => 'VP-CVE-2023-2982',
                'wirefilter' => '(lower(http.request.uri.query) contains "option=moopenid" and lower(http.request.uri.query) contains "email=")',
            ],
            'summary'          => 'Authentication bypass via unverified social login email parameter.',
        ],
        [
            'id'               => 'CVE-2023-32243',
            'component_type'   => 'plugin',
            'slug'             => 'essential-addons-for-elementor-lite',
            'publisher'        => 'NVD / Wordfence',
            'severity'         => 'critical',
            'cvss'             => 9.8,
            'kev'              => false,
            'fixed_version'    => '5.7.2',
            'source_timestamp' => $ts,
            'version_bounds'   => ['introduced' => '5.4.0', 'introduced_inclusive' => true, 'fixed' => '5.7.2'],
            'virtual_patch'    => [
                'id'         => 'VP-CVE-2023-32243',
                'wirefilter' => '(http.request.method eq "POST" and lower(http.request.uri.query) contains "eael-resetpassword-submit")',
            ],
            'summary'          => 'Unauthenticated privilege escalation via password reset handler.',
        ],
        [
            'id'               => 'CVE-2023-6553',
            'component_type'   => 'plugin',
            'slug'             => 'backup-backup',
            'publisher'        => 'NVD / Wordfence',
            'severity'         => 'critical',
            'cvss'             => 9.8,
            'kev'              => false,
            'fixed_version'    => '1.3.8',
            'source_timestamp' => $ts,
            'version_bounds'   => ['fixed' => '1.3.8'],
            'virtual_patch'    => [
                'id'         => 'VP-CVE-2023-6553',
                'wirefilter' => '(lower(http.request.uri.path) contains "/wp-content/plugins/backup-backup/includes/backup-heart.php")',
            ],
            'summary'          => 'Unauthenticated PHP code injection via Content-Dir header in backup-heart.php.',
        ],
        [
            'id'               => 'CVE-2024-2879',
            'component_type'   => 'plugin',
            'slug'             => 'layerslider',
            'publisher'        => 'NVD / Wordfence',
            'severity'         => 'critical',
            'cvss'             => 9.8,
            'kev'              => false,
            'fixed_version'    => '7.10.1',
            'source_timestamp' => $ts,
            'version_bounds'   => ['introduced' => '7.9.11', 'introduced_inclusive' => true, 'fixed' => '7.10.1'],
            'virtual_patch'    => [
                'id'         => 'VP-CVE-2024-2879',
                'wirefilter' => '(lower(http.request.uri.path) contains "/wp-admin/admin-ajax.php" and lower(http.request.uri.query) contains "ls_get_popup_markup")',
            ],
            'summary'          => 'Unauthenticated SQL injection in ls_get_popup_markup AJAX action.',
        ],
        [
            'id'               => 'CVE-2024-25600',
            'component_type'   => 'theme',
            'slug'             => 'bricks',
            'publisher'        => 'CISA KEV / NVD',
            'severity'         => 'critical',
            'cvss'             => 9.8,
            'kev'              => true,
            'fixed_version'    => '1.9.6.1',
            'source_timestamp' => $ts,
            'version_bounds'   => ['fixed' => '1.9.6.1'],
            'virtual_patch'    => [
                'id'         => 'VP-CVE-2024-25600',
                'wirefilter' => '(lower(http.request.uri.path) contains "/wp-json/bricks/v1/render_element")',
            ],
            'summary'          => 'Unauthenticated remote code execution via Bricks render_element REST endpoint.',
        ],
        [
            'id'               => 'CVE-2023-38000',
            'component_type'   => 'core',
            'slug'             => 'wordpress',
            'publisher'        => 'WordPress Security / NVD',
            'severity'         => 'medium',
            'cvss'             => 5.4,
            'kev'              => false,
            'fixed_version'    => '6.3.2',
            'source_timestamp' => $ts,
            'version_bounds'   => ['introduced' => '6.0.0', 'introduced_inclusive' => true, 'fixed' => '6.3.2'],
            'summary'          => 'Stored XSS in footnotes block (fixed in WordPress 6.3.2).',
        ],
        [
            'id'               => 'CVE-2024-31210',
            'component_type'   => 'core',
            'slug'             => 'wordpress',
            'publisher'        => 'WordPress Security / NVD',
            'severity'         => 'high',
            'cvss'             => 7.2,
            'kev'              => false,
            'fixed_version'    => '6.4.3',
            'source_timestamp' => $ts,
            'version_bounds'   => ['introduced' => '6.4.0', 'introduced_inclusive' => true, 'fixed' => '6.4.3'],
            'summary'          => 'Admin-level plugin upload RCE vector (fixed in WordPress 6.4.3).',
        ],
    ];
}

$advisoriesByKey = [];
$sources = ['webcare_curated_v001'];

$addAdvisory = static function (array $item) use (&$advisoriesByKey): void {
    $id   = trim((string) ($item['id'] ?? ''));
    $type = strtolower(trim((string) ($item['component_type'] ?? 'plugin')));
    $slug = strtolower(trim((string) ($item['slug'] ?? '')));
    if ($id === '' || $slug === '' || !in_array($type, ['core', 'plugin', 'theme'], true)) {
        return;
    }
    $key = $type . '/' . $slug . '/' . $id;
    $advisoriesByKey[$key] = $item;
};

foreach (buildCuratedSeedAdvisories($now) as $baseItem) {
    $addAdvisory($baseItem);
}

// Optional extra seed file
if ($seedFile !== '' && is_file($seedFile)) {
    $seedData = json_decode((string) file_get_contents($seedFile), true);
    $list = is_array($seedData['advisories'] ?? null) ? $seedData['advisories'] : (is_array($seedData) ? $seedData : []);
    foreach ($list as $entry) {
        if (is_array($entry)) {
            $addAdvisory($entry);
        }
    }
    $sources[] = 'local_seed';
}

// Optional CISA KEV JSON (local file or optional live fetch when not --no-network)
$cisaRaw = '';
if ($cisaFile !== '') {
    if (!is_file($cisaFile)) {
        fwrite(STDERR, "Specified --cisa-file does not exist: {$cisaFile}\n");
        exit(1);
    }
    $cisaRaw = (string) file_get_contents($cisaFile);
} elseif (!$noNetwork) {
    $ctx = stream_context_create([
        'http' => [
            'method'  => 'GET',
            'timeout' => 15,
            'header'  => "User-Agent: WebCarePro-AdvisoryCompiler/0.0.1\r\nAccept: application/json\r\n",
        ],
    ]);
    $cisaRaw = (string) @file_get_contents('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', false, $ctx);
}

$cisaData = $cisaRaw !== '' ? json_decode($cisaRaw, true) : null;
$vulns    = is_array($cisaData['vulnerabilities'] ?? null) ? $cisaData['vulnerabilities'] : [];
if (!empty($vulns)) {
    $sources[] = 'cisa_kev';
}

foreach ($vulns as $entry) {
    if (!is_array($entry)) {
        continue;
    }
    $cveId       = trim((string) ($entry['cveID'] ?? ''));
    $vendor      = strtolower(trim((string) ($entry['vendorProject'] ?? '')));
    $product     = strtolower(trim((string) ($entry['product'] ?? '')));
    $name        = (string) ($entry['vulnerabilityName'] ?? '');
    $description = (string) ($entry['shortDescription'] ?? '');
    $haystack    = strtolower($vendor . ' ' . $product . ' ' . $name . ' ' . $description);

    if ($cveId === '' || !str_contains($haystack, 'wordpress')) {
        continue;
    }

    $compType = 'plugin';
    $slug     = preg_replace('/[^a-z0-9\-_]+/', '-', str_replace('wordpress', '', $product));
    $slug     = trim((string) $slug, '-_');
    if (str_contains($haystack, 'wordpress core') || $product === 'wordpress') {
        $compType = 'core';
        $slug     = 'wordpress';
    } elseif (str_contains($haystack, 'theme')) {
        $compType = 'theme';
    }
    if ($slug === '') {
        continue;
    }

    $key = $compType . '/' . $slug . '/' . $cveId;
    if (isset($advisoriesByKey[$key])) {
        $advisoriesByKey[$key]['kev'] = true;
        continue;
    }

    $pubTs = !empty($entry['dateAdded']) ? (int) strtotime((string) $entry['dateAdded']) : $now;
    $addAdvisory([
        'id'               => $cveId,
        'component_type'   => $compType,
        'slug'             => $slug,
        'publisher'        => 'CISA KEV',
        'severity'         => 'critical',
        'cvss'             => 9.8,
        'kev'              => true,
        'fixed_version'    => '',
        'source_timestamp' => $pubTs > 0 ? $pubTs : $now,
        'version_bounds'   => ['unsupported_range' => true],
        'summary'          => substr(trim($name !== '' ? $name : $description), 0, 240),
    ]);
}

ksort($advisoriesByKey, SORT_STRING);
$advisories = array_values($advisoriesByKey);

$payload = [
    'schema_version'   => \WebCareProScanner\Firewall\AdvisorySnapshotStore::SCHEMA_VERSION,
    'snapshot_version' => '0.0.1-' . gmdate('YmdHis', $now),
    'plugin_version'   => '0.0.1',
    'importer_version' => '0.0.1',
    'generated_at'     => $now,
    'sources'          => array_values(array_unique($sources)),
    'advisories'       => $advisories,
];

$signed = \WebCareProScanner\Firewall\AdvisorySnapshotStore::sign_snapshot($payload, $signingKeyForStore, $keyId);
$json   = json_encode($signed, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";

$outDir = dirname($out);
if (!is_dir($outDir)) {
    mkdir($outDir, 0755, true);
}
file_put_contents($out, $json);
@chmod($out, 0644);

if ($ed25519SecretBin !== null && function_exists('sodium_crypto_sign_detached')) {
    $detached = sodium_crypto_sign_detached($json, $ed25519SecretBin);
    file_put_contents($out . '.sig', bin2hex($detached) . "\n");
    @chmod($out . '.sig', 0644);
}

fwrite(STDOUT, sprintf(
    "Compiled signed advisory snapshot v0.0.1 (%d advisories, %d bytes, key_id=%s) -> %s%s\n",
    count($advisories),
    strlen($json),
    $keyId,
    $out,
    $ed25519SecretBin !== null ? ' (+ .sig)' : ''
));
