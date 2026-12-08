<?php
declare(strict_types=1);

/**
 * WebCare Pro Signed Advisory Snapshot Builder
 *
 * Compiles a compact, signed local advisory snapshot JSON (`schema_version = 1`)
 * from CISA KEV (and optional local JSON feed fixtures) using either an OpenSSL PEM
 * private key or a base64-encoded Ed25519 secret key from `WEBCARE_ADVISORY_SIGNING_KEY`.
 *
 * Usage:
 *   php scripts/build-advisory-snapshot.php --out=advisory-snapshot.json [--cisa-file=kev.json] [--key-id=wcp-adv-2026]
 */

if (PHP_SAPI !== 'cli') {
    fwrite(STDERR, "CLI only.\n");
    exit(1);
}

$opts     = getopt('', ['out:', 'cisa-file::', 'key-id::']);
$out      = isset($opts['out']) ? (string) $opts['out'] : '';
$cisaFile = isset($opts['cisa-file']) ? (string) $opts['cisa-file'] : '';
$keyId    = isset($opts['key-id']) && trim((string) $opts['key-id']) !== '' ? trim((string) $opts['key-id']) : 'wcp-adv-2026';

if ($out === '') {
    fwrite(STDERR, "Usage: php scripts/build-advisory-snapshot.php --out=<advisory-snapshot.json> [--cisa-file=<local.json>] [--key-id=<key_id>]\n");
    exit(1);
}

$signingKey = getenv('WEBCARE_ADVISORY_SIGNING_KEY');
if (!is_string($signingKey) || trim($signingKey) === '') {
    fwrite(STDERR, "Missing WEBCARE_ADVISORY_SIGNING_KEY environment variable.\n");
    exit(2);
}
$signingKey = trim($signingKey);

if (!defined('ABSPATH')) {
    define('ABSPATH', dirname(__DIR__) . '/');
}
if (!defined('DAY_IN_SECONDS')) {
    define('DAY_IN_SECONDS', 86400);
}
require_once dirname(__DIR__) . '/includes/Firewall/CVEIntelligenceService.php';
require_once dirname(__DIR__) . '/includes/Firewall/AdvisorySnapshotStore.php';

$cisaRaw = '';
if ($cisaFile !== '') {
    if (!is_file($cisaFile)) {
        fwrite(STDERR, "Specified --cisa-file does not exist: {$cisaFile}\n");
        exit(1);
    }
    $cisaRaw = (string) file_get_contents($cisaFile);
} else {
    $ctx = stream_context_create([
        'http' => [
            'method'  => 'GET',
            'timeout' => 20,
            'header'  => "User-Agent: WebCarePro-AdvisoryCompiler/1.0\r\nAccept: application/json\r\n",
        ],
    ]);
    $cisaRaw = (string) @file_get_contents('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', false, $ctx);
}

$advisories = [];
$cisaData   = $cisaRaw !== '' ? json_decode($cisaRaw, true) : null;
$vulns      = is_array($cisaData['vulnerabilities'] ?? null) ? $cisaData['vulnerabilities'] : [];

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

    $pubTs = !empty($entry['dateAdded']) ? (int) strtotime((string) $entry['dateAdded']) : time();
    $advisories[] = [
        'id'               => $cveId,
        'component_type'   => $compType,
        'slug'             => $slug,
        'publisher'        => 'CISA KEV',
        'severity'         => 'critical',
        'kev'              => true,
        'fixed_version'    => '',
        'source_timestamp' => $pubTs > 0 ? $pubTs : time(),
        'version_bounds'   => ['unsupported_range' => true],
        'summary'          => substr(trim($name !== '' ? $name : $description), 0, 240),
    ];
}

usort($advisories, static fn(array $a, array $b): int => strcmp((string) $a['id'], (string) $b['id']));

$now     = time();
$payload = [
    'schema_version'   => \WebCareProScanner\Firewall\AdvisorySnapshotStore::SCHEMA_VERSION,
    'snapshot_version' => gmdate('Y.m.d.Hi', $now),
    'importer_version' => '1.0.0',
    'generated_at'     => $now,
    'sources'          => ['cisa_kev'],
    'advisories'       => $advisories,
];

$signed = \WebCareProScanner\Firewall\AdvisorySnapshotStore::sign_snapshot($payload, $signingKey, $keyId);
$json   = json_encode($signed, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT) . "\n";

$outDir = dirname($out);
if (!is_dir($outDir)) {
    mkdir($outDir, 0755, true);
}
file_put_contents($out, $json);

fwrite(STDOUT, sprintf(
    "Compiled signed advisory snapshot (%d advisories, key_id=%s) -> %s\n",
    count($advisories),
    $keyId,
    $out
));
