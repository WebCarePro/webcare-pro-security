<?php
declare(strict_types=1);

namespace WebCareProScanner\Scanner;

use WebCareProScanner\Firewall\AdvisorySnapshotRefresh;
use WebCareProScanner\Firewall\AdvisorySnapshotStore;
use WebCareProScanner\Firewall\CVEIntelligenceService;
use WebCareProScanner\Kernel\PrivacyGateway;
use WebCareProScanner\Vault\FastStateStore;
use WebCareProScanner\Vault\VaultLocator;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * AdvisoryMatcher
 *
 * 100% local, zero-egress offline CVE semver matcher and anonymous conditional feed client.
 * - Matches installed WordPress Core, plugins, and themes in under 5 ms strictly in local RAM
 *   against Ed25519-verified `advisories-live.json` (private Vault) or bundled `intelligence/advisories-seed.json`.
 * - Optional anonymous feed pull uses `PrivacyGateway::httpRequest(CHANNEL_CVE_BULK_FEED)` with
 *   `If-None-Match` HTTP `304`, transmitting ZERO plugin slugs, site URLs, or identifiers, and
 *   verifying Ed25519 signatures before atomic `0600` persistence.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class AdvisoryMatcher {

    public const string LIVE_FILENAME     = 'advisories-live.json';
    public const string SEED_REL_PATH     = 'intelligence/advisories-seed.json';
    public const string STATE_NAMESPACE   = 'advisory_matcher';
    public const string ETAG_STATE_KEY    = 'http_etag';
    public const int MAX_FEED_BYTES       = 4194304; // 4 MB ceiling

    /** @var array{loaded: bool, verified: bool, source: string, version: string, generated_at: int, sources: list<string>, by_component: array<string, list<array<string, mixed>>>}|null */
    private static ?array $memoizedIndex = null;

    private static ?string $customSeedPath         = null;
    private static ?string $customLiveDir          = null;
    private static bool    $allowUnsignedInTests   = false;

    public static function resetCache(): void {
        self::$memoizedIndex = null;
    }

    public static function setTestOverrides(
        ?string $seedPath = null,
        ?string $liveDir = null,
        bool $allowUnsignedWhenSodiumAbsentInTests = false
    ): void {
        self::$customSeedPath       = $seedPath;
        self::$customLiveDir        = $liveDir;
        self::$allowUnsignedInTests = ($seedPath !== null && $allowUnsignedWhenSodiumAbsentInTests);
        self::$memoizedIndex        = null;
    }

    /**
     * Resolve private Vault live advisory snapshot path.
     */
    public static function getLiveSnapshotPath(): string {
        $dir = (self::$customLiveDir !== null && self::$customLiveDir !== '')
            ? rtrim(str_replace('\\', '/', self::$customLiveDir), '/')
            : rtrim(str_replace('\\', '/', VaultLocator::getIntelligenceDir()), '/');
        return $dir . '/' . self::LIVE_FILENAME;
    }

    /**
     * Resolve bundled offline seed advisory snapshot path.
     */
    public static function getBundledSeedPath(): string {
        if (self::$customSeedPath !== null && self::$customSeedPath !== '') {
            return str_replace('\\', '/', self::$customSeedPath);
        }
        $base = defined('WEBCAREPROSCAN_PATH') ? rtrim(str_replace('\\', '/', (string) WEBCAREPROSCAN_PATH), '/') : dirname(__DIR__, 2);
        return $base . '/' . self::SEED_REL_PATH;
    }

    /**
     * Load and index the highest-priority cryptographically verified local advisory snapshot.
     * Fails closed if signature verification fails on any candidate artifact.
     *
     * @return array{loaded: bool, verified: bool, source: string, version: string, generated_at: int, sources: list<string>, by_component: array<string, list<array<string, mixed>>>}
     */
    public static function loadVerifiedIndex(): array {
        if (self::$memoizedIndex !== null) {
            return self::$memoizedIndex;
        }

        $active = null;
        try {
            $live = self::getLiveSnapshotPath();
        } catch (\RuntimeException $unavailable) {
            // The bundled, signed seed still works when the private store is unavailable.
            $live = '';
        }
        $candidates = [
            ['source' => 'vault_live', 'path' => $live],
            ['source' => 'bundled_seed', 'path' => self::getBundledSeedPath()],
        ];

        $pubHex = CleanHashFilter::getPinnedPublicKeyHex();

        foreach ($candidates as $cand) {
            $path = $cand['path'];
            if ($path === '' || !is_file($path) || !is_readable($path)) {
                continue;
            }
            $size = @filesize($path);
            if (!is_int($size) || $size <= 2 || $size > self::MAX_FEED_BYTES
                || $size * 48 >= \WebCareProScanner\Core\MemoryGuard::get_remaining_budget_bytes(0.65)) {
                continue;
            }

            if (!self::verifyArtifactSignature($path, $pubHex)) {
                continue;
            }

            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reading verified local advisory snapshot artifact.
            $raw = @file_get_contents($path, false, null, 0, $size + 1);
            if (!is_string($raw) || strlen($raw) !== $size || !json_validate($raw, 32)) {
                continue;
            }
            $decoded = json_decode($raw, true, 32);
            unset($raw);
            if (!is_array($decoded) || !is_array($decoded['advisories'] ?? null)) {
                continue;
            }

            if ($active !== null && (int) ($decoded['generated_at'] ?? 0) <= $active['generated_at']) {
                continue;
            }

            $byComponent = [];
            foreach ($decoded['advisories'] as $adv) {
                if (!is_array($adv)) {
                    continue;
                }
                $type = strtolower(trim((string) ($adv['component_type'] ?? '')));
                $slug = strtolower(trim((string) ($adv['slug'] ?? '')));
                if ($type === '' || $slug === '') {
                    continue;
                }
                $byComponent[$type . '/' . $slug][] = $adv;
            }

            $active = [
                'loaded'       => true,
                'verified'     => true,
                'source'       => $cand['source'],
                'version'      => (string) ($decoded['snapshot_version'] ?? '0.0.1'),
                'generated_at' => (int) ($decoded['generated_at'] ?? 0),
                'sources'      => self::sources($decoded),
                'by_component' => $byComponent,
            ];

        }

        // Compare the verified imported generation with the bundled and selective-sync snapshots.
        if (class_exists(AdvisorySnapshotStore::class)) {
            $loaded = AdvisorySnapshotStore::load_snapshot();
            if (is_array($loaded) && is_array($loaded['advisories'] ?? null)
                && ($active === null || (int) ($loaded['generated_at'] ?? 0) >= $active['generated_at'])
                && !empty(AdvisorySnapshotStore::verify_snapshot($loaded)['verified_signature'])) {
                $byComponent = [];
                foreach ($loaded['advisories'] as $adv) {
                    if (!is_array($adv)) {
                        continue;
                    }
                    $type = strtolower(trim((string) ($adv['component_type'] ?? '')));
                    $slug = strtolower(trim((string) ($adv['slug'] ?? '')));
                    if ($type !== '' && $slug !== '') {
                        $byComponent[$type . '/' . $slug][] = $adv;
                    }
                }
                $active = [
                    'loaded'       => true,
                    'verified'     => true,
                    'source'       => 'advisory_snapshot_store',
                    'version'      => (string) ($loaded['snapshot_version'] ?? '0.0.1'),
                    'generated_at' => (int) ($loaded['generated_at'] ?? 0),
                    'sources'      => self::sources($loaded),
                    'by_component' => $byComponent,
                ];

            }
        }

        if ($active !== null) {
            return self::$memoizedIndex = $active;
        }

        self::$memoizedIndex = [
            'loaded'       => false,
            'verified'     => false,
            'source'       => 'none',
            'version'      => '',
            'generated_at' => 0,
            'sources'      => [],
            'by_component' => [],
        ];
        return self::$memoizedIndex;
    }

    /** @return list<string> */
    private static function sources(array $snapshot): array {
        $sources = is_array($snapshot['sources'] ?? null) ? $snapshot['sources'] : [];
        return array_values(array_filter(array_slice($sources, 0, 8), static fn ($source): bool =>
            is_string($source) && $source !== '' && strlen($source) <= 128));
    }

    /** Describe the exact index selected by matching. Missing dates cannot establish freshness.
     * @return array<string,mixed>
     */
    public static function health(): array {
        $index = self::loadVerifiedIndex();
        $import = AdvisorySnapshotStore::get_status();
        $generated = $index['generated_at'];
        $age = $generated > 0 && $generated <= time() ? time() - $generated : null;
        $stale = $age === null || $age > AdvisorySnapshotStore::DEFAULT_STALE_TTL;
        $count = 0;
        $withdrawn = 0;
        foreach ($index['by_component'] as $rows) {
            foreach ($rows as $row) {
                ++$count;
                if (!empty($row['withdrawn'])) {
                    ++$withdrawn;
                }
            }
        }
        $trusted = $index['verified'] && $age !== null && $count > $withdrawn;
        return [
            'has_snapshot' => $index['loaded'],
            'source' => $index['source'],
            'sources' => $index['sources'],
            'snapshot_version' => $index['version'],
            'generated_at' => $generated,
            'age_seconds' => $age,
            'imported_at' => (int) ($import['imported_at'] ?? 0),
            'imported_version' => (string) ($import['snapshot_version'] ?? ''),
            'verified_signature' => $index['verified'],
            'entry_count' => $count,
            'withdrawn_count' => $withdrawn,
            'stale' => $stale,
            'coverage_status' => $trusted ? ($stale ? 'stale' : 'verified') : 'unknown',
        ];
    }
    /**
     * Match a single WordPress component (`core`|`plugin`|`theme`) strictly offline in local RAM.
     *
     * @return array{verdict: string, matches: list<array<string, mixed>>, virtual_patches: list<array<string, string>>, snapshot_source: string}
     */
    public static function matchComponent(string $type, string $slug, string $installedVersion): array {
        $index = self::loadVerifiedIndex();
        if (!$index['loaded']) {
            return [
                'verdict'         => 'unknown',
                'matches'         => [],
                'virtual_patches' => [],
                'snapshot_source' => 'none',
            ];
        }

        $key = strtolower(trim($type)) . '/' . strtolower(trim($slug));
        $records = $index['by_component'][$key] ?? [];
        if (empty($records)) {
            return [
                'verdict'         => 'unknown',
                'matches'         => [],
                'virtual_patches' => [],
                'snapshot_source' => $index['source'],
            ];
        }

        $cleanVer       = ltrim(trim($installedVersion), 'vV');
        $matches        = [];
        $virtualPatches = [];
        $hasUnknown     = false;
        $hasActive      = false;

        foreach ($records as $adv) {
            if (!empty($adv['withdrawn'])) {
                continue;
            }
            $bounds = is_array($adv['version_bounds'] ?? null) ? $adv['version_bounds'] : [];
            $hasActive = true;
            $state  = self::evaluateVersionBounds($cleanVer, $bounds);
            if ($state === 'affected') {
                $matches[] = $adv;
                if (is_array($adv['virtual_patch'] ?? null) && !empty($adv['virtual_patch']['wirefilter'])) {
                    $virtualPatches[] = [
                        'id'         => (string) ($adv['virtual_patch']['id'] ?? ($adv['id'] ?? 'VP-CVE')),
                        'slug'       => strtolower(trim($slug)),
                        'wirefilter' => (string) $adv['virtual_patch']['wirefilter'],
                    ];
                }
            } elseif ($state === 'unknown') {
                $hasUnknown = true;
            }
        }

        $verdict = !empty($matches) ? 'affected' : (!$hasActive || $hasUnknown ? 'unknown' : 'unaffected');

        return [
            'verdict'         => $verdict,
            'matches'         => $matches,
            'virtual_patches' => $virtualPatches,
            'snapshot_source' => $index['source'],
        ];
    }

    /**
     * Scan installed WordPress Core, plugins, and themes completely offline (< 5 ms target).
     *
     * @param array{core?: string, plugins?: array<string, string>, themes?: array<string, string>}|null $inventory
     * @return array<string, mixed>
     */
    public static function scanInstalledInventory(?array $inventory = null): array {
        $t0 = hrtime(true);
        $index = self::loadVerifiedIndex();

        if ($inventory === null) {
            $inventory = self::collectLocalInventory();
        }

        $results        = [];
        $affectedCount  = 0;
        $virtualPatches = [];

        $coreVer = (string) ($inventory['core'] ?? '');
        if ($coreVer !== '') {
            $coreRes = self::matchComponent('core', 'wordpress', $coreVer);
            if ($coreRes['verdict'] === 'affected') {
                $affectedCount++;
            }
            $results['core/wordpress'] = $coreRes;
        }

        foreach (($inventory['plugins'] ?? []) as $slug => $version) {
            $r = self::matchComponent('plugin', (string) $slug, (string) $version);
            if ($r['verdict'] === 'affected') {
                $affectedCount++;
                foreach ($r['virtual_patches'] as $vp) {
                    $virtualPatches[] = $vp;
                }
            }
            $results['plugin/' . strtolower((string) $slug)] = $r;
        }

        foreach (($inventory['themes'] ?? []) as $slug => $version) {
            $r = self::matchComponent('theme', (string) $slug, (string) $version);
            if ($r['verdict'] === 'affected') {
                $affectedCount++;
                foreach ($r['virtual_patches'] as $vp) {
                    $virtualPatches[] = $vp;
                }
            }
            $results['theme/' . strtolower((string) $slug)] = $r;
        }

        return [
            'snapshot_loaded'  => $index['loaded'],
            'snapshot_source'  => $index['source'],
            'snapshot_version' => $index['version'],
            'components_total' => count($results),
            'affected_count'   => $affectedCount,
            'virtual_patches'  => $virtualPatches,
            'elapsed_ms'       => round((hrtime(true) - $t0) / 1e6, 3),
            'results'          => $results,
        ];
    }

    /**
     * Extract declarative virtual-patch Wirefilter clauses strictly for installed slugs.
     *
     * @param list<string>|null $installedSlugs
     * @return list<array{id: string, slug: string, wirefilter: string}>
     */
    public static function getVirtualPatchClausesForInstalled(?array $installedSlugs = null): array {
        $index = self::loadVerifiedIndex();
        if (!$index['loaded']) {
            return [];
        }

        $inventory = self::collectLocalInventory();
        $slugSet = $installedSlugs === null ? null : array_fill_keys(
            array_map(static fn(string $slug): string => strtolower(trim($slug)), $installedSlugs),
            true
        );

        $clauses = [];
        $seen    = [];
        foreach ($index['by_component'] as $compKey => $list) {
            $parts = explode('/', $compKey, 2);
            $slug  = $parts[1] ?? '';
            $version = match ($parts[0]) {
                'plugin' => $inventory['plugins'][$slug] ?? '',
                'theme' => $inventory['themes'][$slug] ?? '',
                default => '',
            };
            if ($version === '' || ($slugSet !== null && !isset($slugSet[$slug]))) {
                continue;
            }
            foreach ($list as $adv) {
                $bounds = is_array($adv['version_bounds'] ?? null) ? $adv['version_bounds'] : [];
                if (!empty($adv['withdrawn']) || self::evaluateVersionBounds(ltrim(trim($version), 'vV'), $bounds) !== 'affected') {
                    continue;
                }
                $vp = $adv['virtual_patch'] ?? null;
                if (!is_array($vp) || empty($vp['wirefilter'])) {
                    continue;
                }
                $vpId = (string) ($vp['id'] ?? ($adv['id'] ?? ''));
                if ($vpId === '' || isset($seen[$vpId])) {
                    continue;
                }
                $seen[$vpId] = true;
                $clauses[]   = [
                    'id'         => $vpId,
                    'slug'       => $slug,
                    'wirefilter' => (string) $vp['wirefilter'],
                ];
            }
        }

        return $clauses;
    }

    /**
     * Pull the latest anonymous static Ed25519-signed advisory feed using `If-None-Match` (HTTP 304).
     * Transmits ZERO plugin slugs, ZERO site URLs, and ZERO identifiers.
     *
     * @return array<string, mixed>
     */
    public static function syncAnonymousFeed(string $feedUrl = AdvisorySnapshotRefresh::URL): array {
        $headers = [
            'Accept'          => 'application/json',
            'Accept-Encoding' => 'identity',
        ];
        $cachedEtag = FastStateStore::get(self::STATE_NAMESPACE, self::ETAG_STATE_KEY, '');
        if (is_string($cachedEtag) && $cachedEtag !== '') {
            $headers['If-None-Match'] = $cachedEtag;
        }

        $response = PrivacyGateway::httpRequest(
            PrivacyGateway::CHANNEL_CVE_BULK_FEED,
            $feedUrl,
            [
                'method'              => 'GET',
                'timeout'             => 15,
                'redirection'         => 0,
                'decompress'          => false,
                'limit_response_size' => self::MAX_FEED_BYTES + 1,
                'user-agent'          => 'WebCarePro-AdvisoryFeed',
                'headers'             => $headers,
            ]
        );

        if (is_wp_error($response)) {
            return [
                'success'         => false,
                'privacy_blocked' => ($response->get_error_code() === 'webcare_privacy_blocked'),
                'error'           => $response->get_error_message(),
            ];
        }

        $code = (int) wp_remote_retrieve_response_code($response);
        if ($code === 304) {
            return [
                'success'      => true,
                'not_modified' => true,
                'retained'     => true,
            ];
        }
        if ($code !== 200) {
            return [
                'success'   => false,
                'http_code' => $code,
                'error'     => __('Signed advisory feed unavailable; retained existing verified snapshot.', 'webcare-pro-security'),
            ];
        }

        $body = (string) wp_remote_retrieve_body($response);
        $etag = wp_remote_retrieve_header($response, 'etag');
        if ($body === '' || strlen($body) > self::MAX_FEED_BYTES || !json_validate($body)) {
            return [
                'success' => false,
                'error'   => __('Invalid or oversized advisory feed response.', 'webcare-pro-security'),
            ];
        }

        $decoded = json_decode($body, true);
        if (!is_array($decoded) || !is_array($decoded['advisories'] ?? null)) {
            return [
                'success' => false,
                'error'   => __('Malformed advisory snapshot JSON payload.', 'webcare-pro-security'),
            ];
        }

        // Verify envelope Ed25519 signature against pinned/rotated public key set (honoring revocations) before writing
        $verified_key_ok = false;
        $pubHex = CleanHashFilter::getPinnedPublicKeyHex();
        if (self::verifyEnvelopeSignature($decoded, $pubHex)) {
            $verified_key_ok = true;
        }
        if (!$verified_key_ok) {
            return [
                'success' => false,
                'error'   => __('Advisory snapshot Ed25519 signature verification failed; rejected.', 'webcare-pro-security'),
            ];
        }

        // Anti-rollback check: reject snapshots older than the currently installed live snapshot.
        $livePath = self::getLiveSnapshotPath();
        if (is_file($livePath)) {
            $existing_raw = @file_get_contents($livePath, false, null, 0, 16384);
            if (is_string($existing_raw) && $existing_raw !== '') {
                $new_ts = (int) strtotime((string) ($decoded['generated_at'] ?? ''));
                $old_ts = preg_match('/"generated_at"\s*:\s*"([^"]+)"/', $existing_raw, $om) === 1 ? (int) strtotime($om[1]) : 0;
                $new_ver = (int) ($decoded['snapshot_version'] ?? 0);
                $old_ver = preg_match('/"snapshot_version"\s*:\s*(\d+)/', $existing_raw, $vm) === 1 ? (int) $vm[1] : 0;
                if (($old_ts > 0 && $new_ts > 0 && $new_ts < $old_ts) || ($old_ver > 0 && $new_ver > 0 && $new_ver < $old_ver)) {
                    return [
                        'success' => false,
                        'error'   => __('Advisory snapshot rollback rejected: incoming generation is older than current live snapshot.', 'webcare-pro-security'),
                    ];
                }
            }
        }

        $liveDir  = dirname($livePath);
        if (!is_dir($liveDir)) {
            wp_mkdir_p($liveDir);
        }

        $tmpPath = $livePath . '.tmp.' . bin2hex(random_bytes(4));
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Atomic temp-file write in private Vault directory.
        $written = @file_put_contents($tmpPath, $body, LOCK_EX);
        if ($written !== strlen($body)) {
            wp_delete_file($tmpPath);
            return [
                'success' => false,
                'error'   => __('Failed to persist verified advisory snapshot atomically.', 'webcare-pro-security'),
            ];
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Restrict private Vault intelligence file to owner read/write.
        @chmod($tmpPath, 0600);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic same-directory swap into Vault live path.
        if (!@rename($tmpPath, $livePath)) {
            wp_delete_file($tmpPath);
            return [
                'success' => false,
                'error'   => __('Atomic swap of advisory snapshot failed.', 'webcare-pro-security'),
            ];
        }
        // Remove any stale detached .sig so verifyArtifactSignature() validates the new envelope signature instead.
        if (is_file($livePath . '.sig')) {
            wp_delete_file($livePath . '.sig');
        }

        if (is_string($etag) && trim($etag) !== '') {
            FastStateStore::set(self::STATE_NAMESPACE, self::ETAG_STATE_KEY, sanitize_text_field($etag), 30 * DAY_IN_SECONDS);
        }

        self::resetCache();
        return [
            'success'          => true,
            'advisory_count'   => count($decoded['advisories']),
            'snapshot_version' => (string) ($decoded['snapshot_version'] ?? '0.0.1'),
            'path'             => $livePath,
        ];
    }

    /**
     * Verify a local artifact using detached `<file>.sig` (preferred) or embedded envelope signature.
     */
    private static function verifyArtifactSignature(string $artifactPath, string $pubHex): bool {
        if (
            defined('WEBCAREPROSCAN_TESTING')
            && WEBCAREPROSCAN_TESTING
            && self::$allowUnsignedInTests
            && self::$customSeedPath !== null
            && str_replace('\\', '/', self::$customSeedPath) === str_replace('\\', '/', $artifactPath)
            && !function_exists('sodium_crypto_sign_verify_detached')
        ) {
            return true;
        }
        if ($pubHex === '' || strlen($pubHex) !== 64) {
            return false;
        }
        $sigPath = $artifactPath . '.sig';
        if (is_file($sigPath) && is_readable($sigPath)) {
            return CleanHashFilter::verifyDetachedEd25519File($artifactPath, $pubHex);
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reading local Vault artifact for envelope verification.
        $raw = @file_get_contents($artifactPath);
        if (!is_string($raw) || $raw === '' || !json_validate($raw)) {
            return false;
        }
        $decoded = json_decode($raw, true);
        return is_array($decoded) && self::verifyEnvelopeSignature($decoded, $pubHex);
    }

    /**
     * Verify canonical JSON envelope Ed25519 signature against pinned public key.
     *
     * @param array<string, mixed> $decoded
     */
    private static function verifyEnvelopeSignature(array $decoded, string $pubHex): bool {
        if ($pubHex === '' || strlen($pubHex) !== 64 || !function_exists('sodium_crypto_sign_verify_detached')) {
            return false;
        }
        $sigB64 = (string) ($decoded['signature'] ?? '');
        // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Decoding Ed25519 signature bytes from signed advisory envelope.
        $sigBin = base64_decode($sigB64, true);
        $pubBin = @hex2bin($pubHex);
        if (!is_string($sigBin) || strlen($sigBin) !== SODIUM_CRYPTO_SIGN_BYTES || !is_string($pubBin) || strlen($pubBin) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
            return false;
        }
        $canonical = AdvisorySnapshotStore::canonicalize_payload($decoded);
        try {
            return sodium_crypto_sign_verify_detached($sigBin, $canonical, $pubBin);
        } catch (\Throwable $e) {
            return false;
        }
    }

    /**
     * Evaluate whether `$installedVersion` falls within normalized `version_bounds`.
     *
     * @param array<string, mixed> $bounds
     * @return 'affected'|'unaffected'|'unknown'
     */
    private static function evaluateVersionBounds(string $installedVersion, array $bounds): string {
        if ($installedVersion === '' || !empty($bounds['unsupported_range'])) {
            return 'unknown';
        }

        $hasConstraint = false;

        if (!empty($bounds['introduced']) && is_string($bounds['introduced'])) {
            $hasConstraint = true;
            $intro         = ltrim(trim($bounds['introduced']), 'vV');
            $inclusive     = array_key_exists('introduced_inclusive', $bounds) ? (bool) $bounds['introduced_inclusive'] : true;
            $op            = $inclusive ? '>=' : '>';
            if (!version_compare($installedVersion, $intro, $op)) {
                return 'unaffected';
            }
        }

        if (!empty($bounds['fixed']) && is_string($bounds['fixed'])) {
            $hasConstraint = true;
            $fixed         = ltrim(trim($bounds['fixed']), 'vV');
            if (!version_compare($installedVersion, $fixed, '<')) {
                return 'unaffected';
            }
        }

        if (!empty($bounds['max_affected']) && is_string($bounds['max_affected'])) {
            $hasConstraint = true;
            $maxAff        = ltrim(trim($bounds['max_affected']), 'vV');
            if (!version_compare($installedVersion, $maxAff, '<=')) {
                return 'unaffected';
            }
        }

        if (!$hasConstraint && array_intersect_key($bounds, array_flip(['min_inclusive', 'min_exclusive', 'max_inclusive', 'max_exclusive']))) {
            return match (AdvisorySnapshotStore::evaluate_snapshot_bounds($installedVersion, $bounds)) {
                'vulnerable' => 'affected',
                'safe', 'not_vulnerable' => 'unaffected',
                default => 'unknown',
            };
        }

        if (!$hasConstraint && !empty($bounds['range']) && is_string($bounds['range']) && class_exists(CVEIntelligenceService::class)) {
            $hasConstraint = true;
            $tri = CVEIntelligenceService::evaluate_version_range_tri_state($installedVersion, $bounds['range']);
            return $tri === 'vulnerable' ? 'affected' : ($tri === 'not_vulnerable' ? 'unaffected' : 'unknown');
        }

        return $hasConstraint ? 'affected' : 'unknown';
    }

    /**
     * Collect installed WordPress Core, plugin, and theme versions locally (zero external calls).
     *
     * @return array{core: string, plugins: array<string, string>, themes: array<string, string>}
     */
    private static function collectLocalInventory(): array {
        $core    = isset($GLOBALS['wp_version']) && is_string($GLOBALS['wp_version']) ? $GLOBALS['wp_version'] : '';
        $plugins = [];
        $themes  = [];

        if (function_exists('get_plugins')) {
            foreach (get_plugins() as $file => $meta) {
                if (!is_string($file)) {
                    continue;
                }
                $slug = str_contains($file, '/') ? explode('/', $file, 2)[0] : pathinfo($file, PATHINFO_FILENAME);
                $ver  = trim((string) ($meta['Version'] ?? ''));
                if ($slug !== '' && $ver !== '') {
                    $plugins[strtolower($slug)] = $ver;
                }
            }
        }

        if (function_exists('wp_get_themes')) {
            foreach (wp_get_themes() as $slug => $themeObj) {
                if (is_string($slug)) {
                    $ver = trim((string) $themeObj->get('Version'));
                    if ($ver !== '') {
                        $themes[strtolower($slug)] = $ver;
                    }
                }
            }
        }

        return [
            'core'    => $core,
            'plugins' => $plugins,
            'themes'  => $themes,
        ];
    }
}
