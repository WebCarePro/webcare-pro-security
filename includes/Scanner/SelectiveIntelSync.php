<?php
declare(strict_types=1);

namespace WebCareProScanner\Scanner;

use WebCareProScanner\Integrity\StackManifestVerifier;
use WebCareProScanner\Integrity\VendorSkeletonFilter;
use WebCareProScanner\Kernel\PrivacyGateway;
use WebCareProScanner\Vault\SecretVault;
use WebCareProScanner\Vault\VaultLocator;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * SelectiveIntelSync
 *
 * Opt-in `k`-anonymous 3-hex prefix shard synchronizer for `WebCarePro/webcare-intelligence`
 * (GitHub Pages Fastly CDN). Never transmits plugin/theme slugs, versions, or site URLs;
 * verifies both outer `WCPSHRD1` and inner `WCPPKG1\0` offline Ed25519 signatures against
 * `WEBCAREPROSCAN_ECOSYSTEM_PUBKEY` before persisting matched `.pkg` envelopes into the
 * private Vault (`0600`) and compiling local BLAKE2b-256 sealed `stack-manifest.dat` (`WCPSITE1`)
 * and `site-route-profiles.json`.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class SelectiveIntelSync {

    // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Opt-in k-anonymous Ed25519-signed static hash feed endpoint, not an offloaded asset.
    public const string DEFAULT_BASE_URL       = 'https://webcarepro.github.io/webcare-intelligence/v1';
    public const string SHARD_MAGIC            = 'WCPSHRD1';
    public const string PKG_MAGIC              = "WCPPKG1\0";
    public const int SHARD_HEADER_BYTES        = 96;
    public const int SHARD_DIR_ENTRY_BYTES     = 24;
    public const int PKG_HEADER_BYTES          = 88;
    public const int PKG_FILE_RECORD_BYTES     = 28;
    public const int TLV_TAG_ROUTE_GENOME      = 0x02;
    public const int TLV_TAG_CAF_BEHAVIOR      = 0x03;
    public const int MAX_SHARD_BYTES           = 1048576; // 1 MB
    public const int MAX_META_BYTES            = 65536;   // 64 KB
    public const int SHARD_DIGEST_INDEX_BYTES   = 4096 * 32;
    private const int MAX_ROUTE_PROFILE_BYTES  = 524288;
    public const string ROUTE_PROFILES_FILE    = 'site-route-profiles.json';
    private const string GENERATION_FILE       = 'committed-feed.json';
    public const string ROUTE_SUBKEY_CONTEXT   = 'wcp-route-profiles-v1';

    public static ?string $customBaseUrl       = null;
    public static ?string $customLocalFeedDir  = null;

    /** @var array<string, mixed>|null */
    private static ?array $cachedRouteProfiles = null;

    public static function resetCache(): void {
        self::$cachedRouteProfiles = null;
        StackManifestVerifier::resetCache();
    }

    /**
     * Compute 3-hex bucket ID (`000`..`fff`) and 16-byte lookup key for `type:slug`.
     *
     * @return array{canonical_id: string, id_key128: string, shard_hex: string, bucket_id: int, subdir: string}
     */
    public static function computeShardAddress(string $componentType, string $slug): array {
        $canonical = strtolower(trim($componentType)) . ':' . strtolower(trim($slug));
        $digest    = hash('sha256', $canonical, true);
        $shardHex  = substr(bin2hex($digest), 0, 3);
        return [
            'canonical_id' => $canonical,
            'id_key128'    => substr($digest, 0, 16),
            'shard_hex'    => $shardHex,
            'bucket_id'    => (int) hexdec($shardHex),
            'subdir'       => $shardHex[0],
        ];
    }

    /**
     * Directory holding verified offline Ed25519-signed `WCPPKG1\0` `.pkg` envelopes inside Vault.
     */
    public static function getPackagesDir(): string {
        return self::getGenerationDir() . '/packages';
    }

    /**
     * Path to BLAKE2b-256 sealed `site-route-profiles.json` inside Vault.
     */
    public static function getRouteProfilesPath(): string {
        return self::getGenerationDir() . '/' . self::ROUTE_PROFILES_FILE;
    }

    public static function getGenerationDir(): string {
        $generation = self::readGeneration();
        $name = is_array($generation) ? $generation['directory'] : 'unconfigured';
        return VaultLocator::getIntelligenceDir() . '/' . $name;
    }

    /** @return array{directory: string, epoch: int, committed_at: int}|null */
    private static function readGeneration(): ?array {
        $path = VaultLocator::getIntelligenceDir() . '/' . self::GENERATION_FILE;
        if (!is_file($path)) {
            return null;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Bounded local pointer.
        $bytes = @file_get_contents($path, false, null, 0, 1024);
        $record = is_string($bytes) ? json_decode($bytes, true) : null;
        if (!is_array($record) || !is_string($record['directory'] ?? null) || !is_int($record['epoch'] ?? null)
            || !is_int($record['committed_at'] ?? null) || !is_string($record['mac'] ?? null)
            || preg_match('/\Ageneration-[a-f0-9]{24}\z/', $record['directory']) !== 1) {
            return null;
        }
        $fields = [$record['directory'], $record['epoch'], $record['committed_at']];
        $mac = hash_hmac('sha256', implode('|', $fields), SecretVault::deriveSubkey('wcp-feed-generation', 32));
        return hash_equals($mac, $record['mac']) ? $record : null;
    }

    private static function commitGeneration(string $directory, int $epoch): bool {
        $name = basename($directory);
        $time = time();
        $record = [
            'directory' => $name,
            'epoch' => $epoch,
            'committed_at' => $time,
            'mac' => hash_hmac('sha256', implode('|', [$name, $epoch, $time]), SecretVault::deriveSubkey('wcp-feed-generation', 32)),
        ];
        $json = wp_json_encode($record);
        return is_string($json) && self::atomicWritePrivateFile(VaultLocator::getIntelligenceDir() . '/' . self::GENERATION_FILE, $json);
    }

    private static function deleteGeneration(string $directory): void {
        foreach (glob($directory . '/packages/*.pkg') ?: [] as $package) {
            wp_delete_file($package);
        }
        foreach ([StackManifestVerifier::MANIFEST_FILENAME, self::ROUTE_PROFILES_FILE] as $filename) {
            if (is_file($directory . '/' . $filename)) {
                wp_delete_file($directory . '/' . $filename);
            }
        }
        if (is_dir($directory . '/packages')) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Remove only an empty private staging directory without requesting FTP credentials.
            @rmdir($directory . '/packages');
        }
        if (is_dir($directory)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Remove only an empty private staging directory without requesting FTP credentials.
            @rmdir($directory);
        }
    }

    public static function invalidateRouteProfiles(): void {
        $path = self::getRouteProfilesPath();
        if (is_file($path)) {
            wp_delete_file($path);
        }
        self::resetCache();
    }

    /**
     * Return operational status summary for WP-CLI (`wp webcare intel status`), REST, and UI.
     *
     * @return array<string, mixed>
     */
    public static function getStatus(): array {
        $summary     = StackManifestVerifier::getSummary();
        $gbdt        = QuorumScorer::loadGbdtModel();
        $skelCount   = class_exists(VendorSkeletonFilter::class) ? VendorSkeletonFilter::getVerifiedCount() : 0;
        $cafCount    = (
            class_exists(\WebCareProScanner\Firewall\CAF\BehaviorPackReader::class)
            && method_exists(\WebCareProScanner\Firewall\CAF\BehaviorPackReader::class, 'getVerifiedCount')
        )
            ? \WebCareProScanner\Firewall\CAF\BehaviorPackReader::getVerifiedCount()
            : 0;
        $generation  = self::readGeneration();
        $epoch       = $generation['epoch'] ?? 0;
        $lastSyncAt  = $generation['committed_at'] ?? 0;
        $routeProfs  = self::loadVerifiedRouteProfiles();

        return [
            'channel_allowed'         => PrivacyGateway::isChannelAllowed(PrivacyGateway::CHANNEL_SELECTIVE_INTEL),
            'strict_local_mode'       => PrivacyGateway::isStrictLocalMode(),
            'manifest_valid'          => $summary['manifest_valid'],
            'epoch'                   => $epoch,
            'last_sync_at'            => $lastSyncAt,
            'verified_plugins'        => $summary['verified_plugins'],
            'verified_themes'         => $summary['verified_themes'],
            'unmanaged_components'    => $summary['unmanaged_components'],
            'total_indexed_files'     => $summary['total_indexed_files'],
            'gbdt_model_verified'     => is_array($gbdt) && !empty($gbdt['verified_signature']),
            'gbdt_tree_count'         => is_array($gbdt) && is_array($gbdt['trees'] ?? null) ? count($gbdt['trees']) : 0,
            'skeleton_count'          => $skelCount,
            'caf_behavior_pack_count' => $cafCount,
            'route_profile_count'     => is_array($routeProfs) ? count($routeProfs['routes'] ?? []) : 0,
        ];
    }

    /**
     * Synchronize and activate a signed generation for the installed inventory.
     *
     * @param list<array<string, mixed>>|null $inventoryOverride Optional inventory for tests.
     * @return array<string, mixed>
     */
    public static function syncInstalledStack(?array $inventoryOverride = null): array {
        $usingLocalFeed = (self::$customLocalFeedDir !== null && self::$customLocalFeedDir !== '' && is_dir(self::$customLocalFeedDir));

        if (!$usingLocalFeed && !PrivacyGateway::isChannelAllowed(PrivacyGateway::CHANNEL_SELECTIVE_INTEL)) {
            return [
                'synced'          => false,
                'privacy_blocked' => true,
                'reason'          => 'privacy_channel_disabled',
            ];
        }

        $stateDir = VaultLocator::getStateDir();
        if (!is_dir($stateDir)) {
            wp_mkdir_p($stateDir);
        }
        $lockPath = rtrim(str_replace('\\', '/', $stateDir), '/') . '/selective-intel-sync.lock';
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $lockFp = @fopen($lockPath, 'c+b');
        if (!is_resource($lockFp)) {
            return ['synced' => false, 'reason' => 'lock_open_failed'];
        }
        if (!@flock($lockFp, LOCK_EX | LOCK_NB)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($lockFp);
            return ['synced' => false, 'reason' => 'sync_already_in_progress'];
        }

        $stage = null;
        $committed = false;
        try {
            $pubHex = CleanHashFilter::getPinnedPublicKeyHex();
            if ($pubHex === '' || strlen($pubHex) !== 64 || !function_exists('sodium_crypto_sign_verify_detached')) {
                return ['synced' => false, 'reason' => 'ed25519_unavailable'];
            }

            $inventory = $inventoryOverride ?? self::collectInstalledInventory();
            $dataRoot = VaultLocator::getIntelligenceDir();
            $previous = self::readGeneration();
            if ($previous === null && is_file($dataRoot . '/' . self::GENERATION_FILE)) {
                return ['synced' => false, 'reason' => 'generation_pointer_invalid'];
            }
            $stage = $dataRoot . '/generation-' . bin2hex(random_bytes(12));
            $pkgDir = $stage . '/packages';
            if (!is_dir($pkgDir)) {
                wp_mkdir_p($pkgDir);
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
                @chmod($pkgDir, 0700);
            }

            // 1. Fetch & verify meta.json + meta.json.sig + anti-rollback monotonic epoch check
            $metaRes = self::fetchAndVerifyMeta($pubHex);
            if (empty($metaRes['ok'])) {
                return [
                    'synced' => false,
                    'reason' => (string) ($metaRes['reason'] ?? 'meta_verification_failed'),
                ];
            }

            $remoteEpoch      = (int) $metaRes['epoch'];
            $highestSeenEpoch = $previous['epoch'] ?? 0;
            if ($highestSeenEpoch > 0 && $remoteEpoch < $highestSeenEpoch) {
                return [
                    'synced'         => false,
                    'reason'         => 'webcare_intel_epoch_rollback',
                    'remote_epoch'   => $remoteEpoch,
                    'highest_epoch'  => $highestSeenEpoch,
                ];
            }
            $digestIndex = self::fetchShardDigestIndex((string) ($metaRes['meta']['shard_index_sha256'] ?? ''));
            if ($digestIndex === null) {
                return ['synced' => false, 'reason' => 'shard_digest_index_unavailable'];
            }

            // Each published generation covers every requested installed component.
            /** @var array<string, list<array{type: string, slug: string, shard_hex: string, id_key128: string, bucket_id: int, subdir: string}>> $buckets */
            $buckets = [];
            foreach ($inventory as $item) {
                $type       = strtolower((string) ($item['type'] ?? 'plugin'));
                $candidates = is_array($item['candidate_slugs'] ?? null) ? $item['candidate_slugs'] : [strtolower((string) ($item['dir_slug'] ?? ''))];
                foreach (array_slice(array_unique(array_filter($candidates)), 0, 2) as $candSlug) {
                    $addr = self::computeShardAddress($type, $candSlug);
                    // Prefix bucket map key so PHP never coerces all-digit 3-hex keys (e.g. '738') into integers
                    $buckets['s_' . $addr['shard_hex']][] = [
                        'type'      => $type,
                        'slug'      => $candSlug,
                        'shard_hex' => $addr['shard_hex'],
                        'id_key128' => $addr['id_key128'],
                        'bucket_id' => $addr['bucket_id'],
                        'subdir'    => $addr['subdir'],
                    ];
                }
            }

            $shardsFetched   = 0;
            $packagesSaved   = 0;
            $rejectedShards  = 0;
            $rejectedPkgs    = 0;
            $failedWrites    = 0;

            // 3. Fetch each unique 3-hex shard once, verify outer WCPSHRD1 + inner WCPPKG1 Ed25519 signatures
            foreach ($buckets as $targets) {
                $shardHex   = (string) $targets[0]['shard_hex'];
                $subdir     = (string) $targets[0]['subdir'];
                $bucketId   = (int) $targets[0]['bucket_id'];
                $shardResp = self::fetchShardBytes($subdir, $shardHex);
                if (empty($shardResp['ok']) || !is_string($shardResp['body'] ?? null)) {
                    $rejectedShards++;
                    continue;
                }

                $shardsFetched++;
                $body = $shardResp['body'];
                if (!hash_equals(substr($digestIndex, $bucketId * 32, 32), hash('sha256', $body, true))) {
                    $rejectedShards++;
                    unset($body);
                    continue;
                }
                $parsedShard = self::verifyAndParseShard($body, $bucketId, $pubHex);
                if ($parsedShard === null) {
                    $rejectedShards++;
                    unset($body);
                    continue;
                }

                if ($parsedShard['epoch'] !== $remoteEpoch) {
                    $rejectedShards++;
                    unset($body);
                    continue;
                }

                foreach ($targets as $t) {
                    $slice = self::lookupPackageInShard($body, $parsedShard['directory'], $t['id_key128']);
                    if ($slice === null) {
                        continue;
                    }
                    $parsedPkg = self::verifyAndParsePackage($slice, $pubHex);
                    if ($parsedPkg === null) {
                        $rejectedPkgs++;
                        continue;
                    }
                    if ($parsedPkg['epoch'] !== $remoteEpoch || $parsedPkg['type_str'] !== $t['type'] || $parsedPkg['slug'] !== $t['slug']) {
                        $rejectedPkgs++;
                        continue;
                    }

                    $destPath = self::packageFilePath($t['type'], $t['slug'], $pkgDir);
                    if (self::atomicWritePrivateFile($destPath, $slice)) {
                        $packagesSaved++;
                    } else {
                        $failedWrites++;
                    }
                }

                // Immediately release unrelated packages from RAM
                unset($body, $parsedShard);
            }

            if ($rejectedShards > 0 || $rejectedPkgs > 0 || $failedWrites > 0) {
                return [
                    'synced' => false,
                    'reason' => 'generation_incomplete',
                    'rejected_shards' => $rejectedShards,
                    'rejected_packages' => $rejectedPkgs,
                    'failed_writes' => $failedWrites,
                ];
            }

            $compiled = self::rebuildManifestFromVerifiedPackages($inventory, $pubHex, $remoteEpoch, $stage);
            if ($inventoryOverride === null && $inventory !== self::collectInstalledInventory()) {
                return ['synced' => false, 'reason' => 'installed_stack_changed'];
            }
            $committed = !empty($compiled['success']) && self::commitGeneration($stage, $remoteEpoch);
            if ($committed) {
                self::resetCache();
                StackManifestVerifier::resetCache();
                if ($inventoryOverride === null && class_exists(\WebCareProScanner\Core\CompiledStackManifest::class)) {
                    \WebCareProScanner\Core\CompiledStackManifest::compile();
                }
                foreach (glob($dataRoot . '/generation-*', GLOB_ONLYDIR) ?: [] as $directory) {
                    if ($directory !== $stage && basename($directory) !== ($previous['directory'] ?? null)
                        && (int) @filemtime($directory) < time() - 3600 && !is_link($directory)) {
                        self::deleteGeneration($directory);
                    }
                }
            }

            return [
                'synced'            => $committed,
                'epoch'             => $remoteEpoch,
                'shards_requested'  => count($buckets),
                'shards_fetched'    => $shardsFetched,
                'packages_saved'    => $packagesSaved,
                'rejected_shards'   => $rejectedShards,
                'rejected_packages' => $rejectedPkgs,
                'manifest'          => $compiled,
            ];
        } finally {
            if ($stage !== null && !$committed) {
                self::deleteGeneration($stage);
            }
            @flock($lockFp, LOCK_UN);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($lockFp);
        }
    }

    /**
     * Re-verify every active `.pkg` envelope in `Vault/intelligence/packages/` against the pinned
     * offline Ed25519 public key and compile local `WCPSITE1` (`stack-manifest.dat`) + `site-route-profiles.json`.
     *
     * @param list<array<string, mixed>>|null $inventoryOverride
     * @return array{success: bool, component_count: int, verified_components: int, record_count: int, route_count: int}
     */
    public static function rebuildManifestFromVerifiedPackages(
        ?array $inventoryOverride = null,
        ?string $publicKeyHex = null,
        ?int $requiredEpoch = null,
        ?string $stagingDirectory = null
    ): array {
        $pubHex = ($publicKeyHex !== null && trim($publicKeyHex) !== '')
            ? strtolower(trim($publicKeyHex))
            : CleanHashFilter::getPinnedPublicKeyHex();

        $inventory = $inventoryOverride ?? self::collectInstalledInventory();
        $generationDir = $stagingDirectory ?? self::getGenerationDir();
        $pkgDir = $generationDir . '/packages';
        $requiredEpoch ??= self::readGeneration()['epoch'] ?? null;

        // Determine active package filenames so stale/uninstalled .pkg files are pruned
        $activePkgFiles = [];
        foreach ($inventory as $item) {
            $type       = strtolower((string) ($item['type'] ?? 'plugin'));
            $candidates = is_array($item['candidate_slugs'] ?? null) ? $item['candidate_slugs'] : [strtolower((string) ($item['dir_slug'] ?? ''))];
            foreach ($candidates as $cand) {
                $activePkgFiles[basename(self::packageFilePath($type, (string) $cand, $pkgDir))] = true;
            }
        }

        if (is_dir($pkgDir)) {
            $existing = glob($pkgDir . '/*.pkg');
            if (is_array($existing)) {
                foreach ($existing as $file) {
                    if (!isset($activePkgFiles[basename($file)])) {
                        wp_delete_file($file);
                    }
                }
            }
        }

        $components   = [];
        $fileRecords  = []; // keyed by 12-byte lookup_key96 for dedup + lexicographical sort
        $routeEntries = [];
        $cafBehaviors = [];
        $fpLines      = [];
        $verifiedCnt  = 0;

        foreach ($inventory as $item) {
            $type       = strtolower((string) ($item['type'] ?? 'plugin'));
            $dirSlug    = strtolower((string) ($item['dir_slug'] ?? ''));
            $version    = ltrim(trim((string) ($item['version'] ?? '')), 'vV');
            $isSingle   = !empty($item['is_single_file']);
            $candidates = is_array($item['candidate_slugs'] ?? null) ? $item['candidate_slugs'] : [$dirSlug];

            if ($dirSlug === '' || $version === '') {
                continue;
            }

            $fpLines[]  = $type . ':' . $dirSlug . '=' . $version;
            $compKey128 = StackManifestVerifier::computeCompKey128($type, $dirSlug);
            $verHash64  = substr(hash('sha256', $version, true), 0, 8);
            $compTypeId = $type === 'theme'
                ? StackManifestVerifier::COMP_TYPE_THEME
                : ($isSingle ? StackManifestVerifier::COMP_TYPE_SINGLE_FILE : StackManifestVerifier::COMP_TYPE_PLUGIN);

            $matchedPkg   = null;
            $matchedSlot  = null;
            $matchedVer   = null;

            foreach ($candidates as $candSlug) {
                $pFile = self::packageFilePath($type, (string) $candSlug, $pkgDir);
                if (!is_file($pFile) || !is_readable($pFile)) {
                    continue;
                }
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
                $rawPkg = @file_get_contents($pFile);
                if (!is_string($rawPkg) || $rawPkg === '') {
                    continue;
                }
                $parsed = self::verifyAndParsePackage($rawPkg, $pubHex);
                if ($parsed === null) {
                    // Corrupted or forged .pkg on disk: remove immediately
                    wp_delete_file($pFile);
                    continue;
                }
                if ($parsed['type_str'] !== $type || $parsed['slug'] !== strtolower((string) $candSlug)
                    || ($requiredEpoch !== null && $parsed['epoch'] !== $requiredEpoch)) {
                    continue;
                }
                $matchedPkg = $parsed;
                foreach ($parsed['versions'] as $slotIdx => $vEntry) {
                    if ($vEntry['version'] === $version) {
                        $matchedSlot = $slotIdx;
                        $matchedVer  = $vEntry;
                        break 2;
                    }
                }
            }

            $coverageState = StackManifestVerifier::COVERAGE_UNKNOWN;
            $sourceEpoch   = 0;
            $expTotal      = 0;
            $expExec       = 0;

            if ($matchedPkg !== null && $matchedSlot !== null && $matchedVer !== null) {
                $coverageState = StackManifestVerifier::COVERAGE_EXACT_VERSION;
                $sourceEpoch   = (int) $matchedPkg['epoch'];
                $expTotal      = (int) $matchedVer['expected_total_files'];
                $expExec       = (int) $matchedVer['expected_exec_files'];
                $verifiedCnt++;
            } elseif ($matchedPkg !== null) {
                $coverageState = StackManifestVerifier::COVERAGE_UNLISTED_VER;
                $sourceEpoch   = (int) $matchedPkg['epoch'];
            }

            if ($matchedSlot !== null && is_array($matchedPkg) && !empty($matchedPkg['caf_behavior']) && is_array($matchedPkg['caf_behavior'])) {
                $cafBehaviors[$type . ':' . $dirSlug] = $matchedPkg['caf_behavior'];
            }

            $components[$compKey128] = [
                'comp_key128'          => $compKey128,
                'version_hash64'       => $verHash64,
                'source_epoch'         => $sourceEpoch,
                'expected_total_files' => $expTotal,
                'expected_exec_files'  => $expExec,
                'component_type'       => $compTypeId,
                'coverage_state'       => $coverageState,
                'matched_pkg'          => ($coverageState === StackManifestVerifier::COVERAGE_EXACT_VERSION) ? $matchedPkg : null,
                'matched_slot'         => $matchedSlot,
                'type'                 => $type,
                'dir_slug'             => $dirSlug,
            ];
        }

        // Sort Component Table lexicographically by comp_key128
        ksort($components, SORT_STRING);
        $compTableBytes = '';
        $compIdx        = 0;

        foreach ($components as $comp) {
            $compTableBytes .= $comp['comp_key128']
                . $comp['version_hash64']
                . pack(
                    'NNNCC',
                    $comp['source_epoch'],
                    $comp['expected_total_files'],
                    $comp['expected_exec_files'],
                    $comp['component_type'],
                    $comp['coverage_state']
                )
                . str_repeat("\0", 10);

            if (is_array($comp['matched_pkg']) && is_int($comp['matched_slot'])) {
                $slotBit = 1 << $comp['matched_slot'];
                foreach ($comp['matched_pkg']['files'] as $fRec) {
                    if (((int) $fRec['version_mask'] & $slotBit) === 0) {
                        continue;
                    }
                    $lookupKey96 = StackManifestVerifier::computeLookupKey96FromPathHash(
                        $comp['type'],
                        $comp['dir_slug'],
                        $fRec['path_hash64']
                    );
                    $fileRecords[$lookupKey96] = $lookupKey96
                        . $fRec['content_hash128']
                        . pack('nCC', $compIdx, (int) $fRec['flags'], 0);
                }

                // Extract TLV 0x02 Route Genome profiles matching this version slot
                foreach ($comp['matched_pkg']['route_genomes'] as $rg) {
                    $mask = (int) ($rg['version_mask'] ?? 0xFFFF);
                    if (($mask & $slotBit) !== 0 && !empty($rg['route_key'])) {
                        $routeEntries[] = [
                            'package'          => $comp['type'] . ':' . $comp['dir_slug'],
                            'surface_kind'     => (string) ($rg['surface_kind'] ?? ''),
                            'route_key'        => (string) ($rg['route_key'] ?? ''),
                            'int_only_params'  => array_values(array_filter(array_map('strval', (array) ($rg['int_only_params'] ?? [])))),
                            'slug_only_params' => array_values(array_filter(array_map('strval', (array) ($rg['slug_only_params'] ?? [])))),
                        ];
                    }
                }
            }
            $compIdx++;
        }

        // Sort File Record Table lexicographically by 12-byte lookup_key96
        ksort($fileRecords, SORT_STRING);
        $fileTableBytes = implode('', $fileRecords);

        sort($fpLines, SORT_STRING);
        $stackFp64   = substr(hash('sha256', implode("\n", $fpLines) . "\n", true), 0, 8);
        $compiledAt  = time();
        $header0To31 = StackManifestVerifier::MAGIC
            . pack('nnNJ', 1, count($components), count($fileRecords), $compiledAt)
            . $stackFp64;
        $mac32       = Blake2bHasher::hash(
            $header0To31 . $compTableBytes . $fileTableBytes,
            StackManifestVerifier::deriveMacKey(),
            32
        );
        $manifestBin = $header0To31 . $mac32 . $compTableBytes . $fileTableBytes;

        $manifestPath = $stagingDirectory === null ? StackManifestVerifier::resolveManifestPath()
            : $generationDir . '/' . StackManifestVerifier::MANIFEST_FILENAME;
        $wroteManifest = self::atomicWritePrivateFile($manifestPath, $manifestBin);

        // Write BLAKE2b-sealed site-route-profiles.json (pure JSON — never include synced data as PHP!)
        $wroteRoutes = $wroteManifest && self::writeSealedRouteProfiles(
            $generationDir . '/' . self::ROUTE_PROFILES_FILE,
            $routeEntries,
            $compiledAt,
            bin2hex($mac32),
            $cafBehaviors
        );

        self::resetCache();

        if ($stagingDirectory === null && $wroteRoutes && $inventoryOverride === null && class_exists(\WebCareProScanner\Core\CompiledStackManifest::class)) {
            \WebCareProScanner\Core\CompiledStackManifest::compile();
        }

        return [
            'success'             => $wroteRoutes,
            'component_count'     => count($components),
            'verified_components' => $verifiedCnt,
            'record_count'        => count($fileRecords),
            'route_count'         => count($routeEntries),
            'caf_behavior_count'  => count($cafBehaviors),
        ];
    }

    /**
     * Load BLAKE2b-256 verified `Vault/intelligence/site-route-profiles.json` (memoized per request).
     *
     * @return array{compiled_at: int, routes: list<array<string, mixed>>}|null
     */
    public static function loadVerifiedRouteProfiles(): ?array {
        if (self::$cachedRouteProfiles !== null) {
            return self::$cachedRouteProfiles;
        }

        $path = self::getRouteProfilesPath();
        if (!is_file($path) || !is_readable($path)) {
            return null;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
        $raw = @file_get_contents($path, false, null, 0, self::MAX_ROUTE_PROFILE_BYTES + 1);
        if (!is_string($raw) || strlen($raw) > self::MAX_ROUTE_PROFILE_BYTES || !json_validate($raw)) {
            return null;
        }
        $decoded = json_decode($raw, true);
        if (!is_array($decoded) || !is_string($decoded['mac'] ?? null) || !is_array($decoded['routes'] ?? null)
            || !is_string($decoded['manifest_mac'] ?? null)) {
            return null;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Read only the fixed-size generation header.
        $manifestHeader = @file_get_contents(StackManifestVerifier::resolveManifestPath(), false, null, 0, StackManifestVerifier::HEADER_BYTES);
        if (!is_string($manifestHeader) || strlen($manifestHeader) !== StackManifestVerifier::HEADER_BYTES
            || !hash_equals($decoded['manifest_mac'], bin2hex(substr($manifestHeader, 32)))) {
            return null;
        }

        $signedData = [
            'compiled_at' => (int) ($decoded['compiled_at'] ?? 0),
            'manifest_mac' => $decoded['manifest_mac'],
            'routes'      => $decoded['routes'],
        ];
        if (isset($decoded['caf_behaviors']) && is_array($decoded['caf_behaviors'])) {
            $signedData['caf_behaviors'] = $decoded['caf_behaviors'];
        }
        $payloadJson = wp_json_encode($signedData);
        if (!is_string($payloadJson)) {
            return null;
        }
        $expectedMac = bin2hex(Blake2bHasher::hash($payloadJson, SecretVault::deriveSubkey(self::ROUTE_SUBKEY_CONTEXT, 32), 32));
        if (!hash_equals($expectedMac, strtolower((string) $decoded['mac']))) {
            return null;
        }

        return self::$cachedRouteProfiles = [
            'compiled_at'   => (int) ($decoded['compiled_at'] ?? 0),
            'routes'        => $decoded['routes'],
            'caf_behaviors' => is_array($decoded['caf_behaviors'] ?? null) ? $decoded['caf_behaviors'] : [],
        ];
    }

    /**
     * Parse and Ed25519-verify an outer `WCPSHRD1` shard container.
     *
     * @return array{epoch: int, generated_at: int, directory: list<array{id_key128: string, offset: int, length: int}>}|null
     */
    public static function verifyAndParseShard(string $bytes, int $expectedBucketId, string $pubHex): ?array {
        $len = strlen($bytes);
        if ($len < self::SHARD_HEADER_BYTES || $len > self::MAX_SHARD_BYTES) {
            return null;
        }
        if (substr($bytes, 0, 8) !== self::SHARD_MAGIC) {
            return null;
        }

        $hdr = @unpack('nver/nbucket/Nepoch/Jgen_at/Npkg_count/Nres', substr($bytes, 8, 24));
        if (!is_array($hdr) || (int) $hdr['ver'] !== 1 || (int) $hdr['bucket'] !== $expectedBucketId) {
            return null;
        }

        $pkgCount = (int) $hdr['pkg_count'];
        if ($pkgCount < 0 || $pkgCount > 1024) {
            return null;
        }

        $dirEnd = self::SHARD_HEADER_BYTES + ($pkgCount * self::SHARD_DIR_ENTRY_BYTES);
        if ($dirEnd > $len) {
            return null;
        }

        $sigBin = substr($bytes, 32, 64);
        $pubBin = @hex2bin($pubHex);
        if (!is_string($pubBin) || strlen($pubBin) !== 32 || !function_exists('sodium_crypto_sign_verify_detached')) {
            return null;
        }

        $signedPayload = substr($bytes, 0, 32) . substr($bytes, self::SHARD_HEADER_BYTES);
        try {
            if (!sodium_crypto_sign_verify_detached($sigBin, $signedPayload, $pubBin)) {
                return null;
            }
        } catch (\Throwable $e) {
            return null;
        }

        $directory = [];
        for ($i = 0; $i < $pkgCount; $i++) {
            $off   = self::SHARD_HEADER_BYTES + ($i * self::SHARD_DIR_ENTRY_BYTES);
            $idKey = substr($bytes, $off, 16);
            $meta  = @unpack('Npkg_off/Npkg_len', substr($bytes, $off + 16, 8));
            if (!is_array($meta)) {
                return null;
            }
            $pOff = (int) $meta['pkg_off'];
            $pLen = (int) $meta['pkg_len'];
            if ($pOff < $dirEnd || $pLen < self::PKG_HEADER_BYTES || ($pOff + $pLen) > $len) {
                return null;
            }
            $directory[] = [
                'id_key128' => $idKey,
                'offset'    => $pOff,
                'length'    => $pLen,
            ];
        }

        return [
            'epoch'        => (int) $hdr['epoch'],
            'generated_at' => (int) $hdr['gen_at'],
            'directory'    => $directory,
        ];
    }

    /**
     * Parse and Ed25519-verify a self-signed `WCPPKG1\0` package envelope.
     *
     * @return array{
     *   type_id: int,
     *   type_str: string,
     *   slug: string,
     *   epoch: int,
     *   versions: list<array{version: string, expected_total_files: int, expected_exec_files: int}>,
     *   files: list<array{path_hash64: string, content_hash128: string, version_mask: int, flags: int}>,
     *   route_genomes: list<array<string, mixed>>
     * }|null
     */
    public static function verifyAndParsePackage(string $bytes, string $pubHex): ?array {
        $len = strlen($bytes);
        if ($len < self::PKG_HEADER_BYTES || substr($bytes, 0, 8) !== self::PKG_MAGIC) {
            return null;
        }

        $hdr = @unpack('nver/Cctype/Cvcount/Nepoch/Nfcount/nslug_len/ntlv_len', substr($bytes, 8, 16));
        if (!is_array($hdr) || (int) $hdr['ver'] !== 1) {
            return null;
        }

        $ctype   = (int) $hdr['ctype'];
        $vCount  = (int) $hdr['vcount'];
        $epoch   = (int) $hdr['epoch'];
        $fCount  = (int) $hdr['fcount'];
        $slugLen = (int) $hdr['slug_len'];
        $tlvLen  = (int) $hdr['tlv_len'];

        if (!in_array($ctype, [1, 2], true) || $vCount < 1 || $vCount > 16 || $fCount > 200000 || $slugLen < 1 || $slugLen > 128) {
            return null;
        }

        $sigBin = substr($bytes, 24, 64);
        $pubBin = @hex2bin($pubHex);
        if (!is_string($pubBin) || strlen($pubBin) !== 32 || !function_exists('sodium_crypto_sign_verify_detached')) {
            return null;
        }

        $signedPayload = substr($bytes, 0, 24) . substr($bytes, self::PKG_HEADER_BYTES);
        try {
            if (!sodium_crypto_sign_verify_detached($sigBin, $signedPayload, $pubBin)) {
                return null;
            }
        } catch (\Throwable $e) {
            return null;
        }

        $cursor = self::PKG_HEADER_BYTES;
        if (($cursor + $slugLen) > $len) {
            return null;
        }
        $slug    = strtolower(substr($bytes, $cursor, $slugLen));
        $cursor += $slugLen;

        $versions = [];
        for ($i = 0; $i < $vCount; $i++) {
            if ($cursor >= $len) {
                return null;
            }
            $vLen = ord($bytes[$cursor]);
            $cursor++;
            if ($vLen < 1 || ($cursor + $vLen + 8) > $len) {
                return null;
            }
            $vStr    = substr($bytes, $cursor, $vLen);
            $cursor += $vLen;
            $vMeta   = @unpack('Nexp_total/Nexp_exec', substr($bytes, $cursor, 8));
            $cursor += 8;
            if (!is_array($vMeta)) {
                return null;
            }
            $versions[] = [
                'version'              => ltrim(trim($vStr), 'vV'),
                'expected_total_files' => (int) $vMeta['exp_total'],
                'expected_exec_files'  => (int) $vMeta['exp_exec'],
            ];
        }

        $fileTableLen = $fCount * self::PKG_FILE_RECORD_BYTES;
        if (($cursor + $fileTableLen + $tlvLen) !== $len) {
            return null;
        }

        $files = [];
        for ($i = 0; $i < $fCount; $i++) {
            $rec     = substr($bytes, $cursor, self::PKG_FILE_RECORD_BYTES);
            $cursor += self::PKG_FILE_RECORD_BYTES;
            $fMeta   = @unpack('nmask/Cflags', substr($rec, 24, 3));
            $files[] = [
                'path_hash64'     => substr($rec, 0, 8),
                'content_hash128' => substr($rec, 8, 16),
                'version_mask'    => (int) ($fMeta['mask'] ?? 0),
                'flags'           => (int) ($fMeta['flags'] ?? 0),
            ];
        }

        $routeGenomes = [];
        $cafBehavior  = null;
        $tlvEnd       = $cursor + $tlvLen;
        while ($cursor + 3 <= $tlvEnd) {
            $tag    = ord($bytes[$cursor]);
            $tMeta  = @unpack('nlen', substr($bytes, $cursor + 1, 2));
            $tLen   = (int) ($tMeta['len'] ?? 0);
            $cursor += 3;
            if (($cursor + $tLen) > $tlvEnd) {
                break;
            }
            $tVal    = substr($bytes, $cursor, $tLen);
            $cursor += $tLen;
            if ($tag === self::TLV_TAG_ROUTE_GENOME && $tVal !== '' && json_validate($tVal)) {
                $dec = json_decode($tVal, true);
                if (is_array($dec)) {
                    foreach ($dec as $rg) {
                        if (is_array($rg)) {
                            $routeGenomes[] = $rg;
                        }
                    }
                }
            } elseif ($tag === self::TLV_TAG_CAF_BEHAVIOR && $tVal !== '' && json_validate($tVal)) {
                $dec = json_decode($tVal, true);
                if (is_array($dec)) {
                    $cafBehavior = $dec;
                }
            }
        }

        return [
            'type_id'       => $ctype,
            'type_str'      => $ctype === 2 ? 'theme' : 'plugin',
            'slug'          => $slug,
            'epoch'         => $epoch,
            'versions'      => $versions,
            'files'         => $files,
            'route_genomes' => $routeGenomes,
            'caf_behavior'  => $cafBehavior,
        ];
    }

    /**
     * Collect installed plugins and themes (excluding WebCare Pro itself).
     *
     * @param array<string, array<string, mixed>>|null $pluginsOverride
     * @param array<string, mixed>|null                $themesOverride
     * @return list<array{type: string, dir_slug: string, version: string, is_single_file: bool, candidate_slugs: list<string>}>
     */
    public static function collectInstalledInventory(
        ?array $pluginsOverride = null,
        ?array $themesOverride = null,
        ?object $updatePluginsOverride = null
    ): array {
        $items = [];

        if ($pluginsOverride === null && !function_exists('get_plugins') && defined('ABSPATH') && is_file(ABSPATH . 'wp-admin/includes/plugin.php')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }

        $updatePlugins = $updatePluginsOverride ?? (function_exists('get_site_transient') ? get_site_transient('update_plugins') : null);

        $allPlugins = $pluginsOverride ?? (function_exists('get_plugins') ? get_plugins() : null);
        if (is_array($allPlugins)) {
            $installedDirSlugs = [];
            foreach ($allPlugins as $pluginFile => $data) {
                if (!is_string($pluginFile) || !is_array($data)) {
                    continue;
                }
                $dName    = dirname($pluginFile);
                $isSingle = ($dName === '.' || $dName === '');
                $dSlug    = strtolower($isSingle ? (string) pathinfo($pluginFile, PATHINFO_FILENAME) : $dName);
                if ($dSlug !== '') {
                    $installedDirSlugs[$dSlug] = true;
                }
            }

            foreach ($allPlugins as $pluginFile => $data) {
                if (!is_string($pluginFile) || !is_array($data)) {
                    continue;
                }
                $dirName  = dirname($pluginFile);
                $isSingle = ($dirName === '.' || $dirName === '');
                $dirSlug  = strtolower($isSingle ? (string) pathinfo($pluginFile, PATHINFO_FILENAME) : $dirName);
                if ($dirSlug === '' || $dirSlug === 'webcare-pro-security' || str_starts_with($pluginFile, 'webcare-pro-security/')) {
                    continue;
                }
                $version = ltrim(trim((string) ($data['Version'] ?? '')), 'vV');
                if ($version === '') {
                    continue;
                }

                $candidates = [$dirSlug];
                if (is_object($updatePlugins)) {
                    $uSlug = $updatePlugins->no_update[$pluginFile]->slug
                        ?? ($updatePlugins->response[$pluginFile]->slug ?? '');
                    $uSlug = is_string($uSlug) ? strtolower(trim($uSlug)) : '';
                    if ($uSlug !== '' && $uSlug !== $dirSlug && self::isSafeCandidateAlias($dirSlug, $uSlug, $installedDirSlugs, false)) {
                        $candidates[] = $uSlug;
                    }
                }
                $td = strtolower(trim((string) ($data['TextDomain'] ?? '')));
                if ($td !== '' && $td !== $dirSlug && self::isSafeCandidateAlias($dirSlug, $td, $installedDirSlugs, true)) {
                    $candidates[] = $td;
                }

                $items[] = [
                    'type'            => 'plugin',
                    'dir_slug'        => $dirSlug,
                    'version'         => $version,
                    'is_single_file'  => $isSingle,
                    'candidate_slugs' => array_values(array_slice(array_unique($candidates), 0, 2)),
                ];
            }
        }

        $allThemes = $themesOverride ?? (function_exists('wp_get_themes') ? wp_get_themes() : null);
        if (is_array($allThemes)) {
            foreach ($allThemes as $themeSlug => $themeObj) {
                if (!is_string($themeSlug) || !is_object($themeObj) || !method_exists($themeObj, 'get')) {
                    continue;
                }
                $dirSlug = strtolower(trim($themeSlug));
                $version = ltrim(trim((string) $themeObj->get('Version')), 'vV');
                if ($dirSlug === '' || $version === '') {
                    continue;
                }
                $items[] = [
                    'type'            => 'theme',
                    'dir_slug'        => $dirSlug,
                    'version'         => $version,
                    'is_single_file'  => false,
                    'candidate_slugs' => [$dirSlug],
                ];
            }
        }

        return $items;
    }

    /**
     * Prevent commercial/Pro plugins (which commonly reuse a free plugin's TextDomain) from
     * falling back to the free package manifest and falsely flagging Pro files as rogue/modified.
     *
     * @param array<string, bool> $installedDirSlugs
     */
    private static function isSafeCandidateAlias(
        string $dirSlug,
        string $candidate,
        array $installedDirSlugs,
        bool $isTextDomainFallback
    ): bool {
        if ($candidate === '' || $candidate === $dirSlug || isset($installedDirSlugs[$candidate])) {
            return false;
        }
        if (str_starts_with($dirSlug, $candidate . '-') && preg_match('/-(?:pro|premium|security|plus|addon|addons|extension|extensions|agency|business|enterprise|vip)\b/', $dirSlug) === 1) {
            return false;
        }
        if (preg_match('/-(?:pro|premium|security|plus|agency|enterprise)$/', $dirSlug) === 1
            && !str_ends_with($candidate, '-pro')
            && !str_ends_with($candidate, '-premium')
            && !str_ends_with($candidate, '-security')
        ) {
            return false;
        }
        if ($isTextDomainFallback) {
            return preg_match('/^' . preg_quote($candidate, '/') . '-(?:\d|v\d|main|master|trunk)/', $dirSlug) === 1;
        }
        return true;
    }

    /**
     * @param list<array{id_key128: string, offset: int, length: int}> $directory
     */
    private static function lookupPackageInShard(string $shardBytes, array $directory, string $targetIdKey128): ?string {
        $lo = 0;
        $hi = count($directory) - 1;
        while ($lo <= $hi) {
            $mid = $lo + (($hi - $lo) >> 1);
            $cmp = strcmp($directory[$mid]['id_key128'], $targetIdKey128);
            if ($cmp === 0) {
                return substr($shardBytes, $directory[$mid]['offset'], $directory[$mid]['length']);
            }
            if ($cmp < 0) {
                $lo = $mid + 1;
            } else {
                $hi = $mid - 1;
            }
        }
        return null;
    }

    /**
     * @return array{ok: bool, epoch?: int, meta?: array<string, mixed>, reason?: string}
     */
    private static function fetchAndVerifyMeta(string $pubHex): array {
        if (self::$customLocalFeedDir !== null && self::$customLocalFeedDir !== '' && is_dir(self::$customLocalFeedDir)) {
            $metaPath = rtrim(str_replace('\\', '/', self::$customLocalFeedDir), '/') . '/meta.json';
            $sigPath  = $metaPath . '.sig';
            if (!is_file($metaPath) || !is_file($sigPath)) {
                return ['ok' => false, 'reason' => 'local_meta_missing'];
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
            $metaRaw = (string) @file_get_contents($metaPath);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
            $sigHex  = strtolower(trim((string) @file_get_contents($sigPath)));
            return self::verifyMetaPayload($metaRaw, $sigHex, $pubHex);
        }

        $baseUrl = rtrim((string) (self::$customBaseUrl ?: self::DEFAULT_BASE_URL), '/');
        $headers = ['Accept' => 'application/json', 'Accept-Encoding' => 'identity'];
        $metaRes = PrivacyGateway::httpRequest(
            PrivacyGateway::CHANNEL_SELECTIVE_INTEL,
            $baseUrl . '/meta.json',
            [
                'method'              => 'GET',
                'timeout'             => 10,
                'redirection'         => 0,
                'limit_response_size' => self::MAX_META_BYTES,
                'headers'             => $headers,
            ]
        );
        if (is_wp_error($metaRes)) {
            return ['ok' => false, 'reason' => $metaRes->get_error_code()];
        }
        $metaCode = (int) wp_remote_retrieve_response_code($metaRes);
        if ($metaCode !== 200) {
            return ['ok' => false, 'reason' => 'meta_http_' . $metaCode];
        }
        $metaRaw = (string) wp_remote_retrieve_body($metaRes);

        $sigRes = PrivacyGateway::httpRequest(
            PrivacyGateway::CHANNEL_SELECTIVE_INTEL,
            $baseUrl . '/meta.json.sig',
            [
                'method'              => 'GET',
                'timeout'             => 10,
                'redirection'         => 0,
                'limit_response_size' => 512,
                'headers'             => ['Accept' => 'text/plain', 'Accept-Encoding' => 'identity'],
            ]
        );
        if (is_wp_error($sigRes) || (int) wp_remote_retrieve_response_code($sigRes) !== 200) {
            return ['ok' => false, 'reason' => 'meta_sig_fetch_failed'];
        }
        $sigHex = strtolower(trim((string) wp_remote_retrieve_body($sigRes)));

        return self::verifyMetaPayload($metaRaw, $sigHex, $pubHex);
    }

    /**
     * @return array{ok: bool, epoch?: int, meta?: array<string, mixed>, reason?: string}
     */
    private static function verifyMetaPayload(string $metaRaw, string $sigHex, string $pubHex): array {
        if ($metaRaw === '' || strlen($metaRaw) > self::MAX_META_BYTES || !json_validate($metaRaw)) {
            return ['ok' => false, 'reason' => 'meta_invalid_json'];
        }
        if (preg_match('/\A[a-f0-9]{128}\z/', $sigHex) !== 1) {
            return ['ok' => false, 'reason' => 'meta_invalid_sig_format'];
        }
        $sigBin = @hex2bin($sigHex);
        $pubBin = @hex2bin($pubHex);
        if (!is_string($sigBin) || !is_string($pubBin) || !function_exists('sodium_crypto_sign_verify_detached')) {
            return ['ok' => false, 'reason' => 'ed25519_unavailable'];
        }
        try {
            if (!sodium_crypto_sign_verify_detached($sigBin, $metaRaw, $pubBin)) {
                return ['ok' => false, 'reason' => 'meta_sig_invalid'];
            }
        } catch (\Throwable $e) {
            return ['ok' => false, 'reason' => 'meta_sig_exception'];
        }

        $decoded = json_decode($metaRaw, true);
        if (!is_array($decoded) || !isset($decoded['epoch']) || !is_numeric($decoded['epoch'])) {
            return ['ok' => false, 'reason' => 'meta_missing_epoch'];
        }

        return [
            'ok'    => true,
            'epoch' => (int) $decoded['epoch'],
            'meta'  => $decoded,
        ];
    }

    /**
     * @return array{ok: bool, not_modified?: bool, body?: string, etag?: string}
     */
    private static function fetchShardDigestIndex(string $expectedDigest): ?string {
        if (preg_match('/\A[a-f0-9]{64}\z/', $expectedDigest) !== 1) {
            return null;
        }

        if (self::$customLocalFeedDir !== null && is_dir(self::$customLocalFeedDir)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Bounded signed local feed read.
            $bytes = @file_get_contents(self::$customLocalFeedDir . '/shard-digests.dat', false, null, 0, self::SHARD_DIGEST_INDEX_BYTES + 1);
        } else {
            $baseUrl = rtrim((string) (self::$customBaseUrl ?: self::DEFAULT_BASE_URL), '/');
            $response = PrivacyGateway::httpRequest(PrivacyGateway::CHANNEL_SELECTIVE_INTEL, $baseUrl . '/shard-digests.dat', [
                'limit_response_size' => self::SHARD_DIGEST_INDEX_BYTES + 1,
                'headers' => ['Accept' => 'application/octet-stream'],
            ]);
            if (is_wp_error($response) || (int) wp_remote_retrieve_response_code($response) !== 200) {
                return null;
            }
            $bytes = wp_remote_retrieve_body($response);
        }

        return is_string($bytes) && strlen($bytes) === self::SHARD_DIGEST_INDEX_BYTES
            && hash_equals($expectedDigest, hash('sha256', $bytes)) ? $bytes : null;
    }

    private static function fetchShardBytes(string $subdir, string $shardHex): array {
        if (self::$customLocalFeedDir !== null && self::$customLocalFeedDir !== '' && is_dir(self::$customLocalFeedDir)) {
            $p = rtrim(str_replace('\\', '/', self::$customLocalFeedDir), '/') . "/shards/{$subdir}/{$shardHex}.dat";
            if (!is_file($p) || !is_readable($p)) {
                return ['ok' => false];
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
            $b = @file_get_contents($p, false, null, 0, self::MAX_SHARD_BYTES + 1);
            return is_string($b) ? ['ok' => true, 'body' => $b, 'etag' => ''] : ['ok' => false];
        }

        $baseUrl = rtrim((string) (self::$customBaseUrl ?: self::DEFAULT_BASE_URL), '/');
        $headers = ['Accept' => 'application/octet-stream'];
        $res = PrivacyGateway::httpRequest(
            PrivacyGateway::CHANNEL_SELECTIVE_INTEL,
            "{$baseUrl}/shards/{$subdir}/{$shardHex}.dat",
            [
                'method'              => 'GET',
                'timeout'             => 15,
                'redirection'         => 0,
                'limit_response_size' => self::MAX_SHARD_BYTES,
                'headers'             => $headers,
            ]
        );
        if (is_wp_error($res)) {
            return ['ok' => false];
        }
        $code = (int) wp_remote_retrieve_response_code($res);
        if ($code !== 200) {
            return ['ok' => false];
        }
        return [
            'ok'   => true,
            'body' => (string) wp_remote_retrieve_body($res),
            'etag' => (string) wp_remote_retrieve_header($res, 'etag'),
        ];
    }

    private static function packageFilePath(string $type, string $slug, string $packageDir): string {
        $safeType = preg_replace('/[^a-z0-9_-]/', '', strtolower($type)) ?: 'plugin';
        $safeSlug = preg_replace('/[^a-z0-9._-]/', '_', strtolower($slug)) ?: 'unknown';
        return $packageDir . '/' . $safeType . '--' . $safeSlug . '.pkg';
    }

    /**
     * @param list<array<string, mixed>> $routeEntries
     * @param array<string, mixed>       $cafBehaviors
     */
    private static function writeSealedRouteProfiles(string $routePath, array $routeEntries, int $compiledAt, string $manifestMac, array $cafBehaviors = []): bool {
        $signedData = [
            'compiled_at' => $compiledAt,
            'manifest_mac' => $manifestMac,
            'routes'      => $routeEntries,
        ];
        if (!empty($cafBehaviors)) {
            $signedData['caf_behaviors'] = $cafBehaviors;
        }
        $payloadJson = wp_json_encode($signedData);
        if (!is_string($payloadJson)) {
            return false;
        }
        $macHex = bin2hex(Blake2bHasher::hash($payloadJson, SecretVault::deriveSubkey(self::ROUTE_SUBKEY_CONTEXT, 32), 32));
        $envelopeData = [
            'compiled_at' => $compiledAt,
            'manifest_mac' => $manifestMac,
            'mac'         => $macHex,
            'routes'      => $routeEntries,
        ];
        if (!empty($cafBehaviors)) {
            $envelopeData['caf_behaviors'] = $cafBehaviors;
        }
        $envelope = wp_json_encode($envelopeData, JSON_UNESCAPED_SLASHES);
        return is_string($envelope) && strlen($envelope) <= self::MAX_ROUTE_PROFILE_BYTES
            && self::atomicWritePrivateFile($routePath, $envelope);
    }

    private static function atomicWritePrivateFile(string $destPath, string $bytes): bool {
        $dir = dirname($destPath);
        if (!is_dir($dir)) {
            wp_mkdir_p($dir);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($dir, 0700);
        }
        $tmp = $destPath . '.tmp.' . bin2hex(random_bytes(4));
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Atomic Vault write.
        $written = @file_put_contents($tmp, $bytes, LOCK_EX);
        if ($written !== strlen($bytes)) {
            wp_delete_file($tmp);
            return false;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($tmp, 0600);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic same-directory swap in private Vault.
        if (!@rename($tmp, $destPath)) {
            wp_delete_file($tmp);
            return false;
        }
        return true;
    }
}
