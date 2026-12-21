<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * AdvisorySnapshotStore
 *
 * Manages compact, Ed25519-signed local advisory snapshots (NVD + CISA KEV + vendor advisories)
 * so WordPress sites can match installed Core, Plugin, and Theme inventory completely offline
 * without leaking slugs, versions, or site URLs in per-component upstream queries (Section 3 / PR2).
 *
 * Security invariants:
 * - Stored in private isolated storage (`WEBCARE_WAF_STORAGE_DIR` or `WP_CONTENT_DIR . '/webcare-waf'`) with 0600 permissions.
 * - Atomic same-directory temp-file + rename replacement; failed/invalid imports retain the last known-good snapshot.
 * - Ed25519 signature verification (`sodium_crypto_sign_verify_detached`) with key rotation & revocation support.
 * - Explicit tri-state matching (`affected`, `unaffected`, `unknown`) — never turns a stale/missing feed or
 *   unsupported version range into a silent safe verdict.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class AdvisorySnapshotStore {

    public const SCHEMA_VERSION    = 1;
    public const OPTION_META       = 'webcareproscan_advisory_snapshot_meta';
    public const SNAPSHOT_FILENAME = 'advisory-snapshot.json';
    public const DEFAULT_STALE_TTL = 7 * DAY_IN_SECONDS;
    public const MAX_SNAPSHOT_BYTES = 16777216; // 16 MB safety ceiling

    private static ?string $testing_dir_override = null;

    /** @var array<string, mixed>|null */
    private static ?array $memoized_snapshot = null;
    private static string $memoized_key = '';

    /**
     * Clear per-request in-memory snapshot cache.
     */
    public static function reset_memory_cache(): void {
        self::$memoized_snapshot = null;
        self::$memoized_key      = '';
    }

    /**
     * Resolve the private storage directory for advisory snapshots.
     */
    public static function get_storage_dir(): string {
        if (self::$testing_dir_override !== null) {
            return rtrim(self::$testing_dir_override, '/\\');
        }
        return \WebCareProScanner\Vault\VaultLocator::getIntelligenceDir();
    }

    /**
     * Resolve the absolute path to the stored advisory snapshot file.
     */
    public static function get_snapshot_path(): string {
        $meta = get_option(self::OPTION_META, []);
        return self::slot_path(is_array($meta) && ($meta['slot'] ?? 0) === 1 ? 1 : 0);
    }

    private static function slot_path(int $slot): string {
        return self::get_storage_dir() . DIRECTORY_SEPARATOR . ($slot === 0 ? self::SNAPSHOT_FILENAME : 'advisory-snapshot-b.json');
    }

    /**
     * Override storage directory for isolated unit tests.
     */
    public static function set_testing_dir(?string $dir): void {
        self::$testing_dir_override = $dir;
        self::reset_memory_cache();
    }

    /**
     * Return map of trusted Ed25519 public keys: [key_id => base64_encoded_32_byte_pubkey].
     * Supports key rotation via `WEBCARE_ADVISORY_PUBLIC_KEYS` constant or `webcareproscan_advisory_public_keys` filter.
     *
     * @return array<string, string>
     */
    public static function get_trusted_public_keys(): array {
        $keys = [];
        if (class_exists(\WebCareProScanner\Scanner\CleanHashFilter::class)) {
            $pinnedHex = \WebCareProScanner\Scanner\CleanHashFilter::getPinnedPublicKeyHex();
            if ($pinnedHex !== '' && strlen($pinnedHex) === 64) {
                $bin = @hex2bin($pinnedHex);
                if (is_string($bin) && strlen($bin) === 32) {
                    $keys['wcp-ecosystem-ed25519'] = base64_encode($bin);
                }
            }
        }
        if (defined('WEBCARE_ADVISORY_PUBLIC_KEYS') && is_array(WEBCARE_ADVISORY_PUBLIC_KEYS)) {
            foreach (WEBCARE_ADVISORY_PUBLIC_KEYS as $kid => $b64) {
                if (is_string($kid) && is_string($b64) && $kid !== '' && $b64 !== '') {
                    $keys[$kid] = $b64;
                }
            }
        }
        if (function_exists('apply_filters')) {
            $filtered = apply_filters('webcareproscan_advisory_public_keys', $keys);
            if (is_array($filtered)) {
                $keys = [];
                foreach ($filtered as $kid => $b64) {
                    if (is_string($kid) && is_string($b64) && $kid !== '' && $b64 !== '') {
                        $keys[$kid] = $b64;
                    }
                }
            }
        }
        return $keys;
    }

    /**
     * Return list of revoked Ed25519 key IDs.
     *
     * @return array<int, string>
     */
    public static function get_revoked_key_ids(): array {
        $revoked = [];
        if (defined('WEBCARE_ADVISORY_REVOKED_KEYS') && is_array(WEBCARE_ADVISORY_REVOKED_KEYS)) {
            $revoked = array_values(array_filter(array_map('strval', WEBCARE_ADVISORY_REVOKED_KEYS)));
        }
        if (function_exists('apply_filters')) {
            $filtered = apply_filters('webcareproscan_advisory_revoked_keys', $revoked);
            if (is_array($filtered)) {
                $revoked = array_values(array_filter(array_map('strval', $filtered)));
            }
        }
        return $revoked;
    }

    /**
     * Recursively sort associative array keys for deterministic canonical JSON signing.
     *
     * @param mixed $value
     * @return mixed
     */
    private static function ksort_recursive(mixed $value): mixed {
        if (!is_array($value)) {
            return $value;
        }
        if (!array_is_list($value)) {
            ksort($value);
        }
        foreach ($value as $k => $v) {
            $value[$k] = self::ksort_recursive($v);
        }
        return $value;
    }

    /**
     * Serialize the unsigned payload portion of a snapshot canonically for signing/verification.
     *
     * @param array<string, mixed> $snapshot
     * @return string
     */
    public static function canonicalize_payload(array $snapshot): string {
        $payload = $snapshot;
        unset($payload['signature'], $payload['key_id']);
        $sorted = self::ksort_recursive($payload);
        return (string) json_encode($sorted, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }

    /**
     * Sign a snapshot payload using either an OpenSSL PEM private key (ECDSA/RSA SHA-256)
     * or a base64-encoded 64-byte Ed25519 secret key (when ext-sodium is loaded).
     *
     * @param array<string, mixed> $payload
     * @param string $secret_key PEM private key string or base64-encoded Ed25519 secret key
     * @param string $key_id
     * @return array<string, mixed>
     */
    public static function sign_snapshot(array $payload, string $secret_key, string $key_id): array {
        $canonical = self::canonicalize_payload($payload);

        if (str_contains($secret_key, '-----BEGIN ')) {
            $sig = '';
            $ok = openssl_sign($canonical, $sig, $secret_key, OPENSSL_ALGO_SHA256);
            if (!$ok || $sig === '') {
                throw new \InvalidArgumentException('OpenSSL signing failed for advisory snapshot.');
            }
            $signed = $payload;
            $signed['key_id']    = $key_id;
            $signed['signature'] = base64_encode($sig);
            return $signed;
        }

        if (!function_exists('sodium_crypto_sign_detached')) {
            throw new \RuntimeException('ext-sodium is required for raw Ed25519 signing; use an OpenSSL PEM key instead.');
        }

        $decoded_sk = base64_decode($secret_key, true);
        if (!is_string($decoded_sk) || strlen($decoded_sk) !== SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
            throw new \InvalidArgumentException('Invalid Ed25519 secret key length.');
        }

        $sig = sodium_crypto_sign_detached($canonical, $decoded_sk);
        $signed = $payload;
        $signed['key_id']    = $key_id;
        $signed['signature'] = base64_encode($sig);
        return $signed;
    }

    /**
     * Verify snapshot schema integrity and Ed25519 cryptographic signature.
     * Fails closed on invalid schema, revoked key, unknown key, or signature mismatch.
     *
     * @param array<string, mixed> $snapshot
     * @return array{valid: bool, error: string, key_id: string, verified_signature: bool}
     */
    public static function verify_snapshot(array $snapshot): array {
        $schema_ver = (int) ($snapshot['schema_version'] ?? 0);
        if ($schema_ver !== self::SCHEMA_VERSION) {
            return [
                'valid'              => false,
                'error'              => 'Unsupported or missing advisory snapshot schema_version.',
                'key_id'             => '',
                'verified_signature' => false,
            ];
        }

        $generated_at = (int) ($snapshot['generated_at'] ?? 0);
        if ($generated_at <= 0) {
            return [
                'valid'              => false,
                'error'              => 'Advisory snapshot is missing a valid generated_at timestamp.',
                'key_id'             => '',
                'verified_signature' => false,
            ];
        }

        if (!isset($snapshot['advisories']) || !is_array($snapshot['advisories'])) {
            return [
                'valid'              => false,
                'error'              => 'Advisory snapshot is missing the advisories array.',
                'key_id'             => '',
                'verified_signature' => false,
            ];
        }

        $key_id    = trim((string) ($snapshot['key_id'] ?? ''));
        $sig_b64   = trim((string) ($snapshot['signature'] ?? ''));

        if ($sig_b64 === '' || $key_id === '') {
            return [
                'valid'              => false,
                'error'              => 'Advisory snapshot signature or key_id is missing.',
                'key_id'             => $key_id,
                'verified_signature' => false,
            ];
        }

        $revoked = self::get_revoked_key_ids();
        if (in_array($key_id, $revoked, true)) {
            return [
                'valid'              => false,
                'error'              => 'Advisory snapshot signing key has been revoked.',
                'key_id'             => $key_id,
                'verified_signature' => false,
            ];
        }

        $trusted_keys = self::get_trusted_public_keys();
        if (!isset($trusted_keys[$key_id])) {
            return [
                'valid'              => false,
                'error'              => 'Advisory snapshot signing key_id is not in the trusted key registry.',
                'key_id'             => $key_id,
                'verified_signature' => false,
            ];
        }

        $trusted_entry = $trusted_keys[$key_id];
        $sig = base64_decode($sig_b64, true);
        if (!is_string($sig) || $sig === '') {
            return [
                'valid'              => false,
                'error'              => 'Malformed detached signature encoding.',
                'key_id'             => $key_id,
                'verified_signature' => false,
            ];
        }

        $canonical = self::canonicalize_payload($snapshot);

        if (str_contains($trusted_entry, '-----BEGIN ')) {
            $verified = openssl_verify($canonical, $sig, $trusted_entry, OPENSSL_ALGO_SHA256);
            if ($verified !== 1) {
                return [
                    'valid'              => false,
                    'error'              => 'Advisory snapshot cryptographic signature verification failed.',
                    'key_id'             => $key_id,
                    'verified_signature' => false,
                ];
            }

            return [
                'valid'              => true,
                'error'              => '',
                'key_id'             => $key_id,
                'verified_signature' => true,
            ];
        }

        if (!function_exists('sodium_crypto_sign_verify_detached')) {
            return [
                'valid'              => false,
                'error'              => 'Ed25519 verification unavailable without ext-sodium.',
                'key_id'             => $key_id,
                'verified_signature' => false,
            ];
        }

        $pubkey = base64_decode($trusted_entry, true);
        if (
            !is_string($pubkey)
            || strlen($pubkey) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES
            || strlen($sig) !== SODIUM_CRYPTO_SIGN_BYTES
        ) {
            return [
                'valid'              => false,
                'error'              => 'Malformed Ed25519 public key or detached signature.',
                'key_id'             => $key_id,
                'verified_signature' => false,
            ];
        }

        $ok = sodium_crypto_sign_verify_detached($sig, $canonical, $pubkey);
        if (!$ok) {
            return [
                'valid'              => false,
                'error'              => 'Advisory snapshot cryptographic signature verification failed.',
                'key_id'             => $key_id,
                'verified_signature' => false,
            ];
        }

        return [
            'valid'              => true,
            'error'              => '',
            'key_id'             => $key_id,
            'verified_signature' => true,
        ];
    }

    /**
     * Import and atomically persist a verified compact advisory snapshot JSON payload.
     * On any validation, signature, or write failure, the last known-good snapshot is preserved.
     *
     * @param string $raw_json
     * @return array{success: bool, error?: string, meta?: array<string, mixed>}
     */
    public static function import_snapshot_json(string $raw_json): array {
        $bytes = strlen($raw_json);
        if ($bytes === 0 || $bytes > self::MAX_SNAPSHOT_BYTES) {
            return [
                'success' => false,
                'error'   => 'Advisory snapshot payload is empty or exceeds the 16 MB safety ceiling.',
            ];
        }

        if (!self::can_decode_snapshot($bytes)) {
            return ['success' => false, 'error' => 'Insufficient PHP memory to verify the advisory snapshot.'];
        }
        if (!json_validate($raw_json, 32)) {
            return [
                'success' => false,
                'error'   => 'Advisory snapshot is not valid JSON.',
            ];
        }

        $decoded = json_decode($raw_json, true, 32);
        if (!is_array($decoded)) {
            return [
                'success' => false,
                'error'   => 'Advisory snapshot root must be a JSON object.',
            ];
        }

        $verification = self::verify_snapshot($decoded);
        if (!$verification['valid']) {
            return [
                'success' => false,
                'error'   => $verification['error'],
            ];
        }

        try {
            $storage_dir = self::get_storage_dir();
        } catch (\RuntimeException $error) {
            return ['success' => false, 'error' => 'Private storage is unavailable. Check the vault directory and retry.'];
        }
        if (!is_dir($storage_dir) && !wp_mkdir_p($storage_dir)) {
            return [
                'success' => false,
                'error'   => 'Unable to create private advisory snapshot directory.',
            ];
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Stable lock for offline and online snapshot replacement.
        $lock = @fopen($storage_dir . DIRECTORY_SEPARATOR . '.advisory-snapshot.lock', 'c');
        if ($lock === false) {
            return ['success' => false, 'error' => 'Unable to lock advisory snapshot storage.'];
        }
        try {
            if (!@flock($lock, LOCK_EX | LOCK_NB)) {
                return ['success' => false, 'error' => 'Another advisory import is in progress.'];
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Private advisory transaction lock.
            if (!@chmod($storage_dir . DIRECTORY_SEPARATOR . '.advisory-snapshot.lock', 0600)) {
                return ['success' => false, 'error' => 'Could not restrict the advisory import lock.'];
            }
            return self::commit_snapshot($raw_json, $decoded, $verification);
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing releases the import lock.
            fclose($lock);
        }
    }

    private static function commit_snapshot(string $raw_json, array $decoded, array $verification): array {
        $digest = hash('sha256', $raw_json);
        $published_at = (int) $decoded['generated_at'];
        if ($published_at > time() + 300) {
            return ['success' => false, 'error' => 'The advisory timestamp is ahead of the server clock.'];
        }
        // Re-read inside the import lock. Offline imports follow the same generation rules as downloads.
        wp_cache_delete(self::OPTION_META, 'options');
        $previous = get_option(self::OPTION_META, []);
        if (!is_array($previous)) {
            return ['success' => false, 'error' => 'Could not read the current advisory metadata.'];
        }
        if (!empty($previous['verified_signature'])) {
            if (($previous['sha256'] ?? '') === $digest) {
                if (@hash_file('sha256', self::get_snapshot_path()) === $digest) {
                    return ['success' => true, 'meta' => $previous, 'unchanged' => true];
                }
            } elseif ($published_at <= (int) ($previous['generated_at'] ?? 0)) {
                return ['success' => false, 'error' => 'The snapshot is older than or conflicts with the local snapshot.'];
            }
        }

        // Only write the inactive file. Readers keep their verified generation until the pointer is durable.
        $slot = ($previous['slot'] ?? 1) === 0 ? 1 : 0;
        $target_path = self::slot_path($slot);
        $storage_dir = self::get_storage_dir();
        $tmp_path    = $storage_dir . DIRECTORY_SEPARATOR . '.advisory-snapshot-' . bin2hex(random_bytes(8)) . '.tmp';

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
        $written = @file_put_contents($tmp_path, $raw_json, LOCK_EX);
        if ($written === false || $written !== strlen($raw_json)) {
            if (file_exists($tmp_path)) {
                wp_delete_file($tmp_path);
            }
            return [
                'success' => false,
                'error'   => 'Short or failed write while staging advisory snapshot.',
            ];
        }

        // Restrict permissions to owner-only (0600)
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        if (!@chmod($tmp_path, 0600) || @hash_file('sha256', $tmp_path) !== $digest) {
            wp_delete_file($tmp_path);
            return ['success' => false, 'error' => 'Could not verify private advisory storage.'];
        }

        // Atomic same-directory replacement
        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename
        if (!@rename($tmp_path, $target_path)) {
            if (file_exists($tmp_path)) {
                wp_delete_file($tmp_path);
            }
            return [
                'success' => false,
                'error'   => 'Atomic rename failed while committing advisory snapshot.',
            ];
        }

        $sources = is_array($decoded['sources'] ?? null)
            ? array_values(array_filter(array_map('strval', $decoded['sources'])))
            : [];

        $meta = [
            'schema_version'     => self::SCHEMA_VERSION,
            'snapshot_version'   => (string) ($decoded['snapshot_version'] ?? ''),
            'importer_version'   => (string) ($decoded['importer_version'] ?? ''),
            'generated_at'       => (int) ($decoded['generated_at'] ?? 0),
            'imported_at'        => time(),
            'entry_count'        => count($decoded['advisories']),
            'key_id'             => $verification['key_id'],
            'verified_signature' => $verification['verified_signature'],
            'sha256'             => $digest,
            'slot'               => $slot,
            'sources'            => $sources,
        ];

        if (@hash_file('sha256', $target_path) !== $digest || !update_option(self::OPTION_META, $meta, false)) {
            return ['success' => false, 'error' => 'Could not publish the new advisory generation. The previous selection was kept.'];
        }
        wp_cache_delete(self::OPTION_META, 'options');
        if (get_option(self::OPTION_META) !== $meta) {
            return ['success' => false, 'error' => 'The advisory generation could not be confirmed. Check private storage.'];
        }
        self::reset_memory_cache();
        \WebCareProScanner\Scanner\AdvisoryMatcher::resetCache();

        return [
            'success' => true,
            'meta'    => $meta,
        ];
    }

    /**
     * Load the stored local advisory snapshot from disk.
     *
     * @return array<string, mixed>|null
     */
    public static function load_snapshot(): ?array {
        try {
            $path = self::get_snapshot_path();
        } catch (\RuntimeException $unavailable) {
            return null;
        }
        if (!is_file($path) || !is_readable($path)) {
            return null;
        }
        $size = @filesize($path);
        if ($size === false || $size <= 0 || $size > self::MAX_SNAPSHOT_BYTES || !self::can_decode_snapshot($size)) {
            return null;
        }
        $meta = get_option(self::OPTION_META, []);
        $digest = is_array($meta) ? ($meta['sha256'] ?? null) : null;
        if (!is_string($digest)) {
            return null;
        }

        $mtime     = @filemtime($path) ?: 0;
        $cache_key = $path . '|' . $mtime . '|' . $size . '|' . $digest;
        if ($cache_key === self::$memoized_key && self::$memoized_snapshot !== null) {
            return self::$memoized_snapshot;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
        $raw = @file_get_contents($path, false, null, 0, $size + 1);
        if (!is_string($raw) || strlen($raw) !== $size) {
            return null;
        }
        if (!hash_equals($digest, hash('sha256', $raw))) {
            return null;
        }
        $decoded = json_decode($raw, true, 32);
        if (!is_array($decoded)) {
            return null;
        }

        self::$memoized_key      = $cache_key;
        self::$memoized_snapshot = $decoded;
        return self::$memoized_snapshot;
    }

    private static function can_decode_snapshot(int $bytes): bool {
        return $bytes * 48 < \WebCareProScanner\Core\MemoryGuard::get_remaining_budget_bytes(0.65);
    }

    /**
     * Return local advisory snapshot status & freshness metadata.
     *
     * @param int $stale_ttl_seconds
     * @return array<string, mixed>
     */
    public static function get_status(int $stale_ttl_seconds = self::DEFAULT_STALE_TTL): array {
        $meta = get_option(self::OPTION_META, []);
        try {
            $path = self::get_snapshot_path();
            $has_file = is_file($path) && is_readable($path);
        } catch (\RuntimeException $unavailable) {
            $has_file = false;
        }

        if (!$has_file || !is_array($meta) || empty($meta['generated_at'])) {
            return [
                'has_snapshot'       => false,
                'snapshot_version'   => '',
                'generated_at'       => 0,
                'imported_at'        => 0,
                'entry_count'        => 0,
                'key_id'             => '',
                'verified_signature' => false,
                'stale'              => true,
                'coverage_status'    => 'unknown',
                'sources'            => [],
            ];
        }

        $generated_at = (int) $meta['generated_at'];
        $stale = $generated_at <= 0 || $generated_at > time() || (time() - $generated_at) > $stale_ttl_seconds;
        $key_id = (string) ($meta['key_id'] ?? '');
        $trusted = !empty($meta['verified_signature']) && isset(self::get_trusted_public_keys()[$key_id])
            && !in_array($key_id, self::get_revoked_key_ids(), true);

        return [
            'has_snapshot'       => true,
            'snapshot_version'   => (string) ($meta['snapshot_version'] ?? ''),
            'generated_at'       => $generated_at,
            'imported_at'        => (int) ($meta['imported_at'] ?? 0),
            'entry_count'        => (int) ($meta['entry_count'] ?? 0),
            'key_id'             => $key_id,
            'verified_signature' => $trusted,
            'stale'              => $stale,
            'coverage_status'    => $trusted ? ($stale ? 'stale' : 'verified') : 'unknown',
            'sources'            => is_array($meta['sources'] ?? null) ? $meta['sources'] : [],
        ];
    }

    /**
     * Match a single local WordPress component (`core`, `plugin`, or `theme`) against the
     * local advisory snapshot with zero outbound network requests.
     *
     * Report unknown coverage when the feed has no active record for this component.
     *
     * @param string $component_type 'core'|'plugin'|'theme'
     * @param string $slug Canonical or raw slug
     * @param string $installed_version Installed version string
     * @return array{
     *     status: 'affected'|'unaffected'|'unknown',
     *     coverage_status: 'verified'|'stale'|'unknown',
     *     advisories: array<int, array<string, mixed>>,
     *     unknown_advisories: array<int, array<string, mixed>>,
     *     withdrawn_count: int
     * }
     */
    public static function match_component(
        string $component_type,
        string $slug,
        string $installed_version
    ): array {
        $status_info = self::get_status();
        $snapshot = $status_info['verified_signature'] ? self::load_snapshot() : null;

        if (!$status_info['has_snapshot'] || $snapshot === null || !is_array($snapshot['advisories'] ?? null)) {
            return [
                'status'             => 'unknown',
                'coverage_status'    => 'unknown',
                'advisories'         => [],
                'unknown_advisories' => [],
                'withdrawn_count'    => 0,
            ];
        }

        $target_type = strtolower(trim($component_type));
        $target_slug = CVEIntelligenceService::resolve_canonical_slug($slug);
        if ($target_type === 'core') {
            $target_slug = 'wordpress';
        }

        $affected = [];
        $unknown  = [];
        $withdrawn_count = 0;
        $has_active_advisory = false;

        foreach ($snapshot['advisories'] as $adv) {
            if (!is_array($adv)) {
                continue;
            }
            $adv_type = strtolower(trim((string) ($adv['component_type'] ?? '')));
            $adv_slug = CVEIntelligenceService::resolve_canonical_slug((string) ($adv['slug'] ?? ''));
            if ($adv_type === 'core') {
                $adv_slug = 'wordpress';
            }

            if ($adv_type !== $target_type || $adv_slug !== $target_slug) {
                continue;
            }

            if (!empty($adv['withdrawn'])) {
                $withdrawn_count++;
                continue;
            }

            $has_active_advisory = true;
            $bounds = is_array($adv['version_bounds'] ?? null) ? $adv['version_bounds'] : [];
            if (!empty($bounds['unsupported_range'])) {
                $unknown[] = $adv;
                continue;
            }

            $verdict = self::evaluate_snapshot_bounds($installed_version, $bounds);
            if ($verdict === 'vulnerable') {
                $affected[] = [
                    'id'               => (string) ($adv['id'] ?? ''),
                    'publisher'        => (string) ($adv['publisher'] ?? ''),
                    'fixed_version'    => (string) ($adv['fixed_version'] ?? ''),
                    'kev'              => !empty($adv['kev']),
                    'severity'         => (string) ($adv['severity'] ?? 'medium'),
                    'superseded_by'    => $adv['superseded_by'] ?? null,
                    'source_timestamp' => (int) ($adv['source_timestamp'] ?? 0),
                ];
            } elseif ($verdict === 'unknown') {
                $unknown[] = $adv;
            }
        }

        if (!empty($affected)) {
            $overall = 'affected';
        } elseif (!$has_active_advisory || !empty($unknown)) {
            $overall = 'unknown';
        } else {
            $overall = 'unaffected';
        }

        return [
            'status'             => $overall,
            'coverage_status'    => $has_active_advisory ? (string) $status_info['coverage_status'] : 'unknown',
            'advisories'         => $affected,
            'unknown_advisories' => $unknown,
            'withdrawn_count'    => $withdrawn_count,
        ];
    }

    /** @return 'vulnerable'|'not_vulnerable'|'safe'|'unknown' */
    public static function evaluate_snapshot_bounds(string $installed_version, array $bounds): string {
        $range_input = [];
        if (!empty($bounds['min_inclusive'])) {
            $range_input['versionStartIncluding'] = (string) $bounds['min_inclusive'];
        }
        if (!empty($bounds['min_exclusive'])) {
            $range_input['versionStartExcluding'] = (string) $bounds['min_exclusive'];
        }
        if (!empty($bounds['max_inclusive'])) {
            $range_input['versionEndIncluding'] = (string) $bounds['max_inclusive'];
        }
        if (!empty($bounds['max_exclusive'])) {
            $range_input['versionEndExcluding'] = (string) $bounds['max_exclusive'];
        }

        return $range_input === [] ? 'unknown' : CVEIntelligenceService::evaluate_version_range_tri_state($installed_version, $range_input);
    }

    /**
     * Batch-evaluate a complete local WordPress inventory (core, plugins, themes) against the
     * memoized local advisory snapshot with zero outbound HTTP requests.
     *
     * @param array<int, mixed> $components Local inventory rows validated before matching.
     * @return array{
     *     coverage_status: string,
     *     total_components: int,
     *     affected_count: int,
     *     unaffected_count: int,
     *     unknown_count: int,
     *     results: array<int, array<string, mixed>>
     * }
     */
    public static function scan_inventory(array $components): array {
        $status_info = self::get_status();
        $results     = [];
        $affected    = 0;
        $unaffected  = 0;
        $unknown     = 0;

        foreach ($components as $comp) {
            if (!is_array($comp)) {
                continue;
            }
            $type    = (string) ($comp['type'] ?? 'plugin');
            $slug    = (string) ($comp['slug'] ?? '');
            $version = (string) ($comp['version'] ?? '');
            if ($slug === '' || $version === '') {
                continue;
            }

            $match = self::match_component($type, $slug, $version);
            $st = $match['status'];
            if ($st === 'affected') {
                $affected++;
            } elseif ($st === 'unaffected') {
                $unaffected++;
            } else {
                $unknown++;
            }

            $results[] = [
                'type'            => $type,
                'slug'            => $slug,
                'version'         => $version,
                'status'          => $st,
                'coverage_status' => $match['coverage_status'],
                'advisories'      => $match['advisories'],
                'withdrawn_count' => $match['withdrawn_count'],
            ];
        }

        return [
            'coverage_status'  => (string) ($status_info['coverage_status'] ?? 'unknown'),
            'total_components' => count($results),
            'affected_count'   => $affected,
            'unaffected_count' => $unaffected,
            'unknown_count'    => $unknown,
            'results'          => $results,
        ];
    }
}
