<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall\Core;

use WebCareProScanner\Core\CanonicalRouteParser;
use WebCareProScanner\Firewall\CAF\CloudflareIpListSynchronizer;
use WebCareProScanner\Firewall\Core\BlocklistRepository;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Behavioral Campaign Engine
 *
 * Evidence-based correlation of autonomous adversary recon campaigns across targets and vectors.
 *
 * Invariants:
 * 1. Target Normalization: Canonicalize paths via CanonicalRouteParser::normalize_path() before hashing.
 * 2. Strict 20-Target Bucket Cap: When reached, freeze new insertions and increment bucket_overflow_count (never silently evict earlier evidence).
 * 3. High-Confidence Detectors ONLY:
 *    - 'sensitive_file', 'backup_archive', 'uploads_php', 'webshell_probe', 'xmlrpc_probe', 'canary_trap', 'auth_honeypot'
 * 4. Conservative Escalation Policy:
 *    - Confirmed exploit: Immediate deterministic blocking.
 *    - >= 5 distinct high-confidence recon targets in 60s: Escalate to WAF-CAMPAIGN-AUTOBAN (24h local ban + fenced async CF queue).
 *    - 2 independent high-confidence vectors: Elevate campaign risk; require corroborating evidence (>= 3 total high-confidence probes or confirmed exploit/honeypot) before 24h auto-ban.
 *    - Single canary hit (GhostRouteTrap): Block request (403) and increase campaign risk; NEVER auto-ban 24h solely from one isolated canary hit.
 *
 * Author: Mir Alamin (WebCare Pro)
 * Senior Linux SysAdmin & WordPress Security Engineer
 *
 * @package WebCareProScanner\Firewall\Core
 */
final class BehavioralCampaignEngine {

    public const MAX_BUCKET_TARGETS = 20;
    public const CAMPAIGN_WINDOW_SECONDS = 60;
    public const RULE_ID_CAMPAIGN_AUTOBAN = 'WAF-CAMPAIGN-AUTOBAN';

    public const VALID_DETECTORS = [
        'sensitive_file',
        'backup_archive',
        'uploads_php',
        'webshell_probe',
        'xmlrpc_probe',
        'canary_trap',
        'auth_honeypot',
        'user_enum_probe',
        'auth_bruteforce_throttle',
        'rest_mutation_probe',
    ];

    /**
     * Record a high-confidence probe into the IP campaign bucket and evaluate escalation.
     *
     * @param string $ip Client IP
     * @param string $detector High-confidence detector name
     * @param string $target Raw target URI or probe descriptor
     * @return array{escalate_ban: bool, distinct_targets_count: int, vectors_count: int, overflow_count: int, rule_id?: string}
     */
    public static function record_probe(string $ip, string $detector, string $target): array {
        if (!filter_var($ip, FILTER_VALIDATE_IP) || ClientIpResolver::is_shared_proxy_peer($ip)) {
            return [
                'escalate_ban'           => false,
                'distinct_targets_count' => 0,
                'vectors_count'          => 0,
                'overflow_count'         => 0,
            ];
        }

        // Only high-confidence detectors qualify for campaign escalation
        if (!in_array($detector, self::VALID_DETECTORS, true)) {
            return [
                'escalate_ban'           => false,
                'distinct_targets_count' => 0,
                'vectors_count'          => 0,
                'overflow_count'         => 0,
            ];
        }

        // 1. Canonicalize target before hashing to collapse trivial slash/query variances
        $normalized_target = CanonicalRouteParser::normalize_path($target);
        $target_hash = hash('xxh128', $normalized_target);

        $ip_hash       = substr(hash('xxh128', $ip), 0, 16);
        $transient_key = 'webcareproscan_campaign_' . $ip_hash;
        $lock_option   = 'webcareproscan_campaign_lock_' . $ip_hash;

        $distinct_targets_count = 0;
        $vectors_count          = 0;
        $overflow_count         = 0;
        $escalate               = false;
        $should_commit          = false;
        $reservation_id         = null;
        $campaign_op_id         = null;
        $cf_sync_state          = null;
        $cf_operation_id        = null;

        // Serialize the complete bucket read-modify-write and escalation reservation under the owner-fenced per-IP lock
        $lock_token = self::acquire_campaign_lock($lock_option);
        if ($lock_token === null) {
            return [
                'escalate_ban'           => false,
                'distinct_targets_count' => 0,
                'vectors_count'          => 0,
                'overflow_count'         => 0,
                'rule_id'                => null,
                'cf_sync_state'          => null,
                'cf_operation_id'        => null,
            ];
        }

        try {
            $bucket = self::load_bucket($transient_key);
            $now    = time();
            if (empty($bucket['created_at']) || ($now - (int) $bucket['created_at']) > self::CAMPAIGN_WINDOW_SECONDS) {
                $bucket = [
                    'created_at'             => $now,
                    'campaign_op_id'         => 'camp_' . substr(hash('xxh128', $ip . '|' . $now), 0, 16),
                    'targets'                => [],
                    'vectors'                => [],
                    'total_probes'           => 0,
                    'bucket_overflow_count'  => 0,
                    'ban_committed'          => false,
                    'pending_reservation_id' => null,
                    'pending_reservation_at' => 0,
                    'cf_sync_state'          => null,
                    'cf_operation_id'        => null,
                ];
            }

            if (empty($bucket['campaign_op_id'])) {
                $bucket['campaign_op_id'] = 'camp_' . substr(hash('xxh128', $ip . '|' . (int) $bucket['created_at']), 0, 16);
            }
            $campaign_op_id = (string) $bucket['campaign_op_id'];

            $bucket['total_probes'] = ((int) ($bucket['total_probes'] ?? 0)) + 1;

            if (!in_array($detector, $bucket['vectors'], true)) {
                $bucket['vectors'][] = $detector;
            }

            if (!in_array($target_hash, $bucket['targets'], true)) {
                if (count($bucket['targets']) < self::MAX_BUCKET_TARGETS) {
                    $bucket['targets'][] = $target_hash;
                } else {
                    $bucket['bucket_overflow_count'] = ((int) ($bucket['bucket_overflow_count'] ?? 0)) + 1;
                }
            }

            $distinct_targets_count = count($bucket['targets']) + (int) ($bucket['bucket_overflow_count'] ?? 0);
            $vectors_count          = count($bucket['vectors']);
            $overflow_count         = (int) ($bucket['bucket_overflow_count'] ?? 0);
            $total_probes           = (int) $bucket['total_probes'];

            if ($distinct_targets_count >= 5) {
                $escalate = true;
            } elseif ($distinct_targets_count >= 2 && in_array('webshell_probe', $bucket['vectors'], true)) {
                // Deterministic scripted/blank-UA PHP & webshell reconnaissance hitting >= 2 distinct targets: ban rapidly
                $escalate = true;
            } elseif ($vectors_count >= 2 && ($total_probes >= 3 || in_array('auth_honeypot', $bucket['vectors'], true))) {
                $escalate = true;
            }

            // Invariant: Single canary hit (GhostRouteTrap) alone does NOT trigger auto-ban
            if ($distinct_targets_count === 1 && $vectors_count === 1 && $bucket['vectors'][0] === 'canary_trap') {
                $escalate = false;
            }

            $cf_sync_state   = isset($bucket['cf_sync_state']) ? (string) $bucket['cf_sync_state'] : null;
            $cf_operation_id = isset($bucket['cf_operation_id']) ? (string) $bucket['cf_operation_id'] : null;

            // Lease spans the full campaign window (60s) so an active commit is never preempted mid-flight;
            // idempotent campaign_op_id deduplication in commit_campaign_autoban() further prevents duplicate side effects.
            $has_active_reservation = !empty($bucket['pending_reservation_id'])
                && ($now - (int) ($bucket['pending_reservation_at'] ?? 0)) < self::CAMPAIGN_WINDOW_SECONDS;

            if ($escalate && !$has_active_reservation && (empty($bucket['ban_committed']) || $cf_sync_state === 'enqueue_failed')) {
                $reservation_id                   = bin2hex(random_bytes(8));
                $bucket['pending_reservation_id'] = $reservation_id;
                $bucket['pending_reservation_at'] = $now;
                $should_commit                    = true;
            }

            self::save_bucket($transient_key, $bucket);
        } finally {
            self::release_campaign_lock($lock_option, $lock_token);
        }

        // Execute idempotent local ban + Cloudflare queue enqueue outside the DB critical section
        if ($should_commit && $reservation_id !== null) {
            $commit_res = self::commit_campaign_autoban(
                $ip,
                sprintf('Automated reconnaissance campaign (%d targets, %d vectors)', $distinct_targets_count, $vectors_count),
                $campaign_op_id
            );
            $cf_sync_state   = $commit_res['cf_sync_state'];
            $cf_operation_id = $commit_res['cf_operation_id'];

            // Bounded retry to finalize reservation under owner-fenced lock (if contention persists, 15s TTL auto-recovers)
            $post_lock = null;
            for ($attempt = 0; $attempt < 3; $attempt++) {
                $post_lock = self::acquire_campaign_lock($lock_option);
                if ($post_lock !== null) {
                    break;
                }
                usleep(10000); // 10ms backoff
            }

            if ($post_lock !== null) {
                try {
                    $latest = self::load_bucket($transient_key);
                    if (!empty($latest) && ($latest['pending_reservation_id'] ?? null) === $reservation_id) {
                        $latest['ban_committed']          = !empty($commit_res['local_banned']);
                        $latest['pending_reservation_id'] = null;
                        $latest['pending_reservation_at'] = 0;
                        $latest['cf_sync_state']          = $cf_sync_state;
                        $latest['cf_operation_id']        = $cf_operation_id;
                        self::save_bucket($transient_key, $latest);
                    }
                } finally {
                    self::release_campaign_lock($lock_option, $post_lock);
                }
            }
        }

        return [
            'escalate_ban'           => $escalate,
            'distinct_targets_count' => $distinct_targets_count,
            'vectors_count'          => $vectors_count,
            'overflow_count'         => $overflow_count,
            'rule_id'                => $escalate ? self::RULE_ID_CAMPAIGN_AUTOBAN : null,
            'cf_sync_state'          => $cf_sync_state,
            'cf_operation_id'        => $cf_operation_id,
        ];
    }

    /**
     * Acquire an ownership-fenced atomic per-campaign mutex lock with CAS stale-lock recovery.
     *
     * @return string|null Lock value ("<expires>:<token>") on success, or null if locked.
     */
    private static function acquire_campaign_lock(string $lock_option, int $ttl = 15): ?string {
        global $wpdb;

        $now        = time();
        $lock_value = ($now + $ttl) . ':' . bin2hex(random_bytes(16));

        return \WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::run_internal_query(static function () use ($wpdb, $lock_option, $now, $lock_value): ?string {
            if (add_option($lock_option, $lock_value, '', false)) {
                return $lock_value;
            }

            $existing = (string) get_option($lock_option, '');
            if ($existing === '' || !str_contains($existing, ':')) {
                return null;
            }

            [$exp_str] = explode(':', $existing, 2);
            if (!ctype_digit($exp_str) || $now <= (int) $exp_str) {
                return null;
            }

            if (isset($wpdb) && is_object($wpdb) && !empty($wpdb->options) && method_exists($wpdb, 'prepare') && method_exists($wpdb, 'query')) {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Atomic CAS stale-lock takeover
                $updated = $wpdb->query(
                    $wpdb->prepare(
                        "UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND option_value = %s",
                        $lock_value,
                        $lock_option,
                        $existing
                    )
                );
                if ($updated === 1) {
                    wp_cache_delete($lock_option, 'options');
                    return $lock_value;
                }
                return null;
            }

            return null;
        });
    }

    /**
     * Release the per-campaign mutex lock strictly if the caller still owns the exact lock token.
     */
    private static function release_campaign_lock(string $lock_option, string $lock_value): void {
        global $wpdb;

        \WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::run_internal_query(static function () use ($wpdb, $lock_option, $lock_value): void {
            if (isset($wpdb) && is_object($wpdb) && !empty($wpdb->options) && method_exists($wpdb, 'prepare') && method_exists($wpdb, 'query')) {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Atomic owner-fenced lock release
                $wpdb->query(
                    $wpdb->prepare(
                        "DELETE FROM {$wpdb->options} WHERE option_name = %s AND option_value = %s",
                        $lock_option,
                        $lock_value
                    )
                );
                wp_cache_delete($lock_option, 'options');
                return;
            }

            if ((string) get_option($lock_option, '') === $lock_value) {
                delete_option($lock_option);
            }
        });
    }

    /** Update only the campaign record still owned by this claim. */
    private static function replace_campaign_claim(string $option, string $next, string $expected): bool {
        global $wpdb;

        if (!str_starts_with($option, 'webcareproscan_campaign_op_')) {
            return false;
        }

        $sql = $wpdb->prepare(
            "UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND option_value = %s",
            $next,
            $option,
            $expected
        );
        if (!is_string($sql) || $sql === '') {
            return false;
        }

        return \WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::run_internal_query(
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared -- Prepared above. Callers invalidate the option cache only after a successful conditional write.
            static fn() => $wpdb->query($sql)
        ) === 1;
    }

    /**
     * Atomically claim a durable per-campaign operation state ('pending' | 'completed' | 'retryable').
     *
     * @return array{status: string, owner?: string, claim_raw?: string, result?: array{local_banned: bool, cf_sync_state: string, cf_operation_id: ?string}}
     */
    private static function claim_campaign_operation(string $op_option): array {
        global $wpdb;

        $now   = time();
        $owner = bin2hex(random_bytes(16));
        $claim = wp_json_encode([
            'state'      => 'pending',
            'owner'      => $owner,
            'expires_at' => $now + self::CAMPAIGN_WINDOW_SECONDS,
        ]);

        if (is_string($claim) && \WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::add_internal_option($op_option, $claim, false)) {
            return ['status' => 'claimed', 'owner' => $owner, 'claim_raw' => $claim];
        }

        $raw = (string) get_option($op_option, '');
        $decoded = $raw !== '' ? json_decode($raw, true) : null;
        if (!is_array($decoded)) {
            return ['status' => 'busy'];
        }

        $state      = (string) ($decoded['state'] ?? '');
        $expires_at = (int) ($decoded['expires_at'] ?? 0);

        if ($state === 'completed' && ($expires_at === 0 || $now <= $expires_at)) {
            return [
                'status' => 'completed',
                'result' => [
                    'local_banned'    => !empty($decoded['local_banned']),
                    'cf_sync_state'   => (string) ($decoded['cf_sync_state'] ?? 'disabled'),
                    'cf_operation_id' => !empty($decoded['cf_operation_id']) ? (string) $decoded['cf_operation_id'] : null,
                ],
            ];
        }

        $is_retryable       = ($state === 'retryable');
        $is_expired_pending = ($state === 'pending' && $now > $expires_at);
        $is_expired_done    = ($state === 'completed' && $expires_at > 0 && $now > $expires_at);
        if (!$is_retryable && !$is_expired_pending && !$is_expired_done) {
            return ['status' => 'busy'];
        }

        // Atomic CAS takeover of retryable or expired state
        if (is_string($claim) && isset($wpdb) && is_object($wpdb) && !empty($wpdb->options) && method_exists($wpdb, 'prepare') && method_exists($wpdb, 'query')) {
            if (self::replace_campaign_claim($op_option, $claim, $raw)) {
                wp_cache_delete($op_option, 'options');
                return ['status' => 'claimed', 'owner' => $owner, 'claim_raw' => $claim];
            }
        }

        return ['status' => 'busy'];
    }

    /**
     * Atomically finalize a claimed campaign operation state ('completed' or 'retryable') using
     * a single SQL conditional UPDATE matching the exact claimed option_value (owner-fenced CAS).
     * Also performs bounded retention pruning of expired non-pending operation records.
     */
    private static function finalize_campaign_operation(string $op_option, string $expected_claim_raw, string $owner, string $final_state, array $result): bool {
        global $wpdb;

        $now        = time();
        $retention  = ($final_state === 'completed') ? DAY_IN_SECONDS : self::CAMPAIGN_WINDOW_SECONDS;
        $payload    = wp_json_encode([
            'state'           => $final_state,
            'owner'           => $owner,
            'expires_at'      => $now + $retention,
            'local_banned'    => !empty($result['local_banned']),
            'cf_sync_state'   => (string) ($result['cf_sync_state'] ?? 'disabled'),
            'cf_operation_id' => !empty($result['cf_operation_id']) ? (string) $result['cf_operation_id'] : null,
        ]);

        if (!is_string($payload)) {
            return false;
        }

        $finalized = false;
        if (isset($wpdb) && is_object($wpdb) && !empty($wpdb->options) && method_exists($wpdb, 'prepare') && method_exists($wpdb, 'query')) {
            if (self::replace_campaign_claim($op_option, $payload, $expected_claim_raw)) {
                wp_cache_delete($op_option, 'options');
                $finalized = true;
            }
            self::prune_expired_campaign_operations($now);
            return $finalized;
        }

        // Minimal non-DB fallback: strictly require decodable matching owner token
        $raw     = (string) get_option($op_option, '');
        $decoded = $raw !== '' ? json_decode($raw, true) : null;
        if (!is_array($decoded) || ($decoded['owner'] ?? null) !== $owner || $raw !== $expected_claim_raw) {
            return false;
        }

        return \WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::update_internal_option($op_option, $payload, false);
    }

    /**
     * Concurrency-fenced, cursor-advancing bounded cleanup of expired completed/retryable campaign operation records.
     * Serialized under an owner-fenced mutex ('webcareproscan_campaign_prune_lock') with verified CAS cursor persistence so
     * overlapping workers can never regress a newer cursor or starve expired records.
     */
    private static function prune_expired_campaign_operations(int $now): void {
        global $wpdb;

        if (!isset($wpdb) || !is_object($wpdb) || empty($wpdb->options) || !method_exists($wpdb, 'get_results') || !method_exists($wpdb, 'prepare')) {
            return;
        }

        $prune_lock_option = 'webcareproscan_campaign_prune_lock';
        $prune_lock_token  = self::acquire_campaign_lock($prune_lock_option, 15);
        if ($prune_lock_token === null) {
            return;
        }

        try {
            $cursor_option = 'webcareproscan_campaign_prune_cursor';
            wp_cache_delete($cursor_option, 'options');
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Read current prune cursor inside mutex
            $raw_cursor = $wpdb->get_var(
                $wpdb->prepare(
                    "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s",
                    $cursor_option
                )
            );
            $has_cursor = ($raw_cursor !== null);
            $last_id    = $has_cursor && ctype_digit((string) $raw_cursor) ? (int) $raw_cursor : 0;

            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Cursor-ordered bounded scan of campaign op records
            $rows = $wpdb->get_results(
                $wpdb->prepare(
                    "SELECT option_id, option_name, option_value FROM {$wpdb->options} WHERE option_name LIKE %s AND option_id > %d ORDER BY option_id ASC LIMIT 25",
                    $wpdb->esc_like('webcareproscan_campaign_op_') . '%',
                    $last_id
                ),
                ARRAY_A
            );

            $next_cursor = 0;
            if (is_array($rows) && !empty($rows)) {
                $max_seen_id = $last_id;
                foreach ($rows as $row) {
                    $oid = (int) ($row['option_id'] ?? 0);
                    if ($oid > $max_seen_id) {
                        $max_seen_id = $oid;
                    }
                    $name = (string) ($row['option_name'] ?? '');
                    $val  = (string) ($row['option_value'] ?? '');
                    $dec  = $val !== '' ? json_decode($val, true) : null;
                    if (!is_array($dec)) {
                        continue;
                    }
                    $st  = (string) ($dec['state'] ?? '');
                    $exp = (int) ($dec['expires_at'] ?? 0);
                    if ($st !== 'pending' && $exp > 0 && $now > $exp) {
                        \WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::run_internal_query(static function () use ($wpdb, $name, $val): void {
                            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Value-fenced delete of expired record
                            $wpdb->query(
                                $wpdb->prepare(
                                    "DELETE FROM {$wpdb->options} WHERE option_name = %s AND option_value = %s",
                                    $name,
                                    $val
                                )
                            );
                        });
                        wp_cache_delete($name, 'options');
                    }
                }
                $next_cursor = (count($rows) < 25) ? 0 : $max_seen_id;
            }

            $next_str         = (string) $next_cursor;
            $cursor_persisted = true;
            if (!$has_cursor) {
                $cursor_persisted = \WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::add_internal_option($cursor_option, $next_str, false);
                if ($cursor_persisted) {
                    wp_cache_delete($cursor_option, 'options');
                }
            } elseif ((string) $raw_cursor !== $next_str) {
                $updated = \WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::run_internal_query(static function () use ($wpdb, $next_str, $cursor_option, $raw_cursor) {
                    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Atomic CAS cursor update inside owner-fenced prune mutex
                    return $wpdb->query(
                        $wpdb->prepare(
                            "UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND option_value = %s",
                            $next_str,
                            $cursor_option,
                            (string) $raw_cursor
                        )
                    );
                });
                $cursor_persisted = ($updated === 1);
                if ($cursor_persisted) {
                    wp_cache_delete($cursor_option, 'options');
                }
            }

            if (!$cursor_persisted && class_exists('\\WebCareProScanner\\System\\AuditLogger')) {
                \WebCareProScanner\System\AuditLogger::log_operational('campaign_prune_cursor_write_failed', [
                    'prev_cursor' => $last_id,
                    'next_cursor' => $next_cursor,
                    'timestamp'   => $now,
                ]);
            }
        } finally {
            self::release_campaign_lock($prune_lock_option, $prune_lock_token);
        }
    }

    /**
     * Commit a 24-hour local ban and queue Cloudflare sync idempotently per campaign_op_id.
     * Uses an atomic durable per-operation state ('pending' -> 'completed' | 'retryable')
     * and passes campaign_op_id to CloudflareIpListSynchronizer::queue_ip_ban() for queue-level deduplication.
     *
     * Invariant: Never ban authenticated admins, whitelisted IPs, or active shoppers.
     *
     * @param string      $ip
     * @param string      $reason
     * @param string|null $campaign_op_id Stable per-window campaign operation identifier for idempotency.
     * @return array{local_banned: bool, cf_sync_state: string, cf_operation_id: ?string}
     */
    public static function commit_campaign_autoban(string $ip, string $reason, ?string $campaign_op_id = null): array {
        $op_option    = $campaign_op_id !== null ? ('webcareproscan_campaign_op_' . $campaign_op_id) : null;
        $op_owner     = null;
        $op_claim_raw = null;

        if ($op_option !== null) {
            $claim = self::claim_campaign_operation($op_option);
            if ($claim['status'] === 'completed' && isset($claim['result'])) {
                return $claim['result'];
            }
            if ($claim['status'] !== 'claimed' || empty($claim['owner']) || empty($claim['claim_raw'])) {
                return ['local_banned' => false, 'cf_sync_state' => 'not_queued', 'cf_operation_id' => null];
            }
            $op_owner     = $claim['owner'];
            $op_claim_raw = $claim['claim_raw'];
        }

        // Exemption checks: Admins, Whitelisted IPs, and Active Shoppers
        if (class_exists('\\WebCareProScanner\\Firewall\\FirewallEngine') && \WebCareProScanner\Firewall\FirewallEngine::is_authenticated_administrator()) {
            $res = ['local_banned' => false, 'cf_sync_state' => 'not_queued', 'cf_operation_id' => null];
            if ($op_option !== null && $op_owner !== null && $op_claim_raw !== null) {
                self::finalize_campaign_operation($op_option, $op_claim_raw, $op_owner, 'retryable', $res);
            }
            return $res;
        }

        if (class_exists('\\WebCareProScanner\\Firewall\\Core\\AllowlistManager')) {
            $settings = \WebCareProScanner\System\SettingsManager::get_settings();
            if (\WebCareProScanner\Firewall\Core\AllowlistManager::is_ip_whitelisted($ip, (string) ($settings['waf_whitelisted_ips'] ?? ''))) {
                $res = ['local_banned' => false, 'cf_sync_state' => 'not_queued', 'cf_operation_id' => null];
                if ($op_option !== null && $op_owner !== null && $op_claim_raw !== null) {
                    self::finalize_campaign_operation($op_option, $op_claim_raw, $op_owner, 'retryable', $res);
                }
                return $res;
            }
        }

        if (class_exists('\\WebCareProScanner\\Firewall\\Core\\CommerceSessionGuard')) {
            if (\WebCareProScanner\Firewall\Core\CommerceSessionGuard::has_active_shopper_session() || \WebCareProScanner\Firewall\Core\CommerceSessionGuard::is_exempt_from_operational_ban()) {
                $res = ['local_banned' => false, 'cf_sync_state' => 'not_queued', 'cf_operation_id' => null];
                if ($op_option !== null && $op_owner !== null && $op_claim_raw !== null) {
                    self::finalize_campaign_operation($op_option, $op_claim_raw, $op_owner, 'retryable', $res);
                }
                return $res;
            }
        }

        // Commit the local ban first without duplicate auto-queueing (sync_cloudflare: false)
        $local_banned = BlocklistRepository::block_ip($ip, $reason, 86400, false);
        if (!$local_banned) {
            $res = ['local_banned' => false, 'cf_sync_state' => 'not_queued', 'cf_operation_id' => null];
            if ($op_option !== null && $op_owner !== null && $op_claim_raw !== null) {
                self::finalize_campaign_operation($op_option, $op_claim_raw, $op_owner, 'retryable', $res);
            }
            return $res;
        }

        // Local ban succeeded: queue generation-fenced Cloudflare ban with durable idempotency_key deduplication
        $cf_res = ['cf_sync_state' => 'disabled', 'operation_id' => null];
        if (class_exists(CloudflareIpListSynchronizer::class)) {
            $cf_res = CloudflareIpListSynchronizer::queue_ip_ban($ip, $reason, 86400, $campaign_op_id);
        }

        $result = [
            'local_banned'    => true,
            'cf_sync_state'   => (string) ($cf_res['cf_sync_state'] ?? 'disabled'),
            'cf_operation_id' => !empty($cf_res['operation_id']) ? (string) $cf_res['operation_id'] : null,
        ];

        if ($op_option !== null && $op_owner !== null && $op_claim_raw !== null) {
            $final_state = ($result['cf_sync_state'] === 'enqueue_failed') ? 'retryable' : 'completed';
            self::finalize_campaign_operation($op_option, $op_claim_raw, $op_owner, $final_state, $result);
        }

        return $result;
    }

    /**
     * Load campaign bucket from transient/APCu.
     *
     * @param string $key
     * @return array<string, mixed>
     */
    private static function load_bucket(string $key): array {
        if (function_exists('apcu_fetch')) {
            $success = false;
            $res = apcu_fetch($key, $success);
            if ($success && is_array($res)) {
                return $res;
            }
        }

        $stored = FastLocalStore::get('campaign_bucket', $key, false);
        if (is_array($stored)) {
            return $stored;
        }

        return [];
    }

    /**
     * Save campaign bucket to transient/APCu.
     *
     * @param string $key
     * @param array<string, mixed> $bucket
     */
    private static function save_bucket(string $key, array $bucket): void {
        if (function_exists('apcu_store')) {
            apcu_store($key, $bucket, self::CAMPAIGN_WINDOW_SECONDS);
        }
        FastLocalStore::set('campaign_bucket', $key, $bucket, self::CAMPAIGN_WINDOW_SECONDS);
    }

    /**
     * Clear campaign bucket for testing.
     *
     * @param string $ip
     */
    public static function reset_bucket_for_testing(string $ip): void {
        $transient_key = 'webcareproscan_campaign_' . substr(hash('xxh128', $ip), 0, 16);
        if (function_exists('apcu_delete')) {
            @apcu_delete($transient_key);
        }
        FastLocalStore::delete('campaign_bucket', $transient_key);
    }
}
