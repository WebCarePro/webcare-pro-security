<?php
namespace WebCareProScanner\Scan;

if (!defined('ABSPATH')) {
    exit;
}

class ScanLock {

    const LOCK_OPTION            = 'webcareproscan_active_scan_lock';
    const BATCH_LOCK_OPTION      = 'webcareproscan_active_batch_lock';
    const ADVISORY_LOCK_NAME     = 'webcareproscan_scan_mutex';
    const BATCH_LOCK_NAME        = 'webcareproscan_scan_batch_mutex';
    const LOCK_TIMEOUT_SECONDS   = 900; // 15 minutes timeout for background worker resilience & auto recovery
    const BATCH_LOCK_TTL_SECONDS = 45;  // Short-TTL per-batch lease so dead/persistent DB workers never stall scans for 15m

    /**
     * Execute internal ScanLock database/option queries under RuntimeSqlRaspEngine's re-entrancy guard.
     */
    private static function run_internal_db(callable $callback): mixed {
        if (class_exists(\WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::class)) {
            return \WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::run_internal_query($callback);
        }
        return $callback();
    }

    /**
     * Read an option directly after clearing any stale in-process WP object-cache / notoptions entries.
     */
    private static function get_fresh_option(string $option): mixed {
        if (function_exists('wp_cache_delete')) {
            wp_cache_delete($option, 'options');
            if (function_exists('wp_cache_get') && function_exists('wp_cache_set')) {
                $notoptions = wp_cache_get('notoptions', 'options');
                if (is_array($notoptions) && isset($notoptions[$option])) {
                    unset($notoptions[$option]);
                    wp_cache_set('notoptions', $notoptions, 'options');
                }
            }
        }
        return get_option($option);
    }

    /**
     * Execute a critical lease-mutation callback while holding the MySQL advisory mutex.
     * Guarantees that read-validate-write and read-validate-delete sequences against
     * the shared lease option are strictly serialized across concurrent PHP/HTTP requests.
     *
     * @param callable $callback
     * @return mixed Return value of callback, or false on lock acquisition failure.
     */
    private static function execute_with_mutation_mutex(callable $callback) {
        return self::run_internal_db(static function () use ($callback) {
            global $wpdb;
            if (!($wpdb instanceof \wpdb)) {
                return false;
            }

            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter
            $lock_res = $wpdb->get_var($wpdb->prepare("SELECT GET_LOCK(%s, %d)", self::ADVISORY_LOCK_NAME, 5));
            if ($lock_res === null || (int) $lock_res !== 1) {
                return false;
            }

            try {
                return $callback();
            } finally {
                if ($wpdb instanceof \wpdb) {
                    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter
                    $wpdb->query($wpdb->prepare("SELECT RELEASE_LOCK(%s)", self::ADVISORY_LOCK_NAME));
                }
            }
        });
    }

    /**
     * Attempt to acquire a scan lock atomically.
     * Combines MySQL advisory lock (GET_LOCK) with serialized option-based state tracking.
     *
     * @param int         $scan_id
     * @param string|null $generation_token Optional cryptographic generation token.
     * @return bool True if acquired, false if another scan is actively locked or advisory lock fails.
     */
    public static function acquire($scan_id, ?string $generation_token = null): bool {
        $scan_id = (int) $scan_id;
        if ($scan_id <= 0) {
            return false;
        }

        return (bool) self::execute_with_mutation_mutex(static function () use ($scan_id, $generation_token) {
            // Check option-based tracking for active scan timeout and scan ID match
            $existing = self::get_fresh_option(self::LOCK_OPTION);
            if ($existing && is_array($existing)) {
                $locked_time = (int) ($existing['time'] ?? 0);
                $locked_scan = (int) ($existing['scan_id'] ?? 0);

                // If lock is active and hasn't timed out, reject concurrent scan OR mismatched/missing token on same scan ID
                if ((time() - $locked_time) < self::LOCK_TIMEOUT_SECONDS) {
                    if ($locked_scan !== $scan_id) {
                        return false;
                    }
                    $existing_token = (string) ($existing['lease_token'] ?? '');
                    $cand_token = is_string($generation_token) ? $generation_token : '';
                    // Allow same-scan re-entry (preserves existing lease_token below); reject only mismatched non-empty tokens.
                    if ($existing_token !== '' && $cand_token !== '' && !hash_equals($existing_token, $cand_token)) {
                        return false;
                    }
                }
            }

            // Atomically persist lease option
            $lease_token = (!empty($generation_token))
                ? $generation_token
                : ((!empty($existing['lease_token']) && is_array($existing) && (int) ($existing['scan_id'] ?? 0) === $scan_id)
                    ? (string) $existing['lease_token']
                    : wp_generate_password(24, false));

            $lease_payload = [
                'scan_id'     => $scan_id,
                'time'        => time(),
                'lease_token' => $lease_token,
            ];

            // If lock did not exist, add_option is atomic in MySQL via unique key
            $added = add_option(self::LOCK_OPTION, $lease_payload, '', false);
            if (!$added) {
                update_option(self::LOCK_OPTION, $lease_payload, false);
            }

            // Verify that the persisted lease was written and matches scan_id and lease_token
            $persisted = self::get_fresh_option(self::LOCK_OPTION);
            if (
                !is_array($persisted)
                || (int) ($persisted['scan_id'] ?? 0) !== $scan_id
                || empty($persisted['lease_token'])
                || !hash_equals((string) $persisted['lease_token'], $lease_token)
            ) {
                return false;
            }

            return true;
        });
    }

    /**
     * Acquire a per-batch execution lock and verify active scan lease.
     * Prevents overlapping batch execution across concurrent AJAX/REST requests while
     * using a short-TTL lease option so killed workers or persistent MySQL connections
     * never strand the batch mutex indefinitely.
     *
     * @param int         $scan_id
     * @param string      $lease_token  Mandatory cryptographic token verifying scan lease ownership.
     * @param string|null $worker_token Optional output parameter receiving this worker's batch token.
     * @return bool True if batch lock acquired and scan lease is valid.
     */
    public static function acquire_batch_lock(int $scan_id, string $lease_token, ?string &$worker_token = null): bool {
        global $wpdb;
        $scan_id = (int) $scan_id;
        if ($scan_id <= 0 || empty($lease_token) || !($wpdb instanceof \wpdb)) {
            return false;
        }

        // 1. Verify scan lease validity and ownership
        if (!self::verify_and_renew_lease($scan_id, $lease_token)) {
            return false;
        }

        $claimed_token = function_exists('wp_generate_password')
            ? wp_generate_password(16, false)
            : bin2hex(random_bytes(8));

        // 2. Atomically claim short-TTL per-batch lease under the short mutation mutex
        $now = time();
        $claimed = (bool) self::execute_with_mutation_mutex(static function () use ($scan_id, $claimed_token, $now): bool {
            $existing_batch = self::get_fresh_option(self::BATCH_LOCK_OPTION);
            if (is_array($existing_batch)) {
                $hb = (int) ($existing_batch['heartbeat_at'] ?? 0);
                if ($hb > 0 && ($now - $hb) < self::BATCH_LOCK_TTL_SECONDS) {
                    return false;
                }
            }

            $payload = [
                'scan_id'      => $scan_id,
                'worker_token' => $claimed_token,
                'heartbeat_at' => $now,
            ];
            if (!is_array($existing_batch)) {
                $added = add_option(self::BATCH_LOCK_OPTION, $payload, '', false);
                if (!$added) {
                    $recheck = self::get_fresh_option(self::BATCH_LOCK_OPTION);
                    if (is_array($recheck)) {
                        $recheck_hb = (int) ($recheck['heartbeat_at'] ?? 0);
                        if ($recheck_hb > 0 && ($now - $recheck_hb) < self::BATCH_LOCK_TTL_SECONDS) {
                            return false;
                        }
                    }
                    update_option(self::BATCH_LOCK_OPTION, $payload, false);
                }
            } else {
                update_option(self::BATCH_LOCK_OPTION, $payload, false);
            }

            $persisted = self::get_fresh_option(self::BATCH_LOCK_OPTION);
            return is_array($persisted)
                && (int) ($persisted['scan_id'] ?? 0) === $scan_id
                && hash_equals((string) ($persisted['worker_token'] ?? ''), $claimed_token);
        });

        if (!$claimed) {
            return false;
        }

        $worker_token = $claimed_token;

        // 3. Best-effort session advisory lock for non-persistent DB serialization;
        // if a stranded persistent DB connection holds GET_LOCK after a crash while the
        // short-TTL BATCH_LOCK_OPTION was free/expired, do NOT deadlock for 15 minutes.
        self::run_internal_db(static function () use ($wpdb): void {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter
            $wpdb->get_var($wpdb->prepare("SELECT GET_LOCK(%s, %d)", self::BATCH_LOCK_NAME, 0));
        });

        return true;
    }

    /**
     * Refresh the short-TTL per-batch lease heartbeat during long-running batches.
     *
     * @param int    $scan_id
     * @param string $worker_token
     * @return bool
     */
    public static function renew_batch_lock(int $scan_id, string $worker_token): bool {
        if ($scan_id <= 0 || empty($worker_token)) {
            return false;
        }
        return (bool) self::execute_with_mutation_mutex(static function () use ($scan_id, $worker_token): bool {
            $existing = self::get_fresh_option(self::BATCH_LOCK_OPTION);
            if (
                !is_array($existing)
                || (int) ($existing['scan_id'] ?? 0) !== $scan_id
                || !hash_equals((string) ($existing['worker_token'] ?? ''), $worker_token)
            ) {
                return false;
            }
            $existing['heartbeat_at'] = time();
            update_option(self::BATCH_LOCK_OPTION, $existing, false);
            return true;
        });
    }

    /**
     * Inspect current per-batch lock holder metadata for diagnostics/forensics (never exposes raw secret tokens).
     *
     * @return array<string, mixed>|null
     */
    public static function get_batch_lock_holder(): ?array {
        $existing = self::get_fresh_option(self::BATCH_LOCK_OPTION);
        if (!is_array($existing)) {
            return null;
        }
        $hb = (int) ($existing['heartbeat_at'] ?? 0);
        return [
            'scan_id'     => (int) ($existing['scan_id'] ?? 0),
            'age_seconds' => $hb > 0 ? max(0, time() - $hb) : null,
            'ttl_seconds' => self::BATCH_LOCK_TTL_SECONDS,
        ];
    }

    /**
     * Release per-batch execution lock after batch processing finishes.
     *
     * @param string|null $worker_token Optional worker token so expiring/slow workers cannot delete a newer lock.
     */
    public static function release_batch_lock(?string $worker_token = null): void {
        global $wpdb;

        self::execute_with_mutation_mutex(static function () use ($worker_token): bool {
            $existing = self::get_fresh_option(self::BATCH_LOCK_OPTION);
            if ($worker_token !== null && is_array($existing)) {
                $held_token = (string) ($existing['worker_token'] ?? '');
                if ($held_token !== '' && !hash_equals($held_token, $worker_token)) {
                    return false;
                }
            }
            delete_option(self::BATCH_LOCK_OPTION);
            return true;
        });

        if ($wpdb instanceof \wpdb) {
            self::run_internal_db(static function () use ($wpdb): void {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter
                $wpdb->query($wpdb->prepare("SELECT RELEASE_LOCK(%s)", self::BATCH_LOCK_NAME));
            });
        }
    }

    /**
     * Verify that this scan_id currently owns the active lock with the matching lease token
     * and refresh its heartbeat. Checks both in-memory and persisted storage.
     *
     * @param int    $scan_id
     * @param string $lease_token Mandatory cryptographic token verifying scan lease ownership.
     * @return bool True if owner lease verified and refreshed.
     */
    public static function verify_and_renew_lease(int $scan_id, string $lease_token): bool {
        $scan_id = (int) $scan_id;
        if ($scan_id <= 0 || empty($lease_token)) {
            return false;
        }

        return (bool) self::execute_with_mutation_mutex(static function () use ($scan_id, $lease_token) {
            $existing = self::get_fresh_option(self::LOCK_OPTION);
            if (!$existing || !is_array($existing)) {
                return false;
            }

            $locked_scan  = (int) ($existing['scan_id'] ?? 0);
            $locked_time  = (int) ($existing['time'] ?? 0);
            $stored_token = (string) ($existing['lease_token'] ?? '');

            if ($locked_scan !== $scan_id) {
                return false;
            }

            if (empty($stored_token) || !hash_equals($stored_token, $lease_token)) {
                return false;
            }

            if ((time() - $locked_time) >= self::LOCK_TIMEOUT_SECONDS) {
                return false;
            }

            $updated_payload = [
                'scan_id'     => $scan_id,
                'time'        => time(),
                'lease_token' => $stored_token,
            ];
            update_option(self::LOCK_OPTION, $updated_payload, false);

            // Verify heartbeat write persistence in storage
            $persisted = self::get_fresh_option(self::LOCK_OPTION);
            if (
                !is_array($persisted)
                || (int) ($persisted['scan_id'] ?? 0) !== $scan_id
                || empty($persisted['lease_token'])
                || !hash_equals((string) $persisted['lease_token'], $lease_token)
            ) {
                return false;
            }

            return true;
        });
    }

    /**
     * Refresh the lock heartbeat to indicate the scan is still actively processing.
     *
     * @param int    $scan_id
     * @param string $lease_token Mandatory cryptographic lease token.
     * @return bool
     */
    public static function heartbeat(int $scan_id, string $lease_token): bool {
        return self::verify_and_renew_lease($scan_id, $lease_token);
    }

    /**
     * Release the scan lock (both MySQL advisory mutex and option state).
     * Strictly verifies lease token ownership before clearing options and advisory locks.
     * Serializes option inspection and deletion under MySQL advisory mutex.
     *
     * @param int    $scan_id
     * @param string $lease_token Mandatory cryptographic lease token.
     * @return bool True if verified owner lease was successfully released.
     */
    public static function release(int $scan_id, string $lease_token): bool {
        global $wpdb;
        $scan_id = (int) $scan_id;
        if ($scan_id <= 0 || empty($lease_token)) {
            return false;
        }

        $released = (bool) self::execute_with_mutation_mutex(static function () use ($scan_id, $lease_token) {
            // 1. Verify lease ownership with strict timing and token check
            $existing = self::get_fresh_option(self::LOCK_OPTION);
            if (!$existing || !is_array($existing) || (int) ($existing['scan_id'] ?? 0) !== $scan_id) {
                // Mismatched scan ID or no active lease — fail safe and do NOT delete
                return false;
            }

            $stored_token = (string) ($existing['lease_token'] ?? '');
            if (empty($stored_token) || !hash_equals($stored_token, $lease_token)) {
                // Token mismatch — do NOT delete
                return false;
            }

            // 2. Delete lease option and verify deletion persistence
            delete_option(self::LOCK_OPTION);
            $persisted = self::get_fresh_option(self::LOCK_OPTION);
            if ($persisted !== false) {
                return false;
            }

            return true;
        });

        // Release batch advisory lock if held
        if ($released && $wpdb instanceof \wpdb) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter
            $wpdb->query($wpdb->prepare("SELECT RELEASE_LOCK(%s)", self::BATCH_LOCK_NAME));
        }

        return $released;
    }

    /**
     * Explicit administrative or recovery operation to forcefully release the scan lease option.
     * Reserved for emergency resets, aborts, and test teardowns, with audit logging.
     * Serializes option deletion under MySQL advisory mutex and returns success/failure.
     *
     * Inside the mutation mutex, verifies the currently held lock matches $scan_id (and $generation_token when supplied)
     * before deleting LOCK_OPTION. Returns false if a newer scan already owns the lease.
     *
     * Note on connection-scoped advisory mutexes:
     * MySQL advisory locks (GET_LOCK / RELEASE_LOCK) are connection-scoped. If another active
     * PHP worker process currently holds BATCH_LOCK_NAME on its own database connection,
     * RELEASE_LOCK() on this separate connection cannot release it; the active batch mutex
     * is automatically freed when that remote worker's database connection terminates.
     * Concurrency safety is preserved because every subsequent batch request strictly re-validates
     * the scan lease token under the serialized ADVISORY_LOCK_NAME mutex before attempting batch execution.
     *
     * @param int|null    $scan_id          Optional scan ID for owner verification.
     * @param string|null $generation_token Optional generation token for exact lease generation match.
     * @return bool True if lock was definitively released and verified deleted from storage.
     */
    public static function force_release(?int $scan_id = null, ?string $generation_token = null): bool {
        global $wpdb;

        $deleted = (bool) self::execute_with_mutation_mutex(static function () use ($scan_id, $generation_token) {
            $existing = self::get_fresh_option(self::LOCK_OPTION);
            if ($existing && is_array($existing)) {
                $held_scan = (int) ($existing['scan_id'] ?? 0);
                $held_token = (string) ($existing['lease_token'] ?? '');

                // If scan_id specified and does not match the active lease owner, reject deletion
                if ($scan_id !== null && $scan_id > 0 && $held_scan !== $scan_id) {
                    return false;
                }

                // If generation_token specified and does not match, reject deletion
                if (!empty($generation_token) && !hash_equals($held_token, $generation_token)) {
                    return false;
                }
            } elseif ($scan_id !== null) {
                // No active lock exists to release
                return true;
            }

            delete_option(self::LOCK_OPTION);
            delete_option(self::BATCH_LOCK_OPTION);
            $persisted = self::get_fresh_option(self::LOCK_OPTION);
            return $persisted === false;
        });

        if ($wpdb instanceof \wpdb) {
            self::run_internal_db(static function () use ($wpdb): void {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter
                $wpdb->query($wpdb->prepare("SELECT RELEASE_LOCK(%s)", self::BATCH_LOCK_NAME));
            });
        }

        if ($deleted) {
            if (class_exists('\\WebCareProScanner\\System\\AuditLogger')) {
                \WebCareProScanner\System\AuditLogger::log_operational('scan_lock_force_released', [
                    'severity' => 'warning',
                    'message'  => sprintf('Scan lock forcefully cleared by administrative operation (Scan ID: %s).', $scan_id ? (string) $scan_id : 'any'),
                ]);
            }
            return true;
        }

        if (class_exists('\\WebCareProScanner\\System\\AuditLogger')) {
            \WebCareProScanner\System\AuditLogger::log_operational('scan_lock_force_release_failed', [
                'severity' => 'critical',
                'message'  => sprintf('Failed to forcefully clear scan lock due to mutex acquisition timeout, storage persistence failure, or ownership mismatch (Scan ID: %s).', $scan_id ? (string) $scan_id : 'any'),
            ]);
        }
        return false;
    }

    /**
     * Check if a scan is currently running and locked.
     *
     * @return int|null Scan ID if locked, or null.
     */
    public static function get_locked_scan_id(): ?int {
        global $wpdb;
        if (!($wpdb instanceof \wpdb)) {
            return null;
        }
        $existing = self::get_fresh_option(self::LOCK_OPTION);
        if ($existing && is_array($existing)) {
            $locked_time = (int) ($existing['time'] ?? 0);
            if ((time() - $locked_time) < self::LOCK_TIMEOUT_SECONDS) {
                return (int) $existing['scan_id'];
            }
        }
        return null;
    }

    /**
     * Retrieve the cryptographic lease token for the active scan.
     * When $scan_id is supplied, verifies that the stored lease belongs to that exact scan.
     *
     * @param int|null $scan_id Optional scan ID to verify exact ownership.
     * @return string|null
     */
    public static function get_active_lease_token(?int $scan_id = null): ?string {
        global $wpdb;
        if (!($wpdb instanceof \wpdb)) {
            return null;
        }
        $existing = self::get_fresh_option(self::LOCK_OPTION);
        if ($existing && is_array($existing)) {
            $locked_time = (int) ($existing['time'] ?? 0);
            $locked_scan = (int) ($existing['scan_id'] ?? 0);
            if ((time() - $locked_time) < self::LOCK_TIMEOUT_SECONDS && !empty($existing['lease_token'])) {
                if ($scan_id !== null && (int) $scan_id !== $locked_scan) {
                    return null;
                }
                return (string) $existing['lease_token'];
            }
        }
        return null;
    }

    /**
     * Check whether any scan lock is currently active.
     *
     * @return bool
     */
    public static function is_locked(): bool {
        return self::get_locked_scan_id() !== null;
    }

    /**
     * Check whether MySQL advisory lock is currently held by any session.
     *
     * @return bool
     */
    public static function is_advisory_lock_held(): bool {
        global $wpdb;
        if (!($wpdb instanceof \wpdb)) {
            return false;
        }
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter
        $holder = $wpdb->get_var($wpdb->prepare("SELECT IS_USED_LOCK(%s)", self::ADVISORY_LOCK_NAME));
        return !empty($holder);
    }
}
