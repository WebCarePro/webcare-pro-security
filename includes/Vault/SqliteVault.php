<?php
declare(strict_types=1);

namespace WebCareProScanner\Vault;

if (!defined('ABSPATH')) {
    exit;
}

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose, WordPress.WP.AlternativeFunctions.file_system_operations_chmod, WordPress.WP.AlternativeFunctions.file_system_operations_mkdir, WordPress.WP.AlternativeFunctions.file_system_operations_is_writable, WordPress.WP.AlternativeFunctions.rename_rename, WordPress.WP.AlternativeFunctions.unlink_unlink, WordPress.DB.RestrictedClasses -- Local embedded SQLite3 WAL vault outside WordPress MySQL database.

/**
 * SqliteVault
 *
 * Zero-MySQL structured storage engine backed by an embedded WAL-mode SQLite3
 * database (`vault.sqlite3`, 4 MB cache cap, incremental vacuum) with automatic,
 * API-identical fallback to NdjsonFallbackStore whenever PHP pdo_sqlite is absent
 * or local SQLite WAL locking fails.
 *
 * Replaces all 7 legacy custom MySQL tables:
 *   scans, findings (scan_issues), quarantine, waf_events (firewall_logs),
 *   auth_events (login_history), plus GuardedRingBuffer streams for hot WAF,
 *   activity, and cron logs.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class SqliteVault {

    public const int MAX_SCAN_HISTORY_ROWS = 50;
    public const int MAX_WAF_EVENT_ROWS    = 50000;
    public const int MAX_AUTH_EVENT_ROWS   = 10000;
    public const int MAX_AUTH_PER_USER     = 500;
    public const int COMPACT_INTERVAL_SEC  = 60;

    private static ?\PDO    $pdo                     = null;
    private static ?string  $pdoPath                 = null;
    private static bool     $forceFallbackForTesting = false;
    private static bool     $sqliteUnavailable       = false;
    private static int      $lastCompactAt           = 0;
    private static ?\Closure $testBeforeGetScanHook  = null;

    /**
     * Force NdjsonFallbackStore even when pdo_sqlite is available (for unit tests).
     */
    public static function setForceFallbackForTesting(bool $force): void {
        self::$forceFallbackForTesting = $force;
        self::$pdo                     = null;
        self::$pdoPath                 = null;
    }

    /**
     * Register an optional unit-test callback invoked right before getScan() reads state.
     */
    public static function setTestBeforeGetScanHook(?callable $hook): void {
        self::$testBeforeGetScanHook = $hook !== null ? \Closure::fromCallable($hook) : null;
    }

    /**
     * Reset open SQLite handles and memoized state between unit tests.
     */
    public static function resetForTesting(): void {
        self::$pdo                     = null;
        self::$pdoPath                 = null;
        self::$forceFallbackForTesting = false;
        self::$sqliteUnavailable       = false;
        self::$lastCompactAt           = 0;
        self::$testBeforeGetScanHook   = null;
    }

    /**
     * Ensure vault root and active storage backend are initialized.
     */
    public static function ensureInitialized(): void {
        VaultLocator::ensureInitialized();
        self::getConnection();
    }

    /**
     * Return active storage driver: 'sqlite_wal' or 'ndjson_fallback'.
     */
    public static function getDriverMode(): string {
        return self::getConnection() instanceof \PDO ? 'sqlite_wal' : 'ndjson_fallback';
    }

    /**
     * Drain pid-sharded hot WAF ring buffers into indexed waf_events storage.
     *
     * @return array{waf_drained: int}
     */
    public static function maybeCompactRings(bool $force = false): array {
        $now = time();
        if (!$force && self::$lastCompactAt > 0 && ($now - self::$lastCompactAt) < self::COMPACT_INTERVAL_SEC) {
            return ['waf_drained' => 0];
        }
        self::$lastCompactAt = $now;

        $lock = @fopen(VaultLocator::getRingsDir() . '/waf-compactor.lock', 'cb');
        if ($lock === false) {
            return ['waf_drained' => 0];
        }

        try {
            if (!@flock($lock, LOCK_EX | LOCK_NB)) {
                return ['waf_drained' => 0];
            }
            $drained = 0;
            $pdo = self::getConnection();
            if ($pdo === null && !self::usesFallbackBackend()) {
                return ['waf_drained' => 0];
            }
            foreach (GuardedRingBuffer::claimShardsForDrain('waf') as $file) {
                try {
                    if ($pdo instanceof \PDO) {
                        $drained += self::commitWafShard($pdo, $file);
                    } else {
                        $events = [];
                        foreach (GuardedRingBuffer::streamClaimedEvents($file) as $row) {
                            $events[] = self::normalizeWafEventRow($row);
                        }
                        $written = NdjsonFallbackStore::bulkInsert('waf_events', $events, self::MAX_WAF_EVENT_ROWS, basename($file));
                        if ($written !== count($events)) {
                            continue;
                        }
                        $drained += $written;
                    }
                    wp_delete_file($file);
                    clearstatcache(true, $file);
                    if (is_file($file)) {
                        break;
                    }
                    if ($pdo instanceof \PDO) {
                        $receipt = $pdo->prepare('DELETE FROM waf_drain_receipts WHERE batch_id = ?');
                        $receipt->execute([basename($file)]);
                    }
                } catch (\Throwable $error) {
                    // Keep the claim available for retry after a read or commit failure.
                    continue;
                }
            }
            return ['waf_drained' => $drained];
        } finally {
            @fclose($lock);
        }
    }

    private static function commitWafShard(\PDO $pdo, string $file): int {
        $batch = basename($file);
        $pdo->beginTransaction();
        try {
            $receipt = $pdo->prepare('INSERT OR IGNORE INTO waf_drain_receipts (batch_id) VALUES (?)');
            $receipt->execute([$batch]);
            if ($receipt->rowCount() === 0) {
                $pdo->rollBack();
                return 0;
            }
            $insert = $pdo->prepare(
                'INSERT INTO waf_events (
                    incident_id, ip_address, request_uri, request_method, http_status_code,
                    http_referer, rule_id, rule_category, rule_description, payload_sample,
                    user_agent, action_taken, created_at, created_at_gmt
                ) VALUES (
                    :incident_id, :ip_address, :request_uri, :request_method, :http_status_code,
                    :http_referer, :rule_id, :rule_category, :rule_description, :payload_sample,
                    :user_agent, :action_taken, :created_at, :created_at_gmt
                )'
            );
            $count = 0;
            foreach (GuardedRingBuffer::streamClaimedEvents($file) as $row) {
                $insert->execute(self::normalizeWafEventRow($row));
                $count++;
            }
            $pdo->exec(
                'DELETE FROM waf_events WHERE id <= (
                    SELECT id FROM waf_events ORDER BY id DESC LIMIT 1 OFFSET ' . self::MAX_WAF_EVENT_ROWS . '
                )'
            );
            $pdo->commit();
            return $count;
        } catch (\Throwable $error) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            throw $error;
        }
    }

    /* =========================================================================
     * 1. SCANS REPOSITORY
     * ========================================================================= */

    /** Validate the launch and report fields, including the unique conflict target, without inserting a row. */
    public static function scanStorageReady(): bool {
        $pdo = self::getConnection();
        if (!$pdo instanceof \PDO) {
            return self::usesFallbackBackend();
        }
        try {
            $pdo->query(
                'EXPLAIN INSERT INTO scans (operation_id, report_summary) VALUES (NULL, NULL)
                 ON CONFLICT(operation_id) DO NOTHING'
            )->closeCursor();
            return true;
        } catch (\PDOException) {
            return false;
        }
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function insertScan(array $data): int {
        $now    = function_exists('current_time') ? (string) current_time('mysql') : gmdate('Y-m-d H:i:s');
        $nowGmt = gmdate('Y-m-d H:i:s');
        $row    = [
            'status'           => (string) ($data['status'] ?? 'pending'),
            'generation_token' => isset($data['generation_token']) ? (string) $data['generation_token'] : null,
            'operation_id'     => isset($data['operation_id']) ? (string) $data['operation_id'] : null,
            'scan_target'      => (string) ($data['scan_target'] ?? 'plugins_themes'),
            'trigger_type'     => (string) ($data['trigger_type'] ?? 'manual'),
            'scanned_files'    => (int) ($data['scanned_files'] ?? 0),
            'total_files'      => (int) ($data['total_files'] ?? 0),
            'issues_found'     => (int) ($data['issues_found'] ?? 0),
            'risk_score'       => (int) ($data['risk_score'] ?? 0),
            'duration'         => (int) ($data['duration'] ?? 0),
            'duration_ms'      => (int) ($data['duration_ms'] ?? 0),
            'created_at'       => (string) ($data['created_at'] ?? $now),
            'created_at_gmt'   => (string) ($data['created_at_gmt'] ?? $nowGmt),
            'started_at'       => isset($data['started_at']) ? (string) $data['started_at'] : null,
            'completed_at'     => isset($data['completed_at']) ? (string) $data['completed_at'] : null,
        ];
        $explicitId = isset($data['id']) && is_numeric($data['id']) && (int) $data['id'] > 0
            ? (int) $data['id']
            : null;

        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            if ($explicitId !== null) {
                $row['id'] = $explicitId;
                $stmt      = $pdo->prepare(
                    'INSERT OR REPLACE INTO scans (
                        id, status, generation_token, operation_id, scan_target, trigger_type, scanned_files,
                        total_files, issues_found, risk_score, duration, duration_ms,
                        created_at, created_at_gmt, started_at, completed_at
                    ) VALUES (
                        :id, :status, :generation_token, :operation_id, :scan_target, :trigger_type, :scanned_files,
                        :total_files, :issues_found, :risk_score, :duration, :duration_ms,
                        :created_at, :created_at_gmt, :started_at, :completed_at
                    )'
                );
                $stmt->execute($row);
                $id = $explicitId;
            } else {
                $stmt = $pdo->prepare(
                    'INSERT INTO scans (
                        status, generation_token, operation_id, scan_target, trigger_type, scanned_files,
                        total_files, issues_found, risk_score, duration, duration_ms,
                        created_at, created_at_gmt, started_at, completed_at
                    ) VALUES (
                        :status, :generation_token, :operation_id, :scan_target, :trigger_type, :scanned_files,
                        :total_files, :issues_found, :risk_score, :duration, :duration_ms,
                        :created_at, :created_at_gmt, :started_at, :completed_at
                    ) ON CONFLICT(operation_id) DO NOTHING'
                );
                $stmt->execute($row);
                if ($stmt->rowCount() !== 1) {
                    return 0;
                }
                $id = (int) $pdo->lastInsertId();
            }

            self::pruneExcessScansSqlite($pdo);
            return $id;
        }

        if (!self::usesFallbackBackend()) {
            return 0;
        }
        if ($explicitId !== null) {
            $row['id'] = $explicitId;
        }
        $id = NdjsonFallbackStore::insert('scans', $row);
        self::pruneExcessScansNdjson();
        return $id;
    }

    /**
     * @return array<string, mixed>|null
     */
    public static function getScan(int $id): ?array {
        if ($id <= 0) {
            return null;
        }
        if (self::$testBeforeGetScanHook !== null) {
            (self::$testBeforeGetScanHook)($id);
        }

        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            $stmt = $pdo->prepare('SELECT * FROM scans WHERE id = :id LIMIT 1');
            $stmt->execute(['id' => $id]);
            $row = $stmt->fetch(\PDO::FETCH_ASSOC);
            return is_array($row) ? self::castScanRow($row) : null;
        }

        foreach (NdjsonFallbackStore::all('scans') as $row) {
            if ((int) ($row['id'] ?? 0) === $id) {
                return self::castScanRow($row);
            }
        }
        return null;
    }

    /**
     * @param array<int, string>|null $targets
     * @return array<string, mixed>|null
     */
    public static function getLatestScan(
        ?array $targets = null,
        ?string $status = null,
        ?string $excludeStatus = null,
        ?string $triggerType = null,
        bool $requireReadable = false
    ): ?array {
        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            $where  = [];
            $params = [];
            if (!empty($targets)) {
                $placeholders = [];
                foreach (array_values($targets) as $idx => $t) {
                    $key            = 't' . $idx;
                    $placeholders[] = ':' . $key;
                    $params[$key]   = (string) $t;
                }
                $where[] = 'scan_target IN (' . implode(', ', $placeholders) . ')';
            }
            if ($status !== null && $status !== '') {
                $where[]          = 'status = :status';
                $params['status'] = $status;
            }
            if ($excludeStatus !== null && $excludeStatus !== '') {
                $where[]                 = 'status != :exclude_status';
                $params['exclude_status'] = $excludeStatus;
            }
            if ($triggerType !== null && $triggerType !== '') {
                $where[]                = 'trigger_type = :trigger_type';
                $params['trigger_type'] = $triggerType;
            }
            $sql  = 'SELECT * FROM scans' . (!empty($where) ? ' WHERE ' . implode(' AND ', $where) : '') . ' ORDER BY id DESC LIMIT 1';
            $stmt = $pdo->prepare($sql);
            $stmt->execute($params);
            $row = $stmt->fetch(\PDO::FETCH_ASSOC);
            return is_array($row) ? self::castScanRow($row) : null;
        }

        $rows = self::fallbackScans($requireReadable);
        usort($rows, static fn(array $a, array $b): int => ((int) ($b['id'] ?? 0)) <=> ((int) ($a['id'] ?? 0)));
        foreach ($rows as $row) {
            if (!empty($targets) && !in_array((string) ($row['scan_target'] ?? ''), $targets, true)) {
                continue;
            }
            if ($status !== null && $status !== '' && (string) ($row['status'] ?? '') !== $status) {
                continue;
            }
            if ($excludeStatus !== null && $excludeStatus !== '' && (string) ($row['status'] ?? '') === $excludeStatus) {
                continue;
            }
            if ($triggerType !== null && $triggerType !== '' && (string) ($row['trigger_type'] ?? '') !== $triggerType) {
                continue;
            }
            return self::castScanRow($row);
        }

        return null;
    }

    /** @return array<int, array<string, mixed>> */
    private static function fallbackScans(bool $requireReadable): array {
        if ($requireReadable && !self::usesFallbackBackend()) {
            throw new \RuntimeException('The scan index is unavailable.');
        }
        return $requireReadable
            ? iterator_to_array(NdjsonFallbackStore::iterate('scans'), false)
            : NdjsonFallbackStore::all('scans');
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public static function listScans(int $limit = 50, ?string $status = null, bool $requireReadable = false): array {
        $cap = max(1, min(500, $limit));
        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            if ($status !== null && $status !== '') {
                $stmt = $pdo->prepare('SELECT * FROM scans WHERE status = :status ORDER BY id DESC LIMIT :lim');
                $stmt->bindValue(':status', $status, \PDO::PARAM_STR);
                $stmt->bindValue(':lim', $cap, \PDO::PARAM_INT);
                $stmt->execute();
            } else {
                $stmt = $pdo->prepare('SELECT * FROM scans ORDER BY id DESC LIMIT :lim');
                $stmt->bindValue(':lim', $cap, \PDO::PARAM_INT);
                $stmt->execute();
            }
            $rows = $stmt->fetchAll(\PDO::FETCH_ASSOC) ?: [];
            return array_map([self::class, 'castScanRow'], $rows);
        }

        $rows = self::fallbackScans($requireReadable);
        if ($status !== null && $status !== '') {
            $rows = array_values(array_filter($rows, static fn(array $r): bool => (string) ($r['status'] ?? '') === $status));
        }
        usort($rows, static fn(array $a, array $b): int => ((int) ($b['id'] ?? 0)) <=> ((int) ($a['id'] ?? 0)));
        return array_map([self::class, 'castScanRow'], array_slice($rows, 0, $cap));
    }

    /**
     * @param array<string, mixed> $fields
     */
    public static function updateScan(int $id, array $fields): bool {
        if ($id <= 0 || empty($fields)) {
            return false;
        }

        $allowed = self::filterScanColumns($fields);
        if (empty($allowed)) {
            return false;
        }

        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            $sets = [];
            foreach (array_keys($allowed) as $col) {
                $sets[] = $col . ' = :' . $col;
            }
            $allowed['id'] = $id;
            $stmt          = $pdo->prepare('UPDATE scans SET ' . implode(', ', $sets) . ' WHERE id = :id');
            return $stmt->execute($allowed);
        }

        return (bool) NdjsonFallbackStore::mutate('scans', static function (array &$rows) use ($id, $allowed): bool {
            foreach ($rows as &$row) {
                if ((int) ($row['id'] ?? 0) === $id) {
                    $row = array_merge($row, $allowed);
                    return true;
                }
            }
            unset($row);
            return false;
        });
    }

    /**
     * Compare-and-swap update requiring exact generation_token and status ownership.
     *
     * @param array<string, mixed> $fields
     * @return int Number of affected rows (0 or 1).
     */
    public static function updateScanIfOwned(
        int $id,
        string $generationToken,
        array $fields,
        string $requiredStatus = 'running'
    ): int {
        if ($id <= 0 || $generationToken === '' || empty($fields)) {
            return 0;
        }

        $allowed = self::filterScanColumns($fields);
        if (empty($allowed)) {
            return 0;
        }

        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            $sets   = [];
            $params = [];
            foreach ($allowed as $col => $val) {
                $sets[]               = $col . ' = :set_' . $col;
                $params['set_' . $col] = $val;
            }
            $params['where_id']     = $id;
            $params['where_status'] = $requiredStatus;
            $params['where_gen']    = $generationToken;

            $stmt = $pdo->prepare(
                'UPDATE scans SET ' . implode(', ', $sets)
                . ' WHERE id = :where_id AND status = :where_status AND generation_token = :where_gen'
            );
            $stmt->execute($params);
            return $stmt->rowCount();
        }

        return (int) NdjsonFallbackStore::mutate('scans', static function (array &$rows) use ($id, $generationToken, $allowed, $requiredStatus): int {
            $updated = 0;
            foreach ($rows as &$row) {
                if (
                    (int) ($row['id'] ?? 0) === $id
                    && (string) ($row['status'] ?? '') === $requiredStatus
                    && hash_equals((string) ($row['generation_token'] ?? ''), $generationToken)
                ) {
                    $row = array_merge($row, $allowed);
                    $updated++;
                }
            }
            unset($row);
            return $updated;
        });
    }

    public static function isScanOwnedAndRunning(int $id, string $generationToken): bool {
        if ($id <= 0 || $generationToken === '') {
            return false;
        }
        $scan = self::getScan($id);
        if ($scan === null) {
            return false;
        }
        return (string) ($scan['status'] ?? '') === 'running'
            && is_string($scan['generation_token'] ?? null)
            && hash_equals((string) $scan['generation_token'], $generationToken);
    }

    /**
     * Atomically transition one or all running scans to 'aborted'.
     */
    public static function abortRunningScans(?int $scanId, string $completedAt, ?string $expectedGenToken = null): int {
        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            $where  = ["status = 'running'"];
            $params = ['completed_at' => $completedAt];
            if ($scanId !== null && $scanId > 0) {
                $where[]      = 'id = :id';
                $params['id'] = $scanId;
            }
            if ($expectedGenToken !== null) {
                $where[]       = 'generation_token = :gen';
                $params['gen'] = $expectedGenToken;
            }
            $stmt = $pdo->prepare(
                "UPDATE scans SET status = 'aborted', completed_at = :completed_at WHERE " . implode(' AND ', $where)
            );
            $stmt->execute($params);
            return $stmt->rowCount();
        }

        return (int) NdjsonFallbackStore::mutate('scans', static function (array &$rows) use ($scanId, $completedAt, $expectedGenToken): int {
            $count = 0;
            foreach ($rows as &$row) {
                if ((string) ($row['status'] ?? '') !== 'running') {
                    continue;
                }
                if ($scanId !== null && $scanId > 0 && (int) ($row['id'] ?? 0) !== $scanId) {
                    continue;
                }
                if ($expectedGenToken !== null && !hash_equals((string) ($row['generation_token'] ?? ''), $expectedGenToken)) {
                    continue;
                }
                $row['status']       = 'aborted';
                $row['completed_at'] = $completedAt;
                $count++;
            }
            unset($row);
            return $count;
        });
    }

    public static function deleteScan(int $id): bool {
        if ($id <= 0) {
            return false;
        }
        self::deleteFindingsByScan($id);

        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            $stmt = $pdo->prepare('DELETE FROM scans WHERE id = :id');
            return $stmt->execute(['id' => $id]);
        }

        return (bool) NdjsonFallbackStore::mutate('scans', static function (array &$rows) use ($id): bool {
            $before = count($rows);
            $rows   = array_values(array_filter($rows, static fn(array $r): bool => (int) ($r['id'] ?? 0) !== $id));
            return count($rows) !== $before;
        });
    }

    /**
     * Clear scan history and associated findings, optionally preserving active scan IDs.
     *
     * @param array<int, int> $preserveScanIds
     */
    public static function clearScanHistory(array $preserveScanIds = []): void {
        $preserve = array_values(array_unique(array_filter(array_map('intval', $preserveScanIds), static fn(int $v): bool => $v > 0)));
        $pdo      = self::getConnection();

        if ($pdo instanceof \PDO) {
            if (empty($preserve)) {
                $pdo->exec('DELETE FROM findings');
                $pdo->exec('DELETE FROM scans');
                $pdo->exec('PRAGMA incremental_vacuum(64)');
                return;
            }
            $placeholders = implode(',', array_fill(0, count($preserve), '?'));
            $stmtF        = $pdo->prepare("DELETE FROM findings WHERE scan_id NOT IN ({$placeholders})");
            $stmtF->execute($preserve);
            $stmtS = $pdo->prepare("DELETE FROM scans WHERE id NOT IN ({$placeholders})");
            $stmtS->execute($preserve);
            $pdo->exec('PRAGMA incremental_vacuum(64)');
            return;
        }

        if (empty($preserve)) {
            NdjsonFallbackStore::truncate('findings');
            NdjsonFallbackStore::truncate('scans');
            return;
        }

        NdjsonFallbackStore::mutate('findings', static function (array &$rows) use ($preserve): void {
            $rows = array_values(array_filter($rows, static fn(array $r): bool => in_array((int) ($r['scan_id'] ?? 0), $preserve, true)));
        });
        NdjsonFallbackStore::mutate('scans', static function (array &$rows) use ($preserve): void {
            $rows = array_values(array_filter($rows, static fn(array $r): bool => in_array((int) ($r['id'] ?? 0), $preserve, true)));
        });
    }

    /* =========================================================================
     * 2. FINDINGS REPOSITORY
     * ========================================================================= */

    /**
     * @param array<string, mixed> $data
     */
    public static function insertFinding(array $data): int {
        $row = self::normalizeFindingRow($data);
        $pdo = self::getConnection();

        if ($pdo instanceof \PDO) {
            $stmt = $pdo->prepare(
                'INSERT INTO findings (
                    scan_id, engine, type, severity, confidence, file_path, line_number,
                    code_snippet, evidence, description, status, created_at, created_at_gmt
                ) VALUES (
                    :scan_id, :engine, :type, :severity, :confidence, :file_path, :line_number,
                    :code_snippet, :evidence, :description, :status, :created_at, :created_at_gmt
                )'
            );
            $stmt->execute($row);
            return (int) $pdo->lastInsertId();
        }

        return self::usesFallbackBackend() ? NdjsonFallbackStore::insert('findings', $row) : 0;
    }

    /**
     * @param array<int, mixed> $rows Finding arrays or objects that expose to_array().
     */
    public static function bulkInsertFindings(int $scanId, array $rows): int {
        $normalized = [];
        foreach ($rows as $row) {
            if (is_object($row) && method_exists($row, 'to_array')) {
                $row = $row->to_array();
            }
            if (!is_array($row)) {
                continue;
            }
            $row['scan_id'] = $scanId;
            $normalized[]   = self::normalizeFindingRow($row);
        }

        if (empty($normalized)) {
            return 0;
        }

        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            try {
                $pdo->exec('BEGIN IMMEDIATE');
                $stmt = $pdo->prepare(
                    'INSERT INTO findings (
                        scan_id, engine, type, severity, confidence, file_path, line_number,
                        code_snippet, evidence, description, status, created_at, created_at_gmt
                    ) VALUES (
                        :scan_id, :engine, :type, :severity, :confidence, :file_path, :line_number,
                        :code_snippet, :evidence, :description, :status, :created_at, :created_at_gmt
                    )'
                );
                foreach ($normalized as $item) {
                    $stmt->execute($item);
                }
                $pdo->exec('COMMIT');
                return count($normalized);
            } catch (\Throwable $e) {
                if ($pdo->inTransaction()) {
                    $pdo->exec('ROLLBACK');
                }
                return 0;
            }
        }

        return self::usesFallbackBackend() ? NdjsonFallbackStore::bulkInsert('findings', $normalized) : 0;
    }

    public static function findExistingFindingId(
        int $scanId,
        string $type,
        string $filePath,
        ?int $lineNumber = null,
        bool $matchLine = true
    ): ?int {
        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            if ($matchLine) {
                $stmt = $pdo->prepare(
                    'SELECT id FROM findings
                     WHERE scan_id = :scan_id AND type = :type AND file_path = :file_path
                       AND COALESCE(line_number, 0) = :line_no
                     LIMIT 1'
                );
                $stmt->execute([
                    'scan_id'   => $scanId,
                    'type'      => $type,
                    'file_path' => $filePath,
                    'line_no'   => (int) ($lineNumber ?? 0),
                ]);
            } elseif ($type !== '') {
                $stmt = $pdo->prepare(
                    'SELECT id FROM findings WHERE scan_id = :scan_id AND type = :type AND file_path = :file_path LIMIT 1'
                );
                $stmt->execute([
                    'scan_id'   => $scanId,
                    'type'      => $type,
                    'file_path' => $filePath,
                ]);
            } else {
                $stmt = $pdo->prepare(
                    'SELECT id FROM findings WHERE scan_id = :scan_id AND file_path = :file_path LIMIT 1'
                );
                $stmt->execute([
                    'scan_id'   => $scanId,
                    'file_path' => $filePath,
                ]);
            }
            $id = $stmt->fetchColumn();
            return $id !== false ? (int) $id : null;
        }

        $targetLine = (int) ($lineNumber ?? 0);
        foreach (NdjsonFallbackStore::iterate('findings') as $row) {
            if ((int) ($row['scan_id'] ?? 0) !== $scanId) {
                continue;
            }
            if ((string) ($row['file_path'] ?? '') !== $filePath) {
                continue;
            }
            if ($type !== '' && (string) ($row['type'] ?? '') !== $type) {
                continue;
            }
            if ($matchLine && (int) ($row['line_number'] ?? 0) !== $targetLine) {
                continue;
            }
            return (int) ($row['id'] ?? 0);
        }
        return null;
    }

    /**
     * @return array<string, mixed>|null
     */
    public static function getFinding(int $id): ?array {
        if ($id <= 0) {
            return null;
        }

        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            $stmt = $pdo->prepare('SELECT * FROM findings WHERE id = :id LIMIT 1');
            $stmt->execute(['id' => $id]);
            $row = $stmt->fetch(\PDO::FETCH_ASSOC);
            return is_array($row) ? self::castFindingRow($row) : null;
        }

        foreach (NdjsonFallbackStore::iterate('findings') as $row) {
            if ((int) ($row['id'] ?? 0) === $id) {
                return self::castFindingRow($row);
            }
        }
        return null;
    }

    /** Stream the complete scan in storage order without retaining evidence for every finding. */
    public static function iterateScanFindings(int $scanId): \Generator {
        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            $stmt = $pdo->prepare('SELECT * FROM findings WHERE scan_id = :scan_id ORDER BY id ASC');
            $stmt->execute(['scan_id' => $scanId]);
            try {
                while ($row = $stmt->fetch(\PDO::FETCH_ASSOC)) {
                    yield self::castFindingRow($row);
                }
            } finally {
                $stmt->closeCursor();
            }
            return;
        }
        foreach (NdjsonFallbackStore::iterate('findings') as $row) {
            if ((int) ($row['scan_id'] ?? 0) === $scanId) {
                yield self::castFindingRow($row);
            }
        }
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public static function listFindingsByScan(
        int $scanId,
        int $limit = 0,
        int $offset = 0,
        bool $severitySorted = true,
        string $idOrder = 'DESC'
    ): array {
        $dir = strtoupper($idOrder) === 'ASC' ? 'ASC' : 'DESC';
        $pdo = self::getConnection();

        if ($pdo instanceof \PDO) {
            $orderSql = $severitySorted
                ? "CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 WHEN 'info' THEN 5 ELSE 6 END ASC, id {$dir}"
                : "id {$dir}";
            $sql = "SELECT * FROM findings WHERE scan_id = :scan_id ORDER BY {$orderSql}";
            if ($limit > 0) {
                $sql .= ' LIMIT :lim OFFSET :off';
            }
            $stmt = $pdo->prepare($sql);
            $stmt->bindValue(':scan_id', $scanId, \PDO::PARAM_INT);
            if ($limit > 0) {
                $stmt->bindValue(':lim', $limit, \PDO::PARAM_INT);
                $stmt->bindValue(':off', max(0, $offset), \PDO::PARAM_INT);
            }
            $stmt->execute();
            $rows = $stmt->fetchAll(\PDO::FETCH_ASSOC) ?: [];
            return array_map([self::class, 'castFindingRow'], $rows);
        }

        $compare = static function (array $a, array $b) use ($severitySorted, $dir): int {
            if ($severitySorted) {
                $cmp = self::severityRank((string) ($a['severity'] ?? '')) <=> self::severityRank((string) ($b['severity'] ?? ''));
                if ($cmp !== 0) {
                    return $cmp;
                }
            }
            $ia = (int) ($a['id'] ?? 0);
            $ib = (int) ($b['id'] ?? 0);
            return $dir === 'ASC' ? ($ia <=> $ib) : ($ib <=> $ia);
        };

        $rows = [];
        $window = $limit > 0 ? max(0, $offset) + $limit : 0;
        foreach (NdjsonFallbackStore::iterate('findings') as $row) {
            if ((int) ($row['scan_id'] ?? 0) !== $scanId) {
                continue;
            }
            $rows[] = $row;
            if ($window > 0 && count($rows) > $window * 2) {
                usort($rows, $compare);
                $rows = array_slice($rows, 0, $window);
            }
        }
        usort($rows, $compare);

        if ($limit > 0) {
            $rows = array_slice($rows, max(0, $offset), $limit);
        }
        return array_map([self::class, 'castFindingRow'], $rows);
    }

    /**
     * @param array<int, string>|null $types
     * @param array<int, string>|null $engines
     * @return array<int, array<string, mixed>>
     */
    public static function listOpenFindings(
        int $limit = 200,
        ?array $types = null,
        ?array $engines = null,
        ?string $pathContains = null,
        ?string $severity = null,
        string $status = 'open',
        bool $orTypesAndEngines = false
    ): array {
        $cap = max(1, min(10000, $limit));
        $pdo = self::getConnection();

        if ($pdo instanceof \PDO) {
            $where  = [];
            $params = [];

            if ($status !== '' && $status !== 'all') {
                $where[]          = 'status = :status';
                $params['status'] = $status;
            }
            if ($severity !== null && $severity !== '' && $severity !== 'all') {
                $where[]            = 'severity = :severity';
                $params['severity'] = $severity;
            }
            if ($pathContains !== null && $pathContains !== '') {
                $where[]             = 'file_path LIKE :path_like';
                $params['path_like'] = '%' . $pathContains . '%';
            }

            $typeClause   = null;
            $engineClause = null;
            if (!empty($types)) {
                $tp = [];
                foreach (array_values($types) as $i => $t) {
                    $k          = 'ty_' . $i;
                    $tp[]       = ':' . $k;
                    $params[$k] = (string) $t;
                }
                $typeClause = 'type IN (' . implode(', ', $tp) . ')';
            }
            if (!empty($engines)) {
                $ep = [];
                foreach (array_values($engines) as $i => $e) {
                    $k          = 'en_' . $i;
                    $ep[]       = ':' . $k;
                    $params[$k] = (string) $e;
                }
                $engineClause = 'engine IN (' . implode(', ', $ep) . ')';
            }
            if ($typeClause !== null && $engineClause !== null && $orTypesAndEngines) {
                $where[] = '(' . $typeClause . ' OR ' . $engineClause . ')';
            } else {
                if ($typeClause !== null) {
                    $where[] = $typeClause;
                }
                if ($engineClause !== null) {
                    $where[] = $engineClause;
                }
            }

            $sql  = 'SELECT * FROM findings' . (!empty($where) ? ' WHERE ' . implode(' AND ', $where) : '') . ' ORDER BY id DESC LIMIT ' . $cap;
            $stmt = $pdo->prepare($sql);
            $stmt->execute($params);
            $rows = $stmt->fetchAll(\PDO::FETCH_ASSOC) ?: [];
            return array_map([self::class, 'castFindingRow'], $rows);
        }

        $out = [];
        $compare = static fn(array $a, array $b): int => (int) ($b['id'] ?? 0) <=> (int) ($a['id'] ?? 0);
        foreach (NdjsonFallbackStore::iterate('findings') as $row) {
            if ($status !== '' && $status !== 'all' && (string) ($row['status'] ?? '') !== $status) {
                continue;
            }
            if ($severity !== null && $severity !== '' && $severity !== 'all' && (string) ($row['severity'] ?? '') !== $severity) {
                continue;
            }
            if ($pathContains !== null && $pathContains !== '' && stripos((string) ($row['file_path'] ?? ''), $pathContains) === false) {
                continue;
            }
            $typeHit   = !empty($types) ? in_array((string) ($row['type'] ?? ''), $types, true) : null;
            $engineHit = !empty($engines) ? in_array((string) ($row['engine'] ?? ''), $engines, true) : null;
            if ($typeHit !== null && $engineHit !== null && $orTypesAndEngines) {
                if (!$typeHit && !$engineHit) {
                    continue;
                }
            } else {
                if ($typeHit === false || $engineHit === false) {
                    continue;
                }
            }
            $out[] = $row;
            if (count($out) > $cap * 2) {
                usort($out, $compare);
                $out = array_slice($out, 0, $cap);
            }
        }

        usort($out, $compare);
        return array_map([self::class, 'castFindingRow'], array_slice($out, 0, $cap));
    }

    /** @return array<string, int> */
    public static function countFindingsBySeverity(int $scanId): array {
        $pdo = self::getConnection();
        $counts = [];
        if ($pdo instanceof \PDO) {
            $stmt = $pdo->prepare('SELECT severity, COUNT(*) AS total FROM findings WHERE scan_id = :scan_id GROUP BY severity');
            $stmt->execute(['scan_id' => $scanId]);
            while ($row = $stmt->fetch(\PDO::FETCH_ASSOC)) {
                $key = strtolower((string) $row['severity']);
                $counts[$key] = ($counts[$key] ?? 0) + (int) $row['total'];
            }
            return $counts;
        }

        foreach (NdjsonFallbackStore::iterate('findings') as $row) {
            if ((int) ($row['scan_id'] ?? 0) === $scanId) {
                $key = strtolower((string) ($row['severity'] ?? 'info'));
                $counts[$key] = ($counts[$key] ?? 0) + 1;
            }
        }
        return $counts;
    }

    public static function countFindings(int $scanId, ?string $status = 'open'): int {
        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            if ($status !== null && $status !== '') {
                $stmt = $pdo->prepare('SELECT COUNT(*) FROM findings WHERE scan_id = :scan_id AND status = :status');
                $stmt->execute(['scan_id' => $scanId, 'status' => $status]);
            } else {
                $stmt = $pdo->prepare('SELECT COUNT(*) FROM findings WHERE scan_id = :scan_id');
                $stmt->execute(['scan_id' => $scanId]);
            }
            return (int) $stmt->fetchColumn();
        }

        $count = 0;
        foreach (NdjsonFallbackStore::iterate('findings') as $row) {
            if ((int) ($row['scan_id'] ?? 0) !== $scanId) {
                continue;
            }
            if ($status !== null && $status !== '' && (string) ($row['status'] ?? '') !== $status) {
                continue;
            }
            $count++;
        }
        return $count;
    }

    /**
     * @param array<string, mixed> $fields
     */
    public static function updateFinding(int $id, array $fields): bool {
        if ($id <= 0 || empty($fields)) {
            return false;
        }
        return self::updateFindingsWhere(['id' => $id], $fields) > 0;
    }

    /**
     * Update findings matching structured filter criteria.
     * Supported criteria keys: id, ids, scan_id, type, status, status_not, file_path, file_paths, path_likes.
     *
     * @param array<string, mixed> $criteria
     * @param array<string, mixed> $fields
     */
    public static function updateFindingsWhere(array $criteria, array $fields): int {
        $allowed = self::filterFindingColumns($fields);
        if (empty($criteria) || empty($allowed)) {
            return 0;
        }

        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            $sets   = [];
            $params = [];
            foreach ($allowed as $col => $val) {
                $sets[]                = $col . ' = :set_' . $col;
                $params['set_' . $col] = $val;
            }

            $where = [];
            if (isset($criteria['id'])) {
                $where[]          = 'id = :w_id';
                $params['w_id']   = (int) $criteria['id'];
            }
            if (!empty($criteria['ids']) && is_array($criteria['ids'])) {
                $ph = [];
                foreach (array_values($criteria['ids']) as $i => $v) {
                    $k          = 'wid_' . $i;
                    $ph[]       = ':' . $k;
                    $params[$k] = (int) $v;
                }
                $where[] = 'id IN (' . implode(', ', $ph) . ')';
            }
            if (isset($criteria['scan_id'])) {
                $where[]            = 'scan_id = :w_scan_id';
                $params['w_scan_id'] = (int) $criteria['scan_id'];
            }
            if (isset($criteria['type'])) {
                $where[]         = 'type = :w_type';
                $params['w_type'] = (string) $criteria['type'];
            }
            if (isset($criteria['status'])) {
                $where[]           = 'status = :w_status';
                $params['w_status'] = (string) $criteria['status'];
            }
            if (isset($criteria['status_not'])) {
                $where[]               = 'status != :w_status_not';
                $params['w_status_not'] = (string) $criteria['status_not'];
            }
            if (isset($criteria['file_path'])) {
                $where[]         = 'file_path = :w_path';
                $params['w_path'] = (string) $criteria['file_path'];
            }
            if (!empty($criteria['file_paths']) && is_array($criteria['file_paths'])) {
                $ph = [];
                foreach (array_values($criteria['file_paths']) as $i => $v) {
                    $k          = 'wfp_' . $i;
                    $ph[]       = ':' . $k;
                    $params[$k] = (string) $v;
                }
                $where[] = 'file_path IN (' . implode(', ', $ph) . ')';
            }
            if (!empty($criteria['path_likes']) && is_array($criteria['path_likes'])) {
                $orParts = [];
                foreach (array_values($criteria['path_likes']) as $i => $pattern) {
                    $k          = 'wpl_' . $i;
                    $orParts[]  = 'file_path LIKE :' . $k;
                    $params[$k] = (string) $pattern;
                }
                $where[] = '(' . implode(' OR ', $orParts) . ')';
            }

            if (empty($where)) {
                return 0;
            }

            $stmt = $pdo->prepare('UPDATE findings SET ' . implode(', ', $sets) . ' WHERE ' . implode(' AND ', $where));
            $stmt->execute($params);
            return $stmt->rowCount();
        }

        return (int) NdjsonFallbackStore::mutate('findings', static function (array &$rows) use ($criteria, $allowed): int {
            $count = 0;
            foreach ($rows as &$row) {
                if (!self::matchesFindingCriteria($row, $criteria)) {
                    continue;
                }
                $row = array_merge($row, $allowed);
                $count++;
            }
            unset($row);
            return $count;
        });
    }

    /**
     * @param array<int, int> $ids
     */
    public static function deleteFindingsByIds(array $ids): int {
        $clean = array_values(array_unique(array_filter(array_map('intval', $ids), static fn(int $v): bool => $v > 0)));
        if (empty($clean)) {
            return 0;
        }

        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            $deleted = 0;
            foreach (array_chunk($clean, 200) as $chunk) {
                $ph   = implode(',', array_fill(0, count($chunk), '?'));
                $stmt = $pdo->prepare("DELETE FROM findings WHERE id IN ({$ph})");
                $stmt->execute($chunk);
                $deleted += $stmt->rowCount();
            }
            return $deleted;
        }

        return (int) NdjsonFallbackStore::mutate('findings', static function (array &$rows) use ($clean): int {
            $before = count($rows);
            $rows   = array_values(array_filter($rows, static fn(array $r): bool => !in_array((int) ($r['id'] ?? 0), $clean, true)));
            return $before - count($rows);
        });
    }

    public static function deleteFindingsByScan(int $scanId): int {
        if ($scanId <= 0) {
            return 0;
        }

        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            $stmt = $pdo->prepare('DELETE FROM findings WHERE scan_id = :scan_id');
            $stmt->execute(['scan_id' => $scanId]);
            return $stmt->rowCount();
        }

        return (int) NdjsonFallbackStore::mutate('findings', static function (array &$rows) use ($scanId): int {
            $before = count($rows);
            $rows   = array_values(array_filter($rows, static fn(array $r): bool => (int) ($r['scan_id'] ?? 0) !== $scanId));
            return $before - count($rows);
        });
    }

    /* =========================================================================
     * 3. QUARANTINE REPOSITORY
     * ========================================================================= */

    /**
     * @param array<string, mixed> $data
     */
    public static function insertQuarantine(array $data): int {
        $now    = function_exists('current_time') ? (string) current_time('mysql') : gmdate('Y-m-d H:i:s');
        $nowGmt = gmdate('Y-m-d H:i:s');
        $row    = [
            'scan_id'             => isset($data['scan_id']) ? (int) $data['scan_id'] : null,
            'issue_id'            => isset($data['issue_id']) ? (int) $data['issue_id'] : null,
            'original_path'       => (string) ($data['original_path'] ?? ''),
            'quarantine_filename' => (string) ($data['quarantine_filename'] ?? ''),
            'sha256'              => (string) ($data['sha256'] ?? ''),
            'file_size'           => (int) ($data['file_size'] ?? 0),
            'file_perms'          => isset($data['file_perms']) ? (string) $data['file_perms'] : null,
            'status'              => (string) ($data['status'] ?? 'quarantined'),
            'quarantined_at'      => (string) ($data['quarantined_at'] ?? $now),
            'quarantined_at_gmt'  => (string) ($data['quarantined_at_gmt'] ?? $nowGmt),
            'restored_at'         => isset($data['restored_at']) ? (string) $data['restored_at'] : null,
            'restored_at_gmt'     => isset($data['restored_at_gmt']) ? (string) $data['restored_at_gmt'] : null,
        ];

        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            $stmt = $pdo->prepare(
                'INSERT INTO quarantine (
                    scan_id, issue_id, original_path, quarantine_filename, sha256, file_size,
                    file_perms, status, quarantined_at, quarantined_at_gmt, restored_at, restored_at_gmt
                ) VALUES (
                    :scan_id, :issue_id, :original_path, :quarantine_filename, :sha256, :file_size,
                    :file_perms, :status, :quarantined_at, :quarantined_at_gmt, :restored_at, :restored_at_gmt
                )'
            );
            $stmt->execute($row);
            return (int) $pdo->lastInsertId();
        }

        return self::usesFallbackBackend() ? NdjsonFallbackStore::insert('quarantine', $row) : 0;
    }

    /**
     * @return array<string, mixed>|null
     */
    public static function getQuarantine(int $id): ?array {
        if ($id <= 0) {
            return null;
        }

        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            $stmt = $pdo->prepare('SELECT * FROM quarantine WHERE id = :id LIMIT 1');
            $stmt->execute(['id' => $id]);
            $row = $stmt->fetch(\PDO::FETCH_ASSOC);
            return is_array($row) ? self::castQuarantineRow($row) : null;
        }

        foreach (NdjsonFallbackStore::iterate('quarantine') as $row) {
            if ((int) ($row['id'] ?? 0) === $id) {
                return self::castQuarantineRow($row);
            }
        }
        return null;
    }

    /** @return array{records: array, page: int, limit: int, total: int} */
    public static function quarantinePage(string $status, string $search, int $page): array {
        $limit = 25;
        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            $owns = !$pdo->inTransaction();
            if ($owns) {
                $pdo->beginTransaction();
            }
            try {
                $filter = " WHERE (:state = 'all' OR status = :state) AND instr(lower(original_path), lower(:needle)) > 0";
                $params = [':state' => $status, ':needle' => $search];
                $count = $pdo->prepare('SELECT COUNT(*) FROM quarantine' . $filter);
                $count->execute($params);
                $total = (int) $count->fetchColumn();
                $page = max(1, min($page, (int) ceil($total / $limit)));
                $stmt = $pdo->prepare('SELECT * FROM quarantine' . $filter . ' ORDER BY id DESC LIMIT :cap OFFSET :start');
                $stmt->bindValue(':cap', $limit, \PDO::PARAM_INT);
                $stmt->bindValue(':start', ($page - 1) * $limit, \PDO::PARAM_INT);
                foreach ($params as $key => $value) {
                    $stmt->bindValue($key, $value);
                }
                $stmt->execute();
                $records = array_map([self::class, 'castQuarantineRow'], $stmt->fetchAll(\PDO::FETCH_ASSOC));
                if ($owns) {
                    $pdo->commit();
                }
            } catch (\Throwable $error) {
                if ($owns) {
                    $pdo->rollBack();
                }
                throw $error;
            }
        } else {
            if (!self::usesFallbackBackend()) {
                throw new \RuntimeException('Quarantine index unavailable.');
            }
            // The append store is oldest-first. Stream twice and retain only the requested window.
            $select = static function () use ($status, $search): \Generator {
                $last = 0;
                foreach (NdjsonFallbackStore::iterate('quarantine') as $row) {
                    if ((int) ($row['id'] ?? 0) <= $last) {
                        throw new \UnexpectedValueException('Quarantine index order is inconsistent.');
                    }
                    $last = (int) $row['id'];
                    if (($status === 'all' || ($row['status'] ?? null) === $status)
                        && stripos((string) ($row['original_path'] ?? ''), $search) !== false) {
                        yield self::castQuarantineRow($row);
                    }
                }
            };
            $total = 0;
            $first = hash_init('sha256');
            foreach ($select() as $row) {
                hash_update($first, $row['id'] . ':' . $row['status'] . "\n");
                ++$total;
            }
            $page = max(1, min($page, (int) ceil($total / $limit)));
            $end = $total - ($page - 1) * $limit;
            $records = [];
            $second = hash_init('sha256');
            foreach ($select() as $index => $row) {
                hash_update($second, $row['id'] . ':' . $row['status'] . "\n");
                if ($index < $end && $index >= $end - $limit) {
                    $records[] = $row;
                }
            }
            if (hash_final($first) !== hash_final($second)) {
                throw new \UnexpectedValueException('Quarantine changed while reading.');
            }
            $records = array_reverse($records);
        }
        return compact('records', 'page', 'limit', 'total');
    }

    /** @return array<int, array<string, mixed>> */
    public static function listQuarantine(?string $status = null, ?string $originalPath = null, ?int $excludeId = null): array {
        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            $where  = [];
            $params = [];
            if ($status !== null && $status !== '') {
                $where[]          = 'status = :status';
                $params['status'] = $status;
            }
            if ($originalPath !== null && $originalPath !== '') {
                $where[]         = 'original_path = :path';
                $params['path']  = $originalPath;
            }
            if ($excludeId !== null && $excludeId > 0) {
                $where[]            = 'id != :exclude_id';
                $params['exclude_id'] = $excludeId;
            }
            $sql  = 'SELECT * FROM quarantine' . (!empty($where) ? ' WHERE ' . implode(' AND ', $where) : '') . ' ORDER BY id DESC';
            $stmt = $pdo->prepare($sql);
            $stmt->execute($params);
            $rows = $stmt->fetchAll(\PDO::FETCH_ASSOC) ?: [];
            return array_map([self::class, 'castQuarantineRow'], $rows);
        }

        $rows = array_values(array_filter(
            NdjsonFallbackStore::all('quarantine'),
            static function (array $r) use ($status, $originalPath, $excludeId): bool {
                if ($status !== null && $status !== '' && (string) ($r['status'] ?? '') !== $status) {
                    return false;
                }
                if ($originalPath !== null && $originalPath !== '' && (string) ($r['original_path'] ?? '') !== $originalPath) {
                    return false;
                }
                if ($excludeId !== null && $excludeId > 0 && (int) ($r['id'] ?? 0) === $excludeId) {
                    return false;
                }
                return true;
            }
        ));
        usort($rows, static fn(array $a, array $b): int => ((int) ($b['id'] ?? 0)) <=> ((int) ($a['id'] ?? 0)));
        return array_map([self::class, 'castQuarantineRow'], $rows);
    }

    /**
     * @param array<string, mixed> $fields
     */
    public static function updateQuarantine(int $id, array $fields): bool {
        if ($id <= 0 || empty($fields)) {
            return false;
        }
        $allowed = self::filterQuarantineColumns($fields);
        if (empty($allowed)) {
            return false;
        }

        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            $sets = [];
            foreach (array_keys($allowed) as $col) {
                $sets[] = $col . ' = :' . $col;
            }
            $allowed['id'] = $id;
            $stmt          = $pdo->prepare('UPDATE quarantine SET ' . implode(', ', $sets) . ' WHERE id = :id');
            return $stmt->execute($allowed);
        }

        return (bool) NdjsonFallbackStore::mutate('quarantine', static function (array &$rows) use ($id, $allowed): bool {
            foreach ($rows as &$row) {
                if ((int) ($row['id'] ?? 0) === $id) {
                    $row = array_merge($row, $allowed);
                    return true;
                }
            }
            unset($row);
            return false;
        });
    }

    public static function deleteQuarantine(int $id): bool {
        if ($id <= 0) {
            return false;
        }
        return self::deleteQuarantineByIds([$id]) > 0;
    }

    /**
     * @param array<int, int> $ids
     */
    public static function deleteQuarantineByIds(array $ids): int {
        $clean = array_values(array_unique(array_filter(array_map('intval', $ids), static fn(int $v): bool => $v > 0)));
        if (empty($clean)) {
            return 0;
        }

        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            $ph   = implode(',', array_fill(0, count($clean), '?'));
            $stmt = $pdo->prepare("DELETE FROM quarantine WHERE id IN ({$ph})");
            $stmt->execute($clean);
            return $stmt->rowCount();
        }

        return (int) NdjsonFallbackStore::mutate('quarantine', static function (array &$rows) use ($clean): int {
            $before = count($rows);
            $rows   = array_values(array_filter($rows, static fn(array $r): bool => !in_array((int) ($r['id'] ?? 0), $clean, true)));
            return $before - count($rows);
        });
    }

    public static function deleteQuarantineWhere(?string $status = null, ?string $originalPath = null, ?int $excludeId = null): int {
        if ($status === null && $originalPath === null) {
            return 0;
        }

        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            $where  = [];
            $params = [];
            if ($status !== null && $status !== '') {
                $where[]          = 'status = :status';
                $params['status'] = $status;
            }
            if ($originalPath !== null && $originalPath !== '') {
                $where[]        = 'original_path = :path';
                $params['path'] = $originalPath;
            }
            if ($excludeId !== null && $excludeId > 0) {
                $where[]              = 'id != :exclude_id';
                $params['exclude_id'] = $excludeId;
            }
            $stmt = $pdo->prepare('DELETE FROM quarantine WHERE ' . implode(' AND ', $where));
            $stmt->execute($params);
            return $stmt->rowCount();
        }

        return (int) NdjsonFallbackStore::mutate('quarantine', static function (array &$rows) use ($status, $originalPath, $excludeId): int {
            $before = count($rows);
            $rows   = array_values(array_filter($rows, static function (array $r) use ($status, $originalPath, $excludeId): bool {
                $matchStatus = ($status === null || $status === '') || ((string) ($r['status'] ?? '') === $status);
                $matchPath   = ($originalPath === null || $originalPath === '') || ((string) ($r['original_path'] ?? '') === $originalPath);
                $matchExcl   = ($excludeId === null || $excludeId <= 0) || ((int) ($r['id'] ?? 0) !== $excludeId);
                return !($matchStatus && $matchPath && $matchExcl);
            }));
            return $before - count($rows);
        });
    }

    /* =========================================================================
     * 4. WAF EVENTS REPOSITORY
     * ========================================================================= */

    /**
     * Record a hot-path WAF event into the 8-shard GuardedRingBuffer (zero SQLite lock).
     *
     * @param array<string, mixed> $event
     */
    public static function recordWafEvent(array $event): bool {
        return GuardedRingBuffer::append('waf', self::normalizeWafEventRow($event), 8);
    }

    /**
     * Find the latest WAF event matching an incident_id or ip_address.
     *
     * @return array<string, mixed>|null
     */
    public static function findWafEventByIncidentOrIp(string $codeOrIp): ?array {
        $needle = trim($codeOrIp);
        if ($needle === '') {
            return null;
        }

        self::maybeCompactRings(true);

        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            $stmt = $pdo->prepare(
                'SELECT * FROM waf_events WHERE incident_id = :c1 OR ip_address = :c2 ORDER BY id DESC LIMIT 1'
            );
            $stmt->execute(['c1' => $needle, 'c2' => $needle]);
            $row = $stmt->fetch(\PDO::FETCH_ASSOC);
            return is_array($row) ? self::castWafRow($row) : null;
        }

        $latest = null;
        foreach (NdjsonFallbackStore::iterate('waf_events') as $row) {
            if ((string) ($row['incident_id'] ?? '') === $needle || (string) ($row['ip_address'] ?? '') === $needle) {
                $latest = $row;
            }
        }
        return $latest === null ? null : self::castWafRow($latest);
    }

    /**
     * Query compacted WAF events with optional filters.
     * Supported filters: incident_id, ip_address, action_taken, since_gmt,
     * rule_category, or_match (array with rule_category, rule_description_like, request_uri_likes).
     *
     * @param array<string, mixed> $filters
     * @return array<int, array<string, mixed>>
     */
    public static function queryWafEvents(array $filters = [], int $limit = 100): array {
        self::maybeCompactRings(true);
        $cap = max(1, min(1000, $limit));
        $pdo = self::getConnection();

        if ($pdo instanceof \PDO) {
            $where  = [];
            $params = [];
            if (!empty($filters['incident_id'])) {
                $where[]               = 'incident_id = :incident_id';
                $params['incident_id'] = (string) $filters['incident_id'];
            }
            if (!empty($filters['ip_address'])) {
                $where[]              = 'ip_address = :ip_address';
                $params['ip_address'] = (string) $filters['ip_address'];
            }
            if (!empty($filters['action_taken'])) {
                $where[]                = 'action_taken = :action_taken';
                $params['action_taken'] = (string) $filters['action_taken'];
            }
            if (!empty($filters['since_gmt'])) {
                $where[]             = 'COALESCE(created_at_gmt, created_at) >= :since_gmt';
                $params['since_gmt'] = (string) $filters['since_gmt'];
            }
            if (!empty($filters['rule_category'])) {
                $where[]                 = 'rule_category = :rule_category';
                $params['rule_category'] = (string) $filters['rule_category'];
            }
            if (!empty($filters['or_match']) && is_array($filters['or_match'])) {
                $orClauses = [];
                $om        = $filters['or_match'];
                if (!empty($om['rule_category'])) {
                    $orClauses[]            = 'rule_category = :om_cat';
                    $params['om_cat']       = (string) $om['rule_category'];
                }
                if (!empty($om['rule_description_like'])) {
                    $orClauses[]            = 'rule_description LIKE :om_desc';
                    $params['om_desc']      = (string) $om['rule_description_like'];
                }
                if (!empty($om['request_uri_likes']) && is_array($om['request_uri_likes'])) {
                    foreach (array_values($om['request_uri_likes']) as $i => $pat) {
                        $k          = 'om_uri_' . $i;
                        $orClauses[] = 'request_uri LIKE :' . $k;
                        $params[$k] = (string) $pat;
                    }
                }
                if (!empty($orClauses)) {
                    $where[] = '(' . implode(' OR ', $orClauses) . ')';
                }
            }

            $sql  = 'SELECT * FROM waf_events' . (!empty($where) ? ' WHERE ' . implode(' AND ', $where) : '') . ' ORDER BY id DESC LIMIT ' . $cap;
            $stmt = $pdo->prepare($sql);
            $stmt->execute($params);
            $rows = $stmt->fetchAll(\PDO::FETCH_ASSOC) ?: [];
            return array_map([self::class, 'castWafRow'], $rows);
        }

        $out = [];
        $offset = 0;
        foreach (NdjsonFallbackStore::iterate('waf_events') as $row) {
            if (!empty($filters['incident_id']) && (string) ($row['incident_id'] ?? '') !== (string) $filters['incident_id']) {
                continue;
            }
            if (!empty($filters['ip_address']) && (string) ($row['ip_address'] ?? '') !== (string) $filters['ip_address']) {
                continue;
            }
            if (!empty($filters['action_taken']) && (string) ($row['action_taken'] ?? '') !== (string) $filters['action_taken']) {
                continue;
            }
            if (!empty($filters['since_gmt'])) {
                $ts = (string) ($row['created_at_gmt'] ?? $row['created_at'] ?? '');
                if ($ts < (string) $filters['since_gmt']) {
                    continue;
                }
            }
            if (!empty($filters['rule_category']) && (string) ($row['rule_category'] ?? '') !== (string) $filters['rule_category']) {
                continue;
            }
            if (!empty($filters['or_match']) && is_array($filters['or_match'])) {
                $om      = $filters['or_match'];
                $matched = false;
                if (!empty($om['rule_category']) && (string) ($row['rule_category'] ?? '') === (string) $om['rule_category']) {
                    $matched = true;
                }
                if (!$matched && !empty($om['rule_description_like']) && self::sqlLikeMatch((string) ($row['rule_description'] ?? ''), (string) $om['rule_description_like'])) {
                    $matched = true;
                }
                if (!$matched && !empty($om['request_uri_likes']) && is_array($om['request_uri_likes'])) {
                    foreach ($om['request_uri_likes'] as $pat) {
                        if (self::sqlLikeMatch((string) ($row['request_uri'] ?? ''), (string) $pat)) {
                            $matched = true;
                            break;
                        }
                    }
                }
                if (!$matched) {
                    continue;
                }
            }
            $out[$offset++ % $cap] = self::castWafRow($row);
        }

        usort($out, static fn(array $a, array $b): int => ((int) ($b['id'] ?? 0)) <=> ((int) ($a['id'] ?? 0)));
        return $out;
    }

    public static function countWafEvents(?string $actionTaken = null, ?string $sinceGmt = null): int {
        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            $where  = [];
            $params = [];
            if ($actionTaken !== null && $actionTaken !== '') {
                $where[]                = 'action_taken = :action_taken';
                $params['action_taken'] = $actionTaken;
            }
            if ($sinceGmt !== null && $sinceGmt !== '') {
                $where[]             = 'COALESCE(created_at_gmt, created_at) >= :since_gmt';
                $params['since_gmt'] = $sinceGmt;
            }
            $sql  = 'SELECT COUNT(*) FROM waf_events' . (!empty($where) ? ' WHERE ' . implode(' AND ', $where) : '');
            $stmt = $pdo->prepare($sql);
            $stmt->execute($params);
            return (int) $stmt->fetchColumn();
        }

        $count = 0;
        foreach (NdjsonFallbackStore::iterate('waf_events') as $row) {
            if ($actionTaken !== null && $actionTaken !== '' && (string) ($row['action_taken'] ?? '') !== $actionTaken) {
                continue;
            }
            if ($sinceGmt !== null && $sinceGmt !== '') {
                $ts = (string) ($row['created_at_gmt'] ?? $row['created_at'] ?? '');
                if ($ts < $sinceGmt) {
                    continue;
                }
            }
            $count++;
        }
        return $count;
    }

    public static function truncateWafEvents(): bool {
        $pdo = self::getConnection();
        if ((!$pdo && !self::usesFallbackBackend()) || !GuardedRingBuffer::purgeStream('waf')) {
            return false;
        }
        if ($pdo instanceof \PDO) {
            return $pdo->exec('DELETE FROM waf_events') !== false;
        }
        return NdjsonFallbackStore::truncate('waf_events');
    }

    /* =========================================================================
     * 5. AUTH EVENTS REPOSITORY
     * ========================================================================= */

    /**
     * @param array<string, mixed> $data
     */
    public static function insertAuthEvent(array $data): int {
        $now    = function_exists('current_time') ? (string) current_time('mysql') : gmdate('Y-m-d H:i:s');
        $nowGmt = gmdate('Y-m-d H:i:s');
        $userId = (int) ($data['user_id'] ?? 0);
        $row    = [
            'user_id'         => $userId,
            'session_token'   => (string) ($data['session_token'] ?? ''),
            'login_time'      => (string) ($data['login_time'] ?? $now),
            'login_time_gmt'  => (string) ($data['login_time_gmt'] ?? $nowGmt),
            'logout_time'     => isset($data['logout_time']) ? (string) $data['logout_time'] : null,
            'logout_time_gmt' => isset($data['logout_time_gmt']) ? (string) $data['logout_time_gmt'] : null,
            'last_seen'       => (string) ($data['last_seen'] ?? $now),
            'last_seen_gmt'   => (string) ($data['last_seen_gmt'] ?? $nowGmt),
            'encrypted_data'  => (string) ($data['encrypted_data'] ?? ''),
            'created_at'      => (string) ($data['created_at'] ?? $now),
            'created_at_gmt'  => (string) ($data['created_at_gmt'] ?? $nowGmt),
        ];

        // Mirror non-PII summary into activity.ring (1 shard x 4 MB cap)
        GuardedRingBuffer::append('activity', [
            'event'          => 'auth_session',
            'user_id'        => $userId,
            'token_prefix'   => substr($row['session_token'], 0, 12),
            'created_at_gmt' => $row['created_at_gmt'],
        ], 1, null, 4194304);

        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            $stmt = $pdo->prepare(
                'INSERT INTO auth_events (
                    user_id, session_token, login_time, login_time_gmt, logout_time, logout_time_gmt,
                    last_seen, last_seen_gmt, encrypted_data, created_at, created_at_gmt
                ) VALUES (
                    :user_id, :session_token, :login_time, :login_time_gmt, :logout_time, :logout_time_gmt,
                    :last_seen, :last_seen_gmt, :encrypted_data, :created_at, :created_at_gmt
                )'
            );
            $stmt->execute($row);
            $id = (int) $pdo->lastInsertId();

            self::pruneAuthEventsSqlite($pdo, $userId);
            return $id;
        }

        if (!self::usesFallbackBackend()) {
            return 0;
        }
        $id = NdjsonFallbackStore::insert('auth_events', $row, self::MAX_AUTH_EVENT_ROWS);
        self::pruneAuthEventsNdjson($userId);
        return $id;
    }

    /**
     * @return array<string, mixed>|null
     */
    public static function findAuthEvent(int $userId, ?string $sessionToken = null, bool $requireOpen = false): ?array {
        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            $where  = ['user_id = :user_id'];
            $params = ['user_id' => $userId];
            if ($sessionToken !== null && $sessionToken !== '') {
                $where[]         = 'session_token = :token';
                $params['token'] = $sessionToken;
            }
            if ($requireOpen) {
                $where[] = 'logout_time IS NULL';
            }
            $sql  = 'SELECT * FROM auth_events WHERE ' . implode(' AND ', $where) . ' ORDER BY id DESC LIMIT 1';
            $stmt = $pdo->prepare($sql);
            $stmt->execute($params);
            $row = $stmt->fetch(\PDO::FETCH_ASSOC);
            return is_array($row) ? self::castAuthRow($row) : null;
        }

        $rows = NdjsonFallbackStore::all('auth_events');
        usort($rows, static fn(array $a, array $b): int => ((int) ($b['id'] ?? 0)) <=> ((int) ($a['id'] ?? 0)));
        foreach ($rows as $row) {
            if ((int) ($row['user_id'] ?? 0) !== $userId) {
                continue;
            }
            if ($sessionToken !== null && $sessionToken !== '' && (string) ($row['session_token'] ?? '') !== $sessionToken) {
                continue;
            }
            if ($requireOpen && !empty($row['logout_time'])) {
                continue;
            }
            return self::castAuthRow($row);
        }
        return null;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public static function listAuthEventsForUser(int $userId, int $limit = 10): array {
        $cap = max(1, min(1000, $limit));
        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            $stmt = $pdo->prepare('SELECT * FROM auth_events WHERE user_id = :user_id ORDER BY id DESC LIMIT :lim');
            $stmt->bindValue(':user_id', $userId, \PDO::PARAM_INT);
            $stmt->bindValue(':lim', $cap, \PDO::PARAM_INT);
            $stmt->execute();
            $rows = $stmt->fetchAll(\PDO::FETCH_ASSOC) ?: [];
            return array_map([self::class, 'castAuthRow'], $rows);
        }

        $rows = array_values(array_filter(
            NdjsonFallbackStore::all('auth_events'),
            static fn(array $r): bool => (int) ($r['user_id'] ?? 0) === $userId
        ));
        usort($rows, static fn(array $a, array $b): int => ((int) ($b['id'] ?? 0)) <=> ((int) ($a['id'] ?? 0)));
        return array_map([self::class, 'castAuthRow'], array_slice($rows, 0, $cap));
    }

    /**
     * @param array<string, mixed> $fields
     */
    public static function updateAuthEvent(int $id, array $fields): bool {
        if ($id <= 0 || empty($fields)) {
            return false;
        }
        $allowed = self::filterAuthColumns($fields);
        if (empty($allowed)) {
            return false;
        }

        $pdo = self::getConnection();
        if ($pdo instanceof \PDO) {
            $sets = [];
            foreach (array_keys($allowed) as $col) {
                $sets[] = $col . ' = :' . $col;
            }
            $allowed['id'] = $id;
            $stmt          = $pdo->prepare('UPDATE auth_events SET ' . implode(', ', $sets) . ' WHERE id = :id');
            return $stmt->execute($allowed);
        }

        return (bool) NdjsonFallbackStore::mutate('auth_events', static function (array &$rows) use ($id, $allowed): bool {
            foreach ($rows as &$row) {
                if ((int) ($row['id'] ?? 0) === $id) {
                    $row = array_merge($row, $allowed);
                    return true;
                }
            }
            unset($row);
            return false;
        });
    }

    public static function markAuthLogout(
        int $userId,
        ?string $sessionToken,
        string $logoutTime,
        ?string $logoutTimeGmt = null,
        ?string $altToken = null
    ): int {
        if ($userId <= 0) {
            return 0;
        }
        $gmt = $logoutTimeGmt ?? gmdate('Y-m-d H:i:s');
        $pdo = self::getConnection();

        if ($pdo instanceof \PDO) {
            if ($sessionToken !== null && $sessionToken !== '') {
                if ($altToken !== null && $altToken !== '' && $altToken !== $sessionToken) {
                    $stmt = $pdo->prepare(
                        'UPDATE auth_events SET logout_time = :lt, logout_time_gmt = :ltg
                         WHERE user_id = :uid AND (session_token = :t1 OR session_token = :t2) AND logout_time IS NULL'
                    );
                    $stmt->execute(['lt' => $logoutTime, 'ltg' => $gmt, 'uid' => $userId, 't1' => $sessionToken, 't2' => $altToken]);
                } else {
                    $stmt = $pdo->prepare(
                        'UPDATE auth_events SET logout_time = :lt, logout_time_gmt = :ltg
                         WHERE user_id = :uid AND session_token = :t1 AND logout_time IS NULL'
                    );
                    $stmt->execute(['lt' => $logoutTime, 'ltg' => $gmt, 'uid' => $userId, 't1' => $sessionToken]);
                }
                return $stmt->rowCount();
            }

            $latest = self::findAuthEvent($userId, null, true);
            if ($latest !== null && !empty($latest['id'])) {
                return self::updateAuthEvent((int) $latest['id'], ['logout_time' => $logoutTime, 'logout_time_gmt' => $gmt]) ? 1 : 0;
            }
            return 0;
        }

        return (int) NdjsonFallbackStore::mutate('auth_events', static function (array &$rows) use ($userId, $sessionToken, $altToken, $logoutTime, $gmt): int {
            $updated = 0;
            if ($sessionToken !== null && $sessionToken !== '') {
                foreach ($rows as &$row) {
                    if ((int) ($row['user_id'] ?? 0) !== $userId || !empty($row['logout_time'])) {
                        continue;
                    }
                    $tok = (string) ($row['session_token'] ?? '');
                    if ($tok === $sessionToken || ($altToken !== null && $altToken !== '' && $tok === $altToken)) {
                        $row['logout_time']     = $logoutTime;
                        $row['logout_time_gmt'] = $gmt;
                        $updated++;
                    }
                }
                unset($row);
                return $updated;
            }

            // Latest open session
            $bestIdx = -1;
            $bestId  = -1;
            foreach ($rows as $idx => $row) {
                if ((int) ($row['user_id'] ?? 0) === $userId && empty($row['logout_time'])) {
                    $rid = (int) ($row['id'] ?? 0);
                    if ($rid > $bestId) {
                        $bestId  = $rid;
                        $bestIdx = $idx;
                    }
                }
            }
            if ($bestIdx >= 0) {
                $rows[$bestIdx]['logout_time']     = $logoutTime;
                $rows[$bestIdx]['logout_time_gmt'] = $gmt;
                return 1;
            }
            return 0;
        });
    }

    /* =========================================================================
     * INTERNAL SQLITE CONNECTION & SCHEMA BOOTSTRAP
     * ========================================================================= */

    private static function usesFallbackBackend(): bool {
        return self::$forceFallbackForTesting || self::$sqliteUnavailable;
    }

    private static function getConnection(): ?\PDO {
        if (self::$forceFallbackForTesting || self::$sqliteUnavailable) {
            return null;
        }
        if (!extension_loaded('pdo_sqlite') || !class_exists(\PDO::class)) {
            self::$sqliteUnavailable = true;
            return null;
        }

        $path = VaultLocator::getSqlitePath();
        if (self::$pdo instanceof \PDO && self::$pdoPath === $path && is_file($path)) {
            return self::$pdo;
        }

        try {
            $pdo = new \PDO('sqlite:' . $path, null, null, [
                \PDO::ATTR_ERRMODE            => \PDO::ERRMODE_EXCEPTION,
                \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC,
            ]);
            @chmod($path, 0600);

            $pdo->exec('PRAGMA journal_mode = WAL');
            $pdo->exec('PRAGMA synchronous = NORMAL');
            $pdo->exec('PRAGMA busy_timeout = 2500');
            $pdo->exec('PRAGMA temp_store = MEMORY');
            $pdo->exec('PRAGMA cache_size = -4096');
            $pdo->exec('PRAGMA mmap_size = 16777216');
            $pdo->exec('PRAGMA auto_vacuum = INCREMENTAL');

            self::ensureSchema($pdo);
            self::$pdo     = $pdo;
            self::$pdoPath = $path;
            return $pdo;
        } catch (\Throwable $e) {
            self::$pdo     = null;
            self::$pdoPath = null;
            return null;
        }
    }

    private static function ensureSchema(\PDO $pdo): void {
        $pdo->exec('CREATE TABLE IF NOT EXISTS waf_drain_receipts (batch_id TEXT PRIMARY KEY)');

        $pdo->exec(
            'CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                status TEXT NOT NULL DEFAULT "pending",
                generation_token TEXT DEFAULT NULL,
                operation_id TEXT UNIQUE DEFAULT NULL,
                report_summary TEXT DEFAULT NULL,
                scan_target TEXT NOT NULL DEFAULT "plugins_themes",
                trigger_type TEXT NOT NULL DEFAULT "manual",
                scanned_files INTEGER NOT NULL DEFAULT 0,
                total_files INTEGER NOT NULL DEFAULT 0,
                issues_found INTEGER NOT NULL DEFAULT 0,
                risk_score INTEGER NOT NULL DEFAULT 0,
                duration INTEGER NOT NULL DEFAULT 0,
                duration_ms INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                created_at_gmt TEXT DEFAULT NULL,
                started_at TEXT DEFAULT NULL,
                completed_at TEXT DEFAULT NULL
            );
            CREATE INDEX IF NOT EXISTS status_created ON scans (status, created_at);
            CREATE INDEX IF NOT EXISTS trigger_id ON scans (trigger_type, id);

            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                engine TEXT NOT NULL DEFAULT "filesystem",
                type TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT "medium",
                confidence INTEGER NOT NULL DEFAULT 100,
                file_path TEXT NOT NULL,
                line_number INTEGER DEFAULT NULL,
                code_snippet TEXT DEFAULT NULL,
                evidence TEXT DEFAULT NULL,
                description TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT "open",
                created_at TEXT NOT NULL,
                created_at_gmt TEXT DEFAULT NULL
            );
            CREATE INDEX IF NOT EXISTS scan_status ON findings (scan_id, status);
            CREATE INDEX IF NOT EXISTS scan_severity ON findings (scan_id, severity);
            CREATE INDEX IF NOT EXISTS findings_status ON findings (status);
            CREATE INDEX IF NOT EXISTS findings_path ON findings (file_path);

            CREATE TABLE IF NOT EXISTS quarantine (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER DEFAULT NULL,
                issue_id INTEGER DEFAULT NULL,
                original_path TEXT NOT NULL,
                quarantine_filename TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                file_size INTEGER NOT NULL DEFAULT 0,
                file_perms TEXT DEFAULT NULL,
                status TEXT NOT NULL DEFAULT "quarantined",
                quarantined_at TEXT NOT NULL,
                quarantined_at_gmt TEXT DEFAULT NULL,
                restored_at TEXT DEFAULT NULL,
                restored_at_gmt TEXT DEFAULT NULL
            );
            CREATE INDEX IF NOT EXISTS sha256 ON quarantine (sha256);
            CREATE INDEX IF NOT EXISTS status_quarantined ON quarantine (status, quarantined_at);
            CREATE INDEX IF NOT EXISTS quarantine_path ON quarantine (original_path);

            CREATE TABLE IF NOT EXISTS waf_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id TEXT DEFAULT NULL,
                ip_address TEXT NOT NULL,
                request_uri TEXT NOT NULL,
                request_method TEXT NOT NULL DEFAULT "GET",
                http_status_code INTEGER NOT NULL DEFAULT 403,
                http_referer TEXT DEFAULT NULL,
                rule_id TEXT DEFAULT NULL,
                rule_category TEXT NOT NULL,
                rule_description TEXT NOT NULL,
                payload_sample TEXT DEFAULT NULL,
                user_agent TEXT DEFAULT NULL,
                action_taken TEXT NOT NULL DEFAULT "blocked",
                created_at TEXT NOT NULL,
                created_at_gmt TEXT DEFAULT NULL
            );
            CREATE INDEX IF NOT EXISTS waf_incident ON waf_events (incident_id);
            CREATE INDEX IF NOT EXISTS waf_ip ON waf_events (ip_address);
            CREATE INDEX IF NOT EXISTS action_created ON waf_events (action_taken, created_at);

            CREATE TABLE IF NOT EXISTS auth_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                session_token TEXT NOT NULL DEFAULT "",
                login_time TEXT NOT NULL,
                login_time_gmt TEXT DEFAULT NULL,
                logout_time TEXT DEFAULT NULL,
                logout_time_gmt TEXT DEFAULT NULL,
                last_seen TEXT DEFAULT NULL,
                last_seen_gmt TEXT DEFAULT NULL,
                encrypted_data TEXT NOT NULL,
                created_at TEXT NOT NULL,
                created_at_gmt TEXT DEFAULT NULL
            );
            CREATE INDEX IF NOT EXISTS user_login_time ON auth_events (user_id, login_time);
            CREATE INDEX IF NOT EXISTS auth_user_token ON auth_events (user_id, session_token);'
        );
    }

    private static function pruneExcessScansSqlite(\PDO $pdo): void {
        $stmt = $pdo->query(
            "SELECT id FROM scans WHERE status != 'running' ORDER BY id DESC LIMIT -1 OFFSET " . self::MAX_SCAN_HISTORY_ROWS
        );
        $oldIds = $stmt ? ($stmt->fetchAll(\PDO::FETCH_COLUMN) ?: []) : [];
        if (empty($oldIds)) {
            return;
        }
        $clean = array_values(array_filter(array_map('intval', $oldIds), static fn(int $v): bool => $v > 0));
        if (empty($clean)) {
            return;
        }
        $ph = implode(',', array_fill(0, count($clean), '?'));
        $pdo->prepare("DELETE FROM findings WHERE scan_id IN ({$ph})")->execute($clean);
        $pdo->prepare("DELETE FROM scans WHERE id IN ({$ph})")->execute($clean);
    }

    private static function pruneExcessScansNdjson(): void {
        $evicted = (array) NdjsonFallbackStore::mutate('scans', static function (array &$rows): array {
            $running    = [];
            $nonRunning = [];
            foreach ($rows as $r) {
                if ((string) ($r['status'] ?? '') === 'running') {
                    $running[] = $r;
                } else {
                    $nonRunning[] = $r;
                }
            }
            if (count($nonRunning) <= self::MAX_SCAN_HISTORY_ROWS) {
                return [];
            }
            usort($nonRunning, static fn(array $a, array $b): int => ((int) ($b['id'] ?? 0)) <=> ((int) ($a['id'] ?? 0)));
            $kept = array_slice($nonRunning, 0, self::MAX_SCAN_HISTORY_ROWS);
            $drop = array_slice($nonRunning, self::MAX_SCAN_HISTORY_ROWS);
            $rows = array_merge($running, $kept);
            return array_map(static fn(array $d): int => (int) ($d['id'] ?? 0), $drop);
        });

        if (!empty($evicted)) {
            NdjsonFallbackStore::mutate('findings', static function (array &$rows) use ($evicted): void {
                $rows = array_values(array_filter($rows, static fn(array $r): bool => !in_array((int) ($r['scan_id'] ?? 0), $evicted, true)));
            });
        }
    }

    private static function pruneAuthEventsSqlite(\PDO $pdo, int $userId): void {
        if ($userId > 0) {
            $stmt = $pdo->prepare('SELECT id FROM auth_events WHERE user_id = :uid ORDER BY id DESC LIMIT 1 OFFSET ' . self::MAX_AUTH_PER_USER);
            $stmt->execute(['uid' => $userId]);
            $cutoff = $stmt->fetchColumn();
            if ($cutoff !== false) {
                $del = $pdo->prepare('DELETE FROM auth_events WHERE user_id = :uid AND id <= :cid');
                $del->execute(['uid' => $userId, 'cid' => (int) $cutoff]);
            }
        }
        $pdo->exec(
            'DELETE FROM auth_events WHERE id <= (
                SELECT id FROM auth_events ORDER BY id DESC LIMIT 1 OFFSET ' . self::MAX_AUTH_EVENT_ROWS . '
            )'
        );
    }

    private static function pruneAuthEventsNdjson(int $userId): void {
        if ($userId <= 0) {
            return;
        }
        NdjsonFallbackStore::mutate('auth_events', static function (array &$rows) use ($userId): void {
            $userRows  = [];
            $otherRows = [];
            foreach ($rows as $r) {
                if ((int) ($r['user_id'] ?? 0) === $userId) {
                    $userRows[] = $r;
                } else {
                    $otherRows[] = $r;
                }
            }
            if (count($userRows) > self::MAX_AUTH_PER_USER) {
                usort($userRows, static fn(array $a, array $b): int => ((int) ($b['id'] ?? 0)) <=> ((int) ($a['id'] ?? 0)));
                $userRows = array_slice($userRows, 0, self::MAX_AUTH_PER_USER);
                $rows     = array_merge($otherRows, $userRows);
            }
        });
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private static function normalizeFindingRow(array $row): array {
        $now    = function_exists('current_time') ? (string) current_time('mysql') : gmdate('Y-m-d H:i:s');
        $nowGmt = gmdate('Y-m-d H:i:s');
        return [
            'scan_id'        => (int) ($row['scan_id'] ?? 0),
            'engine'         => (string) ($row['engine'] ?? 'filesystem'),
            'type'           => (string) ($row['type'] ?? 'anomaly'),
            'severity'       => (string) ($row['severity'] ?? 'medium'),
            'confidence'     => (int) ($row['confidence'] ?? 80),
            'file_path'      => (string) ($row['file_path'] ?? ''),
            'line_number'    => isset($row['line_number']) ? (int) $row['line_number'] : null,
            'code_snippet'   => isset($row['code_snippet']) ? (string) $row['code_snippet'] : null,
            'evidence'       => isset($row['evidence']) ? (string) $row['evidence'] : null,
            'description'    => (string) ($row['description'] ?? ''),
            'status'         => (string) ($row['status'] ?? 'open'),
            'created_at'     => (string) ($row['created_at'] ?? $now),
            'created_at_gmt' => (string) ($row['created_at_gmt'] ?? $nowGmt),
        ];
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private static function normalizeWafEventRow(array $row): array {
        $now    = function_exists('current_time') ? (string) current_time('mysql') : gmdate('Y-m-d H:i:s');
        $nowGmt = gmdate('Y-m-d H:i:s');
        return [
            'incident_id'      => isset($row['incident_id']) ? (string) $row['incident_id'] : null,
            'ip_address'       => (string) ($row['ip_address'] ?? '0.0.0.0'),
            'request_uri'      => (string) ($row['request_uri'] ?? '/'),
            'request_method'   => strtoupper((string) ($row['request_method'] ?? 'GET')),
            'http_status_code' => (int) ($row['http_status_code'] ?? 403),
            'http_referer'     => isset($row['http_referer']) ? (string) $row['http_referer'] : null,
            'rule_id'          => isset($row['rule_id']) ? (string) $row['rule_id'] : null,
            'rule_category'    => (string) ($row['rule_category'] ?? 'general_defense'),
            'rule_description' => (string) ($row['rule_description'] ?? ''),
            'payload_sample'   => isset($row['payload_sample']) ? (string) $row['payload_sample'] : null,
            'user_agent'       => isset($row['user_agent']) ? (string) $row['user_agent'] : null,
            'action_taken'     => (string) ($row['action_taken'] ?? 'blocked'),
            'created_at'       => (string) ($row['created_at'] ?? $now),
            'created_at_gmt'   => (string) ($row['created_at_gmt'] ?? $nowGmt),
        ];
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private static function castScanRow(array $row): array {
        $row['id']            = (int) ($row['id'] ?? 0);
        $row['scanned_files'] = (int) ($row['scanned_files'] ?? 0);
        $row['total_files']   = (int) ($row['total_files'] ?? 0);
        $row['issues_found']  = (int) ($row['issues_found'] ?? 0);
        $row['risk_score']    = (int) ($row['risk_score'] ?? 0);
        $row['duration']      = (int) ($row['duration'] ?? 0);
        $row['duration_ms']   = (int) ($row['duration_ms'] ?? 0);
        return $row;
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private static function castFindingRow(array $row): array {
        $row['id']          = (int) ($row['id'] ?? 0);
        $row['scan_id']     = (int) ($row['scan_id'] ?? 0);
        $row['confidence']  = (int) ($row['confidence'] ?? 0);
        $row['line_number'] = isset($row['line_number']) ? (int) $row['line_number'] : null;
        return $row;
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private static function castQuarantineRow(array $row): array {
        $row['id']        = (int) ($row['id'] ?? 0);
        $row['scan_id']   = isset($row['scan_id']) ? (int) $row['scan_id'] : null;
        $row['issue_id']  = isset($row['issue_id']) ? (int) $row['issue_id'] : null;
        $row['file_size'] = (int) ($row['file_size'] ?? 0);
        return $row;
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private static function castWafRow(array $row): array {
        $row['id']               = (int) ($row['id'] ?? 0);
        $row['http_status_code'] = (int) ($row['http_status_code'] ?? 403);
        return $row;
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private static function castAuthRow(array $row): array {
        $row['id']      = (int) ($row['id'] ?? 0);
        $row['user_id'] = (int) ($row['user_id'] ?? 0);
        return $row;
    }

    /**
     * @param array<string, mixed> $fields
     * @return array<string, mixed>
     */
    private static function filterScanColumns(array $fields): array {
        $valid = ['status', 'generation_token', 'report_summary', 'scan_target', 'trigger_type', 'scanned_files', 'total_files', 'issues_found', 'risk_score', 'duration', 'duration_ms', 'created_at', 'created_at_gmt', 'started_at', 'completed_at'];
        return array_intersect_key($fields, array_flip($valid));
    }

    /**
     * @param array<string, mixed> $fields
     * @return array<string, mixed>
     */
    private static function filterFindingColumns(array $fields): array {
        $valid = ['scan_id', 'engine', 'type', 'severity', 'confidence', 'file_path', 'line_number', 'code_snippet', 'evidence', 'description', 'status', 'created_at', 'created_at_gmt'];
        return array_intersect_key($fields, array_flip($valid));
    }

    /**
     * @param array<string, mixed> $fields
     * @return array<string, mixed>
     */
    private static function filterQuarantineColumns(array $fields): array {
        $valid = ['scan_id', 'issue_id', 'original_path', 'quarantine_filename', 'sha256', 'file_size', 'file_perms', 'status', 'quarantined_at', 'quarantined_at_gmt', 'restored_at', 'restored_at_gmt'];
        return array_intersect_key($fields, array_flip($valid));
    }

    /**
     * @param array<string, mixed> $fields
     * @return array<string, mixed>
     */
    private static function filterAuthColumns(array $fields): array {
        $valid = ['user_id', 'session_token', 'login_time', 'login_time_gmt', 'logout_time', 'logout_time_gmt', 'last_seen', 'last_seen_gmt', 'encrypted_data', 'created_at', 'created_at_gmt'];
        return array_intersect_key($fields, array_flip($valid));
    }

    /**
     * @param array<string, mixed> $row
     * @param array<string, mixed> $criteria
     */
    private static function matchesFindingCriteria(array $row, array $criteria): bool {
        if (isset($criteria['id']) && (int) ($row['id'] ?? 0) !== (int) $criteria['id']) {
            return false;
        }
        if (!empty($criteria['ids']) && is_array($criteria['ids']) && !in_array((int) ($row['id'] ?? 0), array_map('intval', $criteria['ids']), true)) {
            return false;
        }
        if (isset($criteria['scan_id']) && (int) ($row['scan_id'] ?? 0) !== (int) $criteria['scan_id']) {
            return false;
        }
        if (isset($criteria['type']) && (string) ($row['type'] ?? '') !== (string) $criteria['type']) {
            return false;
        }
        if (isset($criteria['status']) && (string) ($row['status'] ?? '') !== (string) $criteria['status']) {
            return false;
        }
        if (isset($criteria['status_not']) && (string) ($row['status'] ?? '') === (string) $criteria['status_not']) {
            return false;
        }
        if (isset($criteria['file_path']) && (string) ($row['file_path'] ?? '') !== (string) $criteria['file_path']) {
            return false;
        }
        if (!empty($criteria['file_paths']) && is_array($criteria['file_paths']) && !in_array((string) ($row['file_path'] ?? ''), array_map('strval', $criteria['file_paths']), true)) {
            return false;
        }
        if (!empty($criteria['path_likes']) && is_array($criteria['path_likes'])) {
            $hit = false;
            foreach ($criteria['path_likes'] as $pat) {
                if (self::sqlLikeMatch((string) ($row['file_path'] ?? ''), (string) $pat)) {
                    $hit = true;
                    break;
                }
            }
            if (!$hit) {
                return false;
            }
        }
        return true;
    }

    private static function sqlLikeMatch(string $subject, string $pattern): bool {
        $escaped = preg_quote($pattern, '/');
        $regex   = '/^' . str_replace(['%', '_'], ['.*', '.'], $escaped) . '$/is';
        return preg_match($regex, $subject) === 1;
    }

    private static function severityRank(string $severity): int {
        return match (strtolower($severity)) {
            'critical' => 1,
            'high'     => 2,
            'medium'   => 3,
            'low'      => 4,
            'info'     => 5,
            default    => 6,
        };
    }
}

// phpcs:enable
