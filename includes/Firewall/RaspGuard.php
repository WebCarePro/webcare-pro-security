<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall;

use WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * RaspGuard
 *
 * Clean-slate Firewall domain mode-aware SQL/option/role RASP facade.
 * Honors global waf_mode (`disabled`, `learning`, `enabled`), protects
 * editorial/shop workflows on canonical Core option paths, and records
 * telemetry directly to Vault\GuardedRingBuffer.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class RaspGuard {

    public static function resolveMode(): string {
        return RuntimeSqlRaspEngine::resolve_effective_rasp_mode();
    }

    public static function inspectQuery(string $query): string {
        return RuntimeSqlRaspEngine::inspect_guest_sql_query($query);
    }

    public static function detectSqlAnomaly(string $sql): ?string {
        return RuntimeSqlRaspEngine::detect_sql_anomaly($sql);
    }

    /**
     * @template T
     * @param callable(): T $callback
     * @return T
     */
    public static function runInternalQuery(callable $callback): mixed {
        return RuntimeSqlRaspEngine::run_internal_query($callback);
    }

    /**
     * @return list<array<string, mixed>>
     */
    public static function getRecordedEvents(): array {
        return RuntimeSqlRaspEngine::get_recorded_events();
    }
}
