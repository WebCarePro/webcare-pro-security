<?php
declare(strict_types=1);

namespace WebCareProScanner\Scan;

if (!defined('ABSPATH')) {
    exit;
}

/** Keep historical measurements separate from the environment handling a later read. */
final class ScanOutcome {
    public const array SCOPES = [
        'plugins_themes', 'full', 'custom', 'filesystem_only', 'unknown_files', 'spam_content',
        'user_security', 'outdated_software', 'suspicious_uploads', 'crontab_audit', 'core_integrity',
        'rogue_admin', 'hook_sentinel', 'modified_files',
    ];

    private const array METRICS = [
        'duration_formatted', 'files_per_second', 'engines_active', 'engines_completed',
        'engines_degraded', 'engine_status', 'is_complete', 'peak_memory_fmt', 'php_version', 'php_sapi',
    ];

    /** Short execution summary only. Findings and coverage are verified in the report. */
    public static function latestLabel(): string {
        try {
            $row = \WebCareProScanner\Vault\SqliteVault::getLatestScan(requireReadable: true);
        } catch (\RuntimeException) {
            return __('Scan history unavailable', 'webcare-pro-security');
        }
        if (!$row) {
            return __('No saved scan', 'webcare-pro-security');
        }
        $state = match ($row['status'] ?? null) {
            'aborted', 'cancelled', 'interrupted', 'failed' => __('Stopped', 'webcare-pro-security'),
            'pending', 'queued' => __('Queued', 'webcare-pro-security'),
            'running' => __('In progress', 'webcare-pro-security'),
            'completed' => __('Review coverage', 'webcare-pro-security'),
            default => __('Status unknown', 'webcare-pro-security'),
        };
        $scope = match ($row['scan_target'] ?? null) {
            'plugins_themes' => __('Plugins and themes', 'webcare-pro-security'),
            'full' => __('Full scan', 'webcare-pro-security'),
            'custom' => __('Custom selection', 'webcare-pro-security'),
            'filesystem_only' => __('Files', 'webcare-pro-security'),
            'unknown_files' => __('Unknown files', 'webcare-pro-security'),
            'spam_content' => __('Spam content', 'webcare-pro-security'),
            'user_security' => __('Accounts', 'webcare-pro-security'),
            'outdated_software' => __('Software updates', 'webcare-pro-security'),
            'suspicious_uploads' => __('Uploads', 'webcare-pro-security'),
            'crontab_audit' => __('Scheduled tasks', 'webcare-pro-security'),
            'core_integrity' => __('WordPress core', 'webcare-pro-security'),
            'rogue_admin' => __('Administrators', 'webcare-pro-security'),
            'hook_sentinel' => __('WordPress hooks', 'webcare-pro-security'),
            'modified_files' => __('Changed files', 'webcare-pro-security'),
            default => __('Unknown scope', 'webcare-pro-security'),
        };
        /* translators: 1: recorded scan scope, 2: saved execution state. */
        return sprintf(__('%1$s · %2$s', 'webcare-pro-security'), $scope, $state);
    }

    /** @param array<string,mixed> $diagnostics */
    public static function capture(int $scanId, array $diagnostics, int $records): string {
        $manifest = ScanVaultManager::get_manifest_summary($scanId, false);
        return (string) wp_json_encode([
            'id' => $scanId,
            'coverage' => $manifest['coverage'] ?? null,
            'total_issues' => $records,
            'diagnostics' => array_intersect_key($diagnostics, array_flip(self::METRICS)),
        ]);
    }

    /**
     * @param array<string,mixed> $row
     * @return array<string,mixed>
     */
    public static function forDisplay(array $row): array {
        $json = $row['report_summary'] ?? null;
        unset($row['generation_token'], $row['report_summary']);
        $summary = is_string($json) && strlen($json) <= 4096 ? json_decode($json, true, 5) : null;
        $valid = is_array($summary) && ($row['status'] ?? '') === 'completed'
            && ($summary['id'] ?? null) === (int) ($row['id'] ?? 0);
        $row['diagnostics'] = $valid && is_array($summary['diagnostics'] ?? null)
            ? array_intersect_key($summary['diagnostics'], array_flip(self::METRICS)) : null;
        $row['coverage'] = $valid && is_array($summary['coverage'] ?? null) ? $summary['coverage'] : null;
        $row['total_issues'] = $valid && is_int($summary['total_issues'] ?? null) ? $summary['total_issues'] : null;
        return $row;
    }

    /**
     * @param array<string,mixed> $row
     * @param array<string,mixed>|null $manifest
     */
    public static function complete(array $row, ?array $manifest): bool {
        $total = (int) ($row['total_files'] ?? 0);
        $diag = self::forDisplay($row)['diagnostics'];
        return ($row['status'] ?? '') === 'completed' && !empty($row['completed_at'])
            && $total > 0 && ($row['scanned_files'] ?? null) === $total
            && ($manifest['is_finalized'] ?? false) === true && ($manifest['files_count'] ?? null) === $total
            && ($manifest['coverage']['scan_id'] ?? null) === ($row['id'] ?? null)
            && ($manifest['coverage']['complete_files'] ?? null) === $total
            && ($manifest['coverage']['incomplete_engines'] ?? null) === 0
            && ($diag['engine_status'] ?? '') === 'complete' && ($diag['is_complete'] ?? false) === true
            && ($diag['engines_completed'] ?? 0) > 0;
    }
}
