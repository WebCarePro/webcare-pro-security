<?php
declare(strict_types=1);

namespace WebCareProScanner\Reports;

use WebCareProScanner\Scan\ScanOutcome;
use WebCareProScanner\Scan\ScanReportPage;
use WebCareProScanner\Scan\ScanVaultManager;
use WebCareProScanner\Vault\SqliteVault;

if (!defined('ABSPATH')) {
    exit;
}

/** One saved run, with exact counts and a bounded sample. No raw evidence leaves the report reader. */
final class IncidentReportEngine {
    /** @return array<string,mixed>|\WP_Error */
    public static function generate_report(?int $scan_id = null, string $snapshot = ''): array|\WP_Error {
        if (is_multisite() || !current_user_can('manage_options')) {
            return new \WP_Error('report_denied', __('You cannot export this scan.', 'webcare-pro-security'), ['status' => 403]);
        }
        try {
            $raw = $scan_id === null ? (SqliteVault::listScans(1, null, true)[0] ?? null) : SqliteVault::getScan($scan_id);
            if (!$raw || (int) $raw['id'] < 1) {
                return new \WP_Error('report_missing', __('Choose a saved scan first.', 'webcare-pro-security'), ['status' => 404]);
            }
            $id = (int) $raw['id'];
            $page = (new ScanReportPage(0, 50))->read($id);
            $manifest = ScanVaultManager::get_manifest_summary($id, false);
            if (($snapshot !== '' && !hash_equals($page['snapshot'], $snapshot)) || SqliteVault::getScan($id) !== $raw) {
                return new \WP_Error('report_changed', __('This scan changed. Refresh the report and try again.', 'webcare-pro-security'), ['status' => 409]);
            }
        } catch (\RuntimeException $error) {
            return new \WP_Error('report_unavailable', __('The saved report could not be read. Please try again.', 'webcare-pro-security'), ['status' => 503]);
        }

        $scan = ScanOutcome::forDisplay($raw);
        $total = $page['total_issues'];
        $status = $scan['status'] ?? '';
        $scope = $scan['scan_target'] ?? '';
        $state = match ($status) {
            'aborted', 'failed', 'interrupted', 'cancelled' => 'stopped',
            'pending', 'running', 'queued' => 'running',
            default => 'unknown',
        };
        if ($status === 'completed' && !empty($scan['completed_at']) && !empty($manifest['coverage'])
            && ($scan['diagnostics']['engine_status'] ?? 'unknown') !== 'unknown'
            && $scan['total_issues'] === $total && ($scan['issues_found'] ?? null) === $page['status_counts']['open']
            && !$page['status_counts']['other'] && in_array($scope, ScanOutcome::SCOPES, true)) {
            $state = ScanOutcome::complete($raw, $manifest) ? ($total > 0 ? 'review' : 'clear') : 'partial';
        }
        $sample = [];
        foreach ($page['issues'] as $row) {
            $type = $row['type'] ?? null;
            $sample[] = [
                'id' => (int) $row['id'],
                'type' => is_string($type) && preg_match('/^[a-z][a-z0-9_-]{0,63}$/D', $type) ? $type : 'other',
                'severity' => isset($page['severity_counts'][$row['severity'] ?? '']) ? $row['severity'] : 'other',
                'status' => isset($page['status_counts'][$row['status'] ?? '']) ? $row['status'] : 'other',
            ];
        }

        $checked = $scan['diagnostics']['engines_completed'] ?? null;
        return [
            'success' => true,
            'scan_id' => $id,
            'scope' => in_array($scope, ScanOutcome::SCOPES, true) ? $scope : 'unknown',
            'outcome' => $state,
            'processed' => isset($scan['scanned_files']) ? (int) $scan['scanned_files'] : null,
            'queued' => isset($scan['total_files']) ? (int) $scan['total_files'] : null,
            'engines_completed' => is_int($checked) && $checked >= 0 ? $checked : null,
            'total' => $total,
            'severity_counts' => $page['severity_counts'],
            'status_counts' => $page['status_counts'],
            'included' => count($sample),
            'sample' => $sample,
        ];
    }

    /** @param array<string,mixed> $report */
    public static function render_html(array $report): string {
        $title = __('WebCare Pro scan summary', 'webcare-pro-security');
        $message = match ($report['outcome']) {
            'stopped' => __('Scan stopped. Start another scan to finish checking this scope.', 'webcare-pro-security'),
            'running' => __('Scan in progress. Return to Scanner for the final result.', 'webcare-pro-security'),
            'partial' => __('Some checks were incomplete. Review coverage in Scanner and repeat the affected checks.', 'webcare-pro-security'),
            'review' => __('Check the saved findings in Scanner before taking action.', 'webcare-pro-security'),
            'clear' => __('No findings in this checked scope. Areas outside this scan remain unassessed.', 'webcare-pro-security'),
            default => __('Coverage unknown. Check the saved run in Scanner before relying on these results.', 'webcare-pro-security'),
        };
        $html = '<!doctype html><html lang="' . esc_attr(get_bloginfo('language')) . '" dir="auto"><head>'
            . '<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>'
            . esc_html($title) . '</title><style>body{font:1rem/1.5 system-ui,sans-serif;margin:2em auto;padding:0 1em;max-width:46em}'
            . 'table{width:100%;border-collapse:collapse}th,td{padding:.4em;text-align:start;border-bottom:1px solid;overflow-wrap:anywhere}'
            . 'tr{break-inside:avoid}dt{font-weight:bold}dd{margin:0 0 .5em}</style></head><body><main><h1>'
            . esc_html($title) . ' #' . (int) $report['scan_id'] . '</h1><p>' . esc_html($message) . '</p><dl>';
        foreach ([
            [__('Scope', 'webcare-pro-security'), $report['scope']],
            [__('Files processed', 'webcare-pro-security'), $report['processed']],
            [__('Files queued', 'webcare-pro-security'), $report['queued']],
            [__('Checks completed', 'webcare-pro-security'), $report['engines_completed']],
            [__('All findings', 'webcare-pro-security'), $report['total']],
            [__('Open findings', 'webcare-pro-security'), $report['status_counts']['open']],
        ] as [$label, $value]) {
            $html .= '<dt>' . esc_html($label) . '</dt><dd>' . esc_html((string) ($value ?? __('Unknown', 'webcare-pro-security'))) . '</dd>';
        }
        $html .= '</dl>';
        foreach ([
            [__('Severity across the whole scan', 'webcare-pro-security'), $report['severity_counts']],
            [__('Status across the whole scan', 'webcare-pro-security'), $report['status_counts']],
        ] as [$label, $counts]) {
            $html .= '<h2>' . esc_html($label) . '</h2><ul>';
            foreach ($counts as $key => $count) {
                $html .= '<li>' . esc_html((string) $key) . ' · ' . (int) $count . '</li>';
            }
            $html .= '</ul>';
        }
        if ($report['included']) {
            $html .= '<table><caption>' . esc_html__('Finding sample', 'webcare-pro-security') . ' (' . (int) $report['included']
                . ' / ' . (int) $report['total'] . ')</caption><thead><tr>';
            foreach ([__('ID', 'webcare-pro-security'), __('Type', 'webcare-pro-security'), __('Severity', 'webcare-pro-security'), __('Status', 'webcare-pro-security')] as $heading) {
                $html .= '<th scope="col">' . esc_html($heading) . '</th>';
            }
            $html .= '</tr></thead><tbody>';
            foreach ($report['sample'] as $row) {
                $html .= '<tr><th scope="row">' . (int) $row['id'] . '</th><td>' . esc_html($row['type']) . '</td><td>'
                    . esc_html($row['severity']) . '</td><td>' . esc_html($row['status']) . '</td></tr>';
            }
            $html .= '</tbody></table>';
        }
        return $html . '<p>' . esc_html__('Keep this report private. Paths, site details and evidence are excluded.', 'webcare-pro-security') . '</p></main></body></html>';
    }
}
