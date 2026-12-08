<?php
declare(strict_types=1);
namespace WebCareProScanner\Findings;

use WebCareProScanner\Vault\SqliteVault;

if (!defined('ABSPATH')) {
    exit;
}

class FindingsRepository {

    /**
     * Bulk-insert file audit records into the Zero-MySQL Scan Vault JSON manifest.
     *
     * @param int   $scan_id
     * @param array $rows Array of items: ['file_path' => string, 'file_size' => int, 'status' => 'clean'|'threat']
     */
    public function bulk_insert_files(int $scan_id, array $rows): void {
        if (empty($rows)) {
            return;
        }

        if (class_exists('\\WebCareProScanner\\Scan\\ScanVaultManager')) {
            \WebCareProScanner\Scan\ScanVaultManager::append_batch($scan_id, $rows);
        }
    }

    /**
     * Bulk-insert threat findings into Zero-MySQL SqliteVault findings storage.
     *
     * @param int   $scan_id
     * @param array $rows Array of finding arrays or objects
     */
    public function bulk_insert_issues(int $scan_id, array $rows): void {
        if (empty($rows)) {
            return;
        }

        $now              = function_exists('current_time') ? (string) current_time('mysql') : gmdate('Y-m-d H:i:s');
        $now_gmt          = gmdate('Y-m-d H:i:s');
        $batch_hash_cache = [];
        $prepared         = [];

        foreach ($rows as $row) {
            if (is_object($row) && method_exists($row, 'to_array')) {
                $row = $row->to_array();
            }
            if (!is_array($row)) {
                continue;
            }

            $status = (string) ($row['status'] ?? '');
            if ($status === '' || $status === 'open') {
                if (class_exists('\\WebCareProScanner\\Findings\\WhitelistManager')) {
                    $matched_rule = \WebCareProScanner\Findings\WhitelistManager::match_finding($row, $batch_hash_cache);
                    $status       = ($matched_rule !== null) ? 'ignored' : 'open';
                } else {
                    $status = 'open';
                }
            }

            $prepared[] = [
                'scan_id'        => $scan_id,
                'engine'         => (string) ($row['engine'] ?? 'filesystem'),
                'type'           => (string) ($row['type'] ?? 'anomaly'),
                'severity'       => (string) ($row['severity'] ?? 'medium'),
                'confidence'     => (int) ($row['confidence'] ?? 80),
                'file_path'      => (string) ($row['file_path'] ?? ''),
                'line_number'    => isset($row['line_number']) && $row['line_number'] !== null ? (int) $row['line_number'] : null,
                'code_snippet'   => isset($row['code_snippet']) && $row['code_snippet'] !== null ? (string) $row['code_snippet'] : null,
                'evidence'       => isset($row['evidence']) && $row['evidence'] !== null ? (string) $row['evidence'] : null,
                'description'    => (string) ($row['description'] ?? ''),
                'status'         => $status,
                'created_at'     => $now,
                'created_at_gmt' => $now_gmt,
            ];
        }

        if (!empty($prepared)) {
            SqliteVault::bulkInsertFindings($scan_id, $prepared);
        }
    }

    /**
     * Convenience method to persist both files and issues for a finished batch.
     */
    public function persist_batch(int $scan_id, array $file_rows, array $issue_rows): void {
        $this->bulk_insert_files($scan_id, $file_rows);
        $this->bulk_insert_issues($scan_id, $issue_rows);
    }
}
