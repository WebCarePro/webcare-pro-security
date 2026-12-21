<?php
declare(strict_types=1);

namespace WebCareProScanner\Forensics;

use WebCareProScanner\Scan\ScanOutcome;
use WebCareProScanner\Scan\ScanReportPage;
use WebCareProScanner\Vault\SqliteVault;

if (!defined('ABSPATH')) {
    exit;
}

/** Group saved observations without inferring a compromise, ordering an action or disclosing raw evidence. */
final class AttackChainEngine {
    public const int LIMIT = 25;

    public function audit_attack_chains(?int $scan_id = null, int $offset = 0, string $snapshot = ''): array {
        $source = $scan_id === null ? (SqliteVault::listScans(1, null, true)[0] ?? null) : SqliteVault::getScan($scan_id);
        if ($source === null && $scan_id === null) {
            return ['success' => true, 'has_scan' => false];
        }
        if (!$source || ($scan_id !== null && (int) $source['id'] !== $scan_id)) {
            throw new \RuntimeException('scan_unavailable');
        }
        $scan = ScanOutcome::forDisplay($source);
        $id = (int) $scan['id'];
        $page = (new ScanReportPage($offset, self::LIMIT, 'open'))->read($id);
        if (($snapshot !== '' && !hash_equals($page['snapshot'], $snapshot)) || ($offset && empty($page['issues']))) {
            throw new \RuntimeException('report_changed');
        }
        $groups = [];
        $resources = [];
        $index = [];
        foreach ($page['issues'] as $issue) {
            $stage = self::stage($issue);
            $key = (string) ($issue['file_path'] ?? '');
            $record = (int) ($issue['id'] ?? 0);
            if ($record <= 0 || (int) ($issue['scan_id'] ?? 0) !== $id) {
                throw new \RuntimeException('finding_unavailable');
            }
            $type = (string) ($issue['type'] ?? '');
            $groups[$stage][] = [
                'id' => $record,
                'type' => preg_match('/^[a-z0-9_-]{1,96}$/Di', $type) ? $type : '',
                'severity' => in_array($issue['severity'] ?? '', ['critical','high','medium','low','info'], true) ? $issue['severity'] : 'unknown',
            ];
            if ($key !== '' && strlen($key) <= 4096 && !in_array($key, ['unknown', 'system', 'site'], true)) {
                $resources[$key][$stage][] = $record;
            }
        }

        // Require an identical resource and at least two kinds of signal in the same bounded window.
        foreach ($resources as $stages) {
            if (count($stages) >= 2) {
                $index[] = ['ids' => array_merge(...array_values($stages)), 'stages' => array_keys($stages)];
            }
        }
        return [
            'success' => true, 'has_scan' => true, 'scan_id' => $id, 'status' => $scan['status'],
            'offset' => $offset, 'limit' => self::LIMIT, 'returned' => $page['returned'], 'total' => $page['matching_issues'],
            'snapshot' => $page['snapshot'], 'groups' => $groups, 'chains' => $index,
        ];
    }

    private static function stage(array $row): string {
        $signal = strtolower(($row['engine'] ?? '') . ' ' . ($row['type'] ?? ''));
        return match (true) {
            (bool) preg_match('/vulnerable|outdated|cve|wordpress-updates/', $signal) => 'exposure',
            (bool) preg_match('/wordpress-users|user_|admin_|capabilit|privilege/', $signal) => 'account',
            (bool) preg_match('/cron|autoload|drop.?in|persistent|persistence|mu_plugin|hook_sentinel/', $signal) => 'persistence',
            (bool) preg_match('/beacon|exfiltrat|domain|network|reputation|outbound|c2_/', $signal) => 'network',
            (bool) preg_match('/uploads|malware|webshell|backdoor|obfuscat|integrity|modified|file_/', $signal) => 'files',
            default => 'other',
        };
    }
}
