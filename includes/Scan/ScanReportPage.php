<?php
declare(strict_types=1);

namespace WebCareProScanner\Scan;

use WebCareProScanner\Core\MemoryGuard;
use WebCareProScanner\Findings\RiskScorer;
use WebCareProScanner\Vault\SqliteVault;

if (!defined('ABSPATH')) {
    exit;
}

/** One ordered stream supplies whole-run measurements and a bounded window of stored findings. */
final readonly class ScanReportPage {
    public function __construct(
        private int $offset,
        private int $limit,
        private string $status = 'all',
        private string $severity = 'all',
        private string $category = 'all',
        private string $search = '',
    ) {
        if ($offset < 0 || $limit < 1 || $limit > 200 || strlen($search) > 256
            || !in_array($status, ['all', 'open', 'ignored', 'repaired', 'quarantined'], true)
            || !in_array($severity, ['all', 'critical', 'high', 'medium', 'low', 'info'], true)
            || !in_array($category, ['all', 'critical', 'fim', 'cve', 'spam', 'users'], true)) {
            throw new \InvalidArgumentException('Invalid report filter.');
        }
    }

    /** @return array<string,mixed> */
    public function read(int $scanId): array {
        $page = [];
        $matches = 0;
        $severities = array_fill_keys(['critical', 'high', 'medium', 'low', 'info'], 0);
        $statuses = array_fill_keys(['open', 'ignored', 'repaired', 'quarantined', 'other'], 0);
        $categories = array_fill_keys(['all', 'critical', 'fim', 'cve', 'spam', 'users'], 0);
        $digest = hash_init('sha256');
        hash_update($digest, (string) $scanId . "\n");
        $all = function () use ($scanId, &$page, &$matches, &$severities, &$statuses, &$categories, $digest): \Generator {
            foreach (SqliteVault::iterateScanFindings($scanId) as $row) {
                $severity = strtolower((string) ($row['severity'] ?? 'medium'));
                $status = strtolower((string) ($row['status'] ?? 'open'));
                ++$severities[isset($severities[$severity]) ? $severity : 'medium'];
                ++$statuses[isset($statuses[$status]) ? $status : 'other'];
                hash_update($digest, (string) wp_json_encode($row, JSON_INVALID_UTF8_SUBSTITUTE) . "\n");
                $groups = self::groups($row, $severity);
                foreach ($groups as $category => $included) {
                    if ($included) {
                        ++$categories[$category];
                    }
                }
                if (($this->status === 'all' || $this->status === $status)
                    && ($this->severity === 'all' || $this->severity === $severity)
                    && $groups[$this->category] && $this->matches($row)) {
                    ++$matches;
                    if ($matches > $this->offset && count($page) < $this->limit) {
                        if (MemoryGuard::get_remaining_budget_bytes(0.65) < 2097152) {
                            throw new \RuntimeException('Insufficient space to read a page of findings.');
                        }
                        $page[] = $row;
                    }
                }
                yield $row;
            }
        };
        $summary = (new RiskScorer())->calculate($all());
        $next = $this->offset + count($page);
        return [
            'summary' => $summary,
            'issues' => $page,
            'offset' => $this->offset,
            'returned' => count($page),
            'total_issues' => $summary['all_total'],
            'matching_issues' => $matches,
            'severity_counts' => $severities,
            'status_counts' => $statuses,
            'category_counts' => $categories,
            'has_more' => $matches > $next,
            'next_offset' => $matches > $next ? $next : null,
            'snapshot' => hash_final($digest),
        ];
    }

    /** @param array<string,mixed> $row
     *  @return array<string,bool>
     */
    private static function groups(array $row, string $severity): array {
        $engine = (string) ($row['engine'] ?? '');
        $type = (string) ($row['type'] ?? '');
        $path = (string) ($row['file_path'] ?? '');
        $integrity = str_contains($type, 'modified') || str_contains($type, 'integrity') || str_contains($engine, 'fim');
        return [
            'all' => true,
            'critical' => in_array($severity, ['critical', 'high'], true),
            'fim' => $integrity,
            'cve' => in_array($engine, ['wordpress-updates', 'nist-cve'], true) || str_starts_with($path, 'cve:')
                || (!$integrity && (in_array($severity, ['medium', 'low'], true) || str_contains($type, 'warning'))),
            'spam' => (bool) preg_match('/comment|database|spam|post/', $engine . ' ' . $type) || str_starts_with($path, 'comment:'),
            'users' => str_contains($engine, 'user') || str_starts_with($path, 'user:'),
        ];
    }

    /** @param array<string,mixed> $row */
    private function matches(array $row): bool {
        if ($this->search === '') {
            return true;
        }
        if (preg_match('/^#([1-9][0-9]{0,15})$/D', $this->search, $match)) {
            return (string) ($row['id'] ?? '') === $match[1];
        }
        foreach (['file_path', 'engine', 'type', 'description', 'code_snippet'] as $field) {
            if (stripos((string) ($row[$field] ?? ''), $this->search) !== false) {
                return true;
            }
        }
        return false;
    }
}
