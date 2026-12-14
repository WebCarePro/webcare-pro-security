<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall;

use WebCareProScanner\Core\MemoryGuard;
use WebCareProScanner\Security\EvidenceRedactor;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * One local, read-only query. Sort compact file references instead of decoded
 * records. A snapshot binds the selected files and their contents up to the
 * newest segment's byte boundary. No client-supplied filename is ever opened.
 */
final class WafLogQuery {
    private const int MAX_LINE = 65536;
    private const int MAX_BYTES = 41943040;
    private const int MAX_ROWS = 100000;
    private const int SAMPLE = 20;
    private const int RESERVE = 4194304;
    private array $keys = [];
    private array $latest = [];
    private array $stats = [];
    private bool $with_overview;
    private int $events = 0;
    private int $blocked = 0;
    private array $categories = [];
    private array $addresses = [];
    private float $deadline;
    private int $budget;
    private string $sort;
    private bool $ascending;

    public function __construct(array $filters) {
        $this->with_overview = !empty($filters['overview']);
        $this->deadline = microtime(true) + 3.0;
        $this->budget = (int) (MemoryGuard::get_memory_limit_bytes() * MemoryGuard::DEFAULT_CEILING_RATIO);
        $this->sort = sanitize_key($filters['sort_by'] ?? 'created_at');
        $this->ascending = strtolower($filters['sort_order'] ?? 'desc') === 'asc';
    }

    private function check_budget(int $reserve = self::RESERVE): void {
        if (memory_get_usage(true) + $reserve >= $this->budget || microtime(true) >= $this->deadline || connection_aborted()) {
            throw new \RuntimeException('query_budget');
        }
    }

    /**
     * Files are ordered from oldest to newest, including numbered rotations.
     * The fixed-width suffix makes even duplicate timestamps and IDs unique.
     */
    private function index(array $row, int $file, int $position, string $line, callable $matches): void {
        $ts = (int) ($row['timestamp'] ?? strtotime((string) ($row['created_at_gmt'] ?? $row['created_at'] ?? '')));
        $ip = (string) ($row['ip_address'] ?? '');
        $sequence = pack('JNN', max(0, $ts), $file, $position);
        if ($ip !== '' && (!isset($this->latest[$ip]) || strcmp($sequence, $this->latest[$ip]) > 0)) {
            $this->latest[$ip] = $sequence;
        }
        if ($this->with_overview) {
            ++$this->events;
            $this->blocked += (int) (($row['action_taken'] ?? '') === 'blocked');
            $category = (string) ($row['rule_category'] ?? 'general');
            $this->categories[$category] = ($this->categories[$category] ?? 0) + 1;
            if ($ip !== '') {
                $this->addresses[$ip]['count'] = ($this->addresses[$ip]['count'] ?? 0) + 1;
                if ($this->latest[$ip] === $sequence) {
                    $this->addresses[$ip]['last_seen'] = gmdate('Y-m-d H:i:s', $ts);
                    $this->addresses[$ip]['primary_reason'] = $category;
                }
            }
        }
        if (!$matches($row)) {
            return;
        }

        // NUL terminates variable length text. Sort IPs numerically within each family.
        $prefix = match ($this->sort) {
            'http_status_code' => pack('N', max(0, (int) ($row['http_status_code'] ?? 0))),
            'ip_address' => self::address_key($ip),
            'username', 'rule_category', 'action_taken', 'request_method', 'request_uri' =>
                strtolower(str_replace("\0", '', (string) ($row[$this->sort] ?? ''))) . "\0",
            default => '',
        };
        $this->keys[] = $prefix . $sequence . hash('xxh128', $line, true);
        if ($ip === '') {
            return;
        }
        $uri = (string) ($row['request_uri'] ?? '');
        $path = str_starts_with($uri, '/') && !str_starts_with($uri, '//')
            && !preg_match('/[\x00-\x1F\x7F]/', $uri)
            ? substr($uri, 0, strcspn($uri, '?#'))
            : (string) wp_parse_url($uri, PHP_URL_PATH);
        $category = (string) ($row['rule_category'] ?? '');

        // A single hit needs no sets. Promote only repeated addresses to
        // full aggregates, including the first path and category exactly once.
        if (!isset($this->stats[$ip])) {
            $this->stats[$ip] = [$ts, $path, $category];
            return;
        }
        $stats = &$this->stats[$ip];
        if (isset($stats[0])) {
            [$first, $first_path, $first_category] = $stats;
            $stats = ['hits' => 1, 'first' => $first, 'last' => $first];
            if ($first_path !== '') {
                $stats['paths'][$first_path] = true;
            }
            if ($first_category !== '') {
                $stats['categories'][$first_category] = true;
            }
        }
        ++$stats['hits'];
        $stats['first'] = min($stats['first'], $ts);
        $stats['last'] = max($stats['last'], $ts);
        if ($path !== '') {
            $stats['paths'][$path] = true;
        }
        if ($category !== '') {
            $stats['categories'][$category] = true;
        }
    }

    /** Range-wide counts are independent of the table filters but use the same frozen bytes. */
    private function overview(): array {
        arsort($this->categories);
        uasort($this->addresses, static fn(array $a, array $b): int => $b['count'] <=> $a['count']);
        $categories = [];
        foreach (array_slice($this->categories, 0, 8, true) as $name => $count) {
            $categories[] = ['rule_category' => (string) $name, 'count' => $count];
        }
        $addresses = [];
        foreach (array_slice($this->addresses, 0, 10, true) as $ip => $stats) {
            $addresses[] = ['ip_address' => (string) $ip] + $stats;
        }
        return [
            'total_intercepted' => $this->events,
            'blocked' => $this->blocked,
            'other' => $this->events - $this->blocked,
            'unique_attack_ips' => count($this->addresses),
            'top_categories' => $categories,
            'top_ips' => $addresses,
        ];
    }

    private static function address_key(string $ip): string {
        $packed = @inet_pton($ip);
        return $packed === false ? "\xff" . $ip . "\0" : chr(strlen($packed)) . $packed;
    }

    private function summarize(string $ip): array {
        $stats = &$this->stats[$ip];
        if (isset($stats[0])) {
            // A single-hit summary is used just once, even across export pages.
            [$time, $path, $category] = $stats;
            unset($this->stats[$ip]);
            return [
                'ip_total_hits' => 1,
                'ip_first_seen' => $time,
                'ip_last_seen' => $time,
                'ip_distinct_targets_count' => (int) ($path !== ''),
                'ip_distinct_vectors_count' => (int) ($category !== ''),
                'ip_distinct_targets' => $path !== '' ? [EvidenceRedactor::request_path($path)] : [],
                'ip_distinct_vectors' => $category !== '' ? [$category] : [],
            ];
        }
        if (!isset($stats['summary'])) {
            $paths = $stats['paths'] ?? [];
            $categories = $stats['categories'] ?? [];
            $stats = ['summary' => [
                'ip_total_hits'             => $stats['hits'],
                'ip_first_seen'             => $stats['first'],
                'ip_last_seen'              => $stats['last'],
                'ip_distinct_targets_count' => count($paths),
                'ip_distinct_vectors_count' => count($categories),
                'ip_distinct_targets'       => array_map([EvidenceRedactor::class, 'request_path'], array_map('strval', array_keys(array_slice($paths, 0, self::SAMPLE, true)))),
                'ip_distinct_vectors'       => array_map('strval', array_keys(array_slice($categories, 0, self::SAMPLE, true))),
            ]];
        }
        return $stats['summary'];
    }

    // phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Bounded binary reads and byte seeks on local append-only segments.
    private static function open(string $path) {
        $handle = is_link($path) || !is_file($path) ? false : @fopen($path, 'rb');
        if (!$handle) {
            throw new \RuntimeException('snapshot_changed');
        }
        return $handle;
    }

    private function scan(array $files, callable $matches, string $snapshot): string {
        $this->check_budget();
        if ($snapshot !== '' && !preg_match('/^([0-9]{1,8})\.[a-f0-9]{64}$/D', $snapshot, $parts)) {
            throw new \RuntimeException('snapshot_changed');
        }
        $digest = hash_init('sha256');
        $bytes = $rows = $end = 0;
        foreach ($files as $i => $path) {
            $handle = self::open($path);
            try {
                $stat = fstat($handle);
                if (!$stat) {
                    throw new \RuntimeException('read_failed');
                }
                $end = $stat['size'];
                if ($snapshot !== '' && $i === array_key_last($files)) {
                    $end = (int) $parts[1];
                    if ($end > $stat['size']) {
                        throw new \RuntimeException('snapshot_changed');
                    }
                }
                $bytes += $end;
                if ($bytes > self::MAX_BYTES) {
                    throw new \RuntimeException('query_budget');
                }
                hash_update($digest, basename($path) . ':' . $stat['ino'] . ':' . $end . "\n");
                for ($pos = 0; $pos < $end; $pos += strlen($line)) {
                    if (++$rows > self::MAX_ROWS) {
                        throw new \RuntimeException('query_budget');
                    }
                    if (($rows & 15) === 0) {
                        $this->check_budget();
                    }
                    $line = fgets($handle, 1 + min(self::MAX_LINE, $end - $pos));
                    if ($line === false || (!str_ends_with($line, "\n") && $pos + strlen($line) !== $end)) {
                        throw new \RuntimeException('read_failed');
                    }
                    hash_update($digest, $line);
                    if (trim($line) === '') {
                        continue;
                    }
                    $row = json_decode($line, true, 32);
                    if (!is_array($row) || !isset($row['timestamp']) && !isset($row['created_at']) && !isset($row['created_at_gmt'])) {
                        throw new \RuntimeException('read_failed');
                    }
                    $this->index($row, $i, $pos, $line, $matches);
                }
            } finally {
                fclose($handle);
            }
        }
        $token = $end . '.' . hash_hmac('sha256', 'waf-logs:' . hash_final($digest), wp_salt('auth'));
        if ($snapshot !== '' && !hash_equals($token, $snapshot)) {
            throw new \RuntimeException('snapshot_changed');
        }
        $this->check_budget(self::RESERVE + count($this->keys) * 48);
        if ($this->ascending) {
            sort($this->keys, SORT_STRING);
        } else {
            rsort($this->keys, SORT_STRING);
        }
        return $token;
    }

    /** Read only the requested page, or successive batches for a single export. */
    public function pages(array $files, callable $matches, string $snapshot, int $offset, int $limit): \Generator {
        $token = $this->scan($files, $matches, $snapshot);
        $total = count($this->keys);
        $overview = $this->with_overview ? $this->overview() : null;
        $this->addresses = $this->categories = [];
        $handle = null;
        $current = null;
        try {
            do {
                $this->check_budget();
                $logs = [];
                $response_bytes = 0;
                $stop = min($offset + $limit, $total);
                for ($i = $offset; $i < $stop; $i++) {
                    $key = $this->keys[$i];
                    $pointer = unpack('Nfile/Npos', $key, strlen($key) - 24);
                    if ($current !== $pointer['file']) {
                        if ($handle) {
                            fclose($handle);
                            $handle = null;
                        }
                        $current = $pointer['file'];
                        $handle = self::open($files[$current]);
                    }
                    $line = fseek($handle, $pointer['pos']) === 0 ? fgets($handle, self::MAX_LINE + 1) : false;
                    if ($line === false || hash('xxh128', $line, true) !== substr($key, -16)) {
                        throw new \RuntimeException('snapshot_changed');
                    }
                    $row = json_decode($line, true, 32);
                    $ip = (string) ($row['ip_address'] ?? '');
                    $row['is_last_hit_for_ip'] = $ip !== '' && $this->latest[$ip] === substr($key, -32, 16);
                    if ($ip !== '') {
                        $row = array_replace($row, $this->summarize($ip));
                    }
                    $response_bytes += strlen($line) + 2048;
                    $this->check_budget(self::RESERVE + 3 * $response_bytes);
                    $logs[] = $row;
                }
                yield ['overview' => $overview, 'logs' => $logs, 'total' => $total, 'snapshot' => $token, 'offset' => $offset, 'has_more' => $stop < $total];
                $offset = $stop;
            } while ($offset < $total);
        } finally {
            if ($handle) {
                fclose($handle);
            }
        }
    }
    // phpcs:enable WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.WP.AlternativeFunctions.file_system_operations_fclose
}
