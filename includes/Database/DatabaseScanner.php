<?php
declare(strict_types=1);

namespace WebCareProScanner\Database;

use WebCareProScanner\Core\MemoryGuard;
use WebCareProScanner\Findings\Finding;
use WebCareProScanner\Resource\ResourceMonitor;

if (!defined('ABSPATH')) {
    exit;
}

class DatabaseScanner {

    private $table_scanner;
    private $option_scanner;
    private $rogue_admin_detector;
    private $cron_persistence_scanner;
    private $snippet_code_auditor;
    private ?string $last_trigger_error = null;
    /** @var list<string> */
    private array $last_scan_errors = [];

    public function __construct() {
        $this->table_scanner = new TableScanner();
        $this->option_scanner = new OptionScanner();
        $this->rogue_admin_detector = new RogueAdminAnomalyDetector();
        $this->cron_persistence_scanner = new CronPersistenceScanner();
        $this->snippet_code_auditor = new SnippetCodeAuditor();
    }

    /**
     * Return the last sanitized database/runtime error observed by scan_rogue_triggers().
     */
    public function get_last_trigger_error(): ?string {
        return $this->last_trigger_error;
    }

    /**
     * Return all sanitized sub-engine/table errors recorded during the most recent scan().
     *
     * @return list<string>
     */
    public function get_last_scan_errors(): array {
        return $this->last_scan_errors;
    }

    /**
     * Return a concise combined error summary if any part of the database scan failed, or null when complete.
     */
    public function get_last_scan_error(): ?string {
        if (empty($this->last_scan_errors)) {
            return null;
        }
        return substr(implode('; ', array_unique($this->last_scan_errors)), 0, 220);
    }

    /**
     * Run full database inspection with resource awareness.
     *
     * @param string $scan_id
     * @param int $batch_size Rows per table batch
     * @return Finding[]
     */
    public function scan($scan_id, $batch_size = 100, ?array &$checkpoint = null, bool $custom_tables_only = false) {
        $this->last_scan_errors = [];
        $findings = [];
        $monitor = new ResourceMonitor(70, 20, 'balanced');
        $configured_db_batch = (int) (\WebCareProScanner\System\SettingsManager::get('scan_db_batch_size', 500) ?: $batch_size);
        $adaptive_row_batch = min(100, $monitor->get_adaptive_batch_size($configured_db_batch));

        $checkpoint ??= [];
        if ($checkpoint === []) {
            if (!$custom_tables_only) {
                // 1. Audit wp_options first
                if (!empty($scan_id)) {
                    set_transient("webcareproscan_active_scan_file_{$scan_id}", 'MySQL Database: Scanning wp_options & core settings...', 120);
                }
                $option_findings = $this->option_scanner->scan_options($scan_id);
                $findings = array_merge($findings, $option_findings);

                // 2. Audit Rogue Administrators & Database Micro-Anomalies
                if (!empty($scan_id)) {
                    set_transient("webcareproscan_active_scan_file_{$scan_id}", 'MySQL Database: Inspecting rogue administrators & user meta anomalies...', 120);
                }
                $rogue_findings = $this->rogue_admin_detector->scan((string) $scan_id);
                $findings = array_merge($findings, $rogue_findings);

                // 3. Audit Rogue MySQL Triggers (Ultimate Database-Level Persistence)
                if (!empty($scan_id)) {
                    set_transient("webcareproscan_active_scan_file_{$scan_id}", 'MySQL Database: Auditing engine triggers for database-level persistence...', 120);
                }
                $trigger_findings = $this->scan_rogue_triggers((string) $scan_id);
                $findings = array_merge($findings, $trigger_findings);
                if ($this->last_trigger_error !== null) {
                    $this->last_scan_errors[] = 'MySQL trigger audit: ' . $this->last_trigger_error;
                    $findings[] = $this->build_degraded_finding('rogue_triggers', 'MySQL Trigger Audit', $this->last_trigger_error);
                }

                // 4. Audit WP-Cron & Scheduled Hook Persistence
                if (!empty($scan_id)) {
                    set_transient("webcareproscan_active_scan_file_{$scan_id}", 'WP-Cron Sentinel: Auditing scheduled hooks & persistence backdoors...', 120);
                }
                try {
                    $cron_findings = $this->cron_persistence_scanner->scan((string) $scan_id);
                    $findings = array_merge($findings, $cron_findings);
                } catch (\Throwable $e) {
                    $this->last_scan_errors[] = 'WP-Cron persistence: ' . $e->getMessage();
                    $findings[] = $this->build_degraded_finding('cron_persistence', 'WP-Cron Persistence Audit', $e->getMessage());
                }

                // 5. Audit Database-Stored Code Snippets & Custom Headers/Footers
                if (!empty($scan_id)) {
                    set_transient("webcareproscan_active_scan_file_{$scan_id}", 'Database Snippet Auditor: Inspecting Code Snippets & header/footer scripts...', 120);
                }
                try {
                    $snippet_findings = $this->snippet_code_auditor->scan((string) $scan_id);
                    $findings = array_merge($findings, $snippet_findings);
                    $snippet_err = $this->snippet_code_auditor->get_last_error();
                    if ($snippet_err !== null) {
                        $this->last_scan_errors[] = 'Database snippet auditor: ' . $snippet_err;
                        $findings[] = $this->build_degraded_finding('snippet_auditor', 'Database Snippet Auditor', $snippet_err);
                    }
                } catch (\Throwable $e) {
                    $this->last_scan_errors[] = 'Database snippet auditor: ' . $e->getMessage();
                    $findings[] = $this->build_degraded_finding('snippet_auditor', 'Database Snippet Auditor', $e->getMessage());
                }

                // 5b (Phase 4). Audit Action Scheduler fileless persistence (`wp_actionscheduler_actions`)
                try {
                    $as_findings = $this->scan_actionscheduler_persistence((string) $scan_id);
                    if (!empty($as_findings)) {
                        $findings = array_merge($findings, $as_findings);
                    }
                } catch (\Throwable) {
                    // Table may not exist on non-WooCommerce/ActionScheduler sites
                }
            }

            // 6. Discover all tables and calculate grand total row estimate upfront
            $tables = $this->table_scanner->get_tables();
            if ($custom_tables_only) {
                global $wpdb;
                $tables = array_values(array_diff($tables, [$wpdb->options, $wpdb->comments]));
            }
            $tables_err = $this->table_scanner->get_last_error();
            if ($tables_err !== null) {
                $this->last_scan_errors[] = 'Table discovery: ' . $tables_err;
                $findings[] = $this->build_degraded_finding('database_tables', 'MySQL Table Discovery', $tables_err);
            }

            // Pre-calculate approximate grand total rows across all tables for accurate remaining counter
            $grand_total_rows = 0;
            $table_row_estimates = [];
            foreach ($tables as $t) {
                $est = $this->get_table_row_count($t);
                $table_row_estimates[$t] = $est;
                $grand_total_rows += $est;
            }
            $checkpoint = [
                'tables' => $tables,
                'estimates' => $table_row_estimates,
                'estimated_rows' => $grand_total_rows,
                'table_index' => 0,
                'table_rows' => 0,
                'rows' => 0,
                'cursor' => 0,
                'errors' => $this->last_scan_errors,
                'complete' => false,
            ];
        }

        $tables = $checkpoint['tables'];
        $table_row_estimates = $checkpoint['estimates'];
        $grand_total_rows = $checkpoint['estimated_rows'];
        $total_rows_scanned = $checkpoint['rows'];
        $total_tables = count($tables);
        $this->last_scan_errors = $checkpoint['errors'];

        for ($table_idx = $checkpoint['table_index']; $table_idx < $total_tables; $table_idx++) {
            if ($monitor->is_nearing_limits()) {
                break;
            }

            $table = $tables[$table_idx];
            $cursor = $checkpoint['cursor'];
            $table_rows_scanned = $checkpoint['table_rows'];
            $checkpoint['table_index'] = $table_idx + 1;
            $checkpoint['cursor'] = 0;
            $checkpoint['table_rows'] = 0;

            // Respect developer table exclusion list
            if (class_exists('\\WebCareProScanner\\System\\SettingsManager') && \WebCareProScanner\System\SettingsManager::is_table_excluded($table)) {
                continue;
            }

            $meta = $this->table_scanner->get_table_metadata($table);
            $meta_err = $this->table_scanner->get_last_error();
            if ($meta_err !== null) {
                $this->last_scan_errors[] = "Table '{$table}' metadata: {$meta_err}";
                $findings[] = $this->build_degraded_finding('database_tables', "MySQL Table '{$table}' Metadata", $meta_err);
                continue;
            }
            if (empty($meta['columns'])) {
                continue;
            }

            $table_num = $table_idx + 1;
            $table_approx_rows = $table_row_estimates[$table] ?? $this->get_table_row_count($table);

            while ($cursor !== null) {
                if ($monitor->throttle_and_check()) {
                    $checkpoint['table_index'] = $table_idx;
                    $checkpoint['cursor'] = $cursor;
                    $checkpoint['table_rows'] = $table_rows_scanned;
                    break 2;
                }

                // mysqli can buffer results before PHP inspects a row. Reserve headroom for copies and detector state.
                $buffer_budget = min(8388608, intdiv(MemoryGuard::get_remaining_budget_bytes(), 3));
                $column_count = count($meta['columns']);
                $cell_byte_limit = min(262144, max(1, intdiv($buffer_budget, $column_count)));
                $row_batch = max(1, min($adaptive_row_batch, intdiv($buffer_budget, $cell_byte_limit * $column_count)));

                $batch_res = $this->table_scanner->scan_table_batch(
                    $table,
                    $meta['columns'],
                    $meta['primary_key'],
                    $cursor,
                    $row_batch,
                    $scan_id,
                    $meta['order_by_columns'] ?? null,
                    $meta['has_unique_ordering'] ?? null,
                    $cell_byte_limit
                );

                if (!empty($batch_res['truncated_cells'])) {
                    $notice = "Table '{$table}' has values larger than the database inspection limit.";
                    if (!in_array($notice, $this->last_scan_errors, true)) {
                        $this->last_scan_errors[] = $notice;
                    }
                }

                $batch_rows = (int) ($batch_res['rows_scanned'] ?? 0);
                $table_rows_scanned += $batch_rows;
                $total_rows_scanned += $batch_rows;

                if (!empty($batch_res['findings'])) {
                    $findings = array_merge($findings, $batch_res['findings']);
                }

                $batch_err = $this->table_scanner->get_last_error();
                if ($batch_err !== null) {
                    $this->last_scan_errors[] = "Table '{$table}' batch scan: {$batch_err}";
                    $findings[] = $this->build_degraded_finding('database_tables', "MySQL Table '{$table}' Row Scan", $batch_err);
                    break;
                }

                if (!empty($scan_id)) {
                    $status_msg = sprintf(
                        'MySQL Table: %s [%d/%d] (Row %s%s)',
                        $table,
                        $table_num,
                        $total_tables,
                        number_format($table_rows_scanned),
                        $table_approx_rows > 0 ? ' / ' . number_format($table_approx_rows) : ''
                    );
                    $rows_left = max(0, $grand_total_rows - $total_rows_scanned);
                    set_transient("webcareproscan_active_scan_file_{$scan_id}", $status_msg, 120);
                    set_transient("webcareproscan_scan_db_progress_{$scan_id}", [
                        'current_table'        => $table,
                        'table_index'          => $table_num,
                        'total_tables'         => $total_tables,
                        'table_rows_scanned'   => $table_rows_scanned,
                        'table_approx_rows'    => $table_approx_rows,
                        'overall_rows_scanned' => $total_rows_scanned,
                        'overall_total_rows'   => $grand_total_rows,
                        'overall_rows_left'    => $rows_left,
                        'completed'            => false,
                    ], 120);
                }

                $cursor = $batch_res['next_cursor'];
            }
        }

        $checkpoint['rows'] = $total_rows_scanned;
        $checkpoint['errors'] = array_slice($this->last_scan_errors, 0, 20);
        $checkpoint['complete'] = $checkpoint['table_index'] >= $total_tables;

        if (!empty($scan_id)) {
            $db_incomplete = !$checkpoint['complete'] || !empty($this->last_scan_errors);
            // Retain the final completion summary for 120 seconds so frontend poller never misses it
            set_transient("webcareproscan_scan_db_progress_{$scan_id}", [
                'current_table'        => $tables[$checkpoint['table_index']] ?? 'All MySQL Tables',
                'table_index'          => min($total_tables, $checkpoint['table_index'] + 1),
                'total_tables'         => $total_tables,
                'table_rows_scanned'   => $total_rows_scanned,
                'table_approx_rows'    => $total_rows_scanned,
                'overall_rows_scanned' => $total_rows_scanned,
                'overall_total_rows'   => max($grand_total_rows, $total_rows_scanned),
                'overall_rows_left'    => $db_incomplete ? max(0, $grand_total_rows - $total_rows_scanned) : 0,
                'completed'            => !$db_incomplete,
                'incomplete'           => $db_incomplete,
                'errors'               => $this->last_scan_errors,
            ], 120);
        }

        return $findings;
    }

    /**
     * Get fast approximate row count for a table without table-locking.
     *
     * @param string $table
     * @return int
     */
    private function get_table_row_count(string $table): int {
        global $wpdb;
        if (!preg_match('/^[a-zA-Z0-9_]+$/', $table)) {
            return 0;
        }

        // Fast table status check via SHOW TABLE STATUS
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter
        $status = $wpdb->get_row($wpdb->prepare("SHOW TABLE STATUS LIKE %s", $table), ARRAY_A);
        if (!empty($status['Rows'])) {
            return (int) $status['Rows'];
        }

        return 0;
    }

    /**
     * Audit MySQL INFORMATION_SCHEMA.TRIGGERS for rogue database-level triggers.
     *
     * Standard WordPress core, WooCommerce, and orthodox plugins NEVER create database
     * triggers. Attackers use MySQL triggers (AFTER UPDATE, BEFORE INSERT) on authentication
     * and options tables to automatically resurrect backdoors and rogue admin users even after
     * all PHP files are completely cleaned.
     *
     * @param string $scan_id
     * @return Finding[]
     */
    public function scan_rogue_triggers(string $scan_id): array {
        global $wpdb;
        $this->last_trigger_error = null;
        $findings = [];

        try {
            if (isset($wpdb->last_error)) {
                $wpdb->last_error = '';
            }
            // Query in-memory INFORMATION_SCHEMA metadata (<2ms execution, 0 table locks)
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            $triggers = $wpdb->get_results(
                "SELECT TRIGGER_NAME, EVENT_MANIPULATION, EVENT_OBJECT_TABLE, ACTION_STATEMENT 
                 FROM information_schema.TRIGGERS 
                 WHERE TRIGGER_SCHEMA = DATABASE()",
                OBJECT
            );

            if (!empty($wpdb->last_error)) {
                $this->last_trigger_error = substr(sanitize_text_field((string) $wpdb->last_error), 0, 180);
                return $findings;
            }

            if (empty($triggers) || !is_array($triggers)) {
                return $findings;
            }

            $base_prefix = !empty($wpdb->base_prefix) ? $wpdb->base_prefix : $wpdb->prefix;
            $quoted_base = preg_quote($base_prefix, '/');

            foreach ($triggers as $trigger) {
                $trigger_name = sanitize_text_field($trigger->TRIGGER_NAME ?? 'unknown_trigger');
                $target_table = sanitize_text_field($trigger->EVENT_OBJECT_TABLE ?? 'unknown_table');
                $event_manip  = sanitize_text_field($trigger->EVENT_MANIPULATION ?? '');
                $action_stmt  = (string) ($trigger->ACTION_STATEMENT ?? '');

                // Exclude verified non-malicious third-party integration schemas (e.g. CiviCRM)
                if (stripos($target_table, 'civicrm_') === 0) {
                    continue;
                }

                // Check 1: Multisite & custom prefix aware matching for core authentication and configuration tables
                $is_core_auth_or_config = (bool) preg_match(
                    '/^' . $quoted_base . '(?:\d+_)?(?:users|usermeta|options|posts)$/i',
                    $target_table
                );

                if ($is_core_auth_or_config) {
                    $preview_statement = substr(trim($action_stmt), 0, 150);
                    $findings[] = new Finding([
                        'engine'      => 'database-persistence',
                        'type'        => 'rogue_database_trigger',
                        'severity'    => 'critical',
                        'confidence'  => 98,
                        'file_path'   => "MySQL Trigger: {$trigger_name} on `{$target_table}`",
                        'description' => "Rogue MySQL trigger detected on core WordPress table `{$target_table}` ({$event_manip}). Standard WordPress never creates database triggers; attackers use triggers to automatically resurrect admin users or backdoors at the database engine level.",
                        'evidence'    => "Trigger: {$trigger_name} | Event: {$event_manip} on `{$target_table}` | Statement: {$preview_statement}",
                    ]);
                    continue;
                }

                // Check 2: Non-core table triggers with suspicious database modification, exfiltration, or hex primitives
                $has_suspicious_payload = (bool) preg_match(
                    '/\b(INSERT\s+INTO|UPDATE\s+|DELETE\s+FROM|INTO\s+OUTFILE|LOAD_FILE)\b|0x[0-9a-fA-F]{4,}/i',
                    $action_stmt
                );

                if ($has_suspicious_payload) {
                    $preview_statement = substr(trim($action_stmt), 0, 150);
                    $findings[] = new Finding([
                        'engine'      => 'database-persistence',
                        'type'        => 'suspicious_database_trigger',
                        'severity'    => 'high',
                        'confidence'  => 85,
                        'file_path'   => "MySQL Trigger: {$trigger_name} on `{$target_table}`",
                        'description' => "Suspicious MySQL trigger detected on table `{$target_table}` executing dynamic data modification or file primitives. Verify whether this trigger was authorized.",
                        'evidence'    => "Trigger: {$trigger_name} | Event: {$event_manip} on `{$target_table}` | Statement: {$preview_statement}",
                    ]);
                }
            }
        } catch (\Throwable $e) {
            $this->last_trigger_error = substr(sanitize_text_field($e->getMessage()), 0, 180);
        }

        return $findings;
    }

    /**
     * Build a non-clean diagnostic Finding when a database sub-engine fails or is restricted.
     */
    private function build_degraded_finding(string $engine_key, string $label, string $raw_reason): Finding {
        $reason = substr(sanitize_text_field($raw_reason), 0, 180) ?: 'Runtime or database error';
        if (class_exists('\\WebCareProScanner\\System\\AuditLogger')) {
            try {
                \WebCareProScanner\System\AuditLogger::log_operational('scan_engine_degraded', [
                    'engine' => $engine_key,
                    'label'  => $label,
                    'reason' => $reason,
                ]);
            } catch (\Throwable $ignore) {}
        }

        return new Finding([
            'engine'       => 'scan-diagnostics',
            'type'         => 'scan_engine_degraded',
            'severity'     => 'info',
            'confidence'   => 100,
            'file_path'    => "engine:{$engine_key}",
            'description'  => sprintf('%s could not complete (%s). Results for this check are incomplete.', $label, $reason),
            'evidence'     => wp_json_encode([
                'incomplete' => true,
                'engine'     => $engine_key,
                'label'      => $label,
                'status'     => 'degraded',
                'reason'     => $reason,
            ]),
            'code_snippet' => "Engine Status: Degraded ({$label})",
        ]);
    }

    /**
     * Phase 4: Inspect `wp_actionscheduler_actions` for fileless malware persistence payloads
     * hidden inside scheduled hook names or serialized JSON arguments.
     *
     * @return Finding[]
     */
    public function scan_actionscheduler_persistence(string $scan_id = ''): array {
        global $wpdb;
        if (!is_object($wpdb) || !method_exists($wpdb, 'get_results') || !isset($wpdb->prefix)) {
            return [];
        }

        $table = $wpdb->prefix . 'actionscheduler_actions';
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $exists = method_exists($wpdb, 'get_var') ? $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $table)) : null;
        if ($exists !== $table) {
            return [];
        }

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $rows = $wpdb->get_results(
            $wpdb->prepare(
                "SELECT action_id, hook, status, args FROM %i WHERE status IN ('pending', 'in-progress') ORDER BY action_id DESC LIMIT 200",
                $table
            ),
            ARRAY_A
        );
        if (!is_array($rows) || empty($rows)) {
            return [];
        }

        $findings = [];
        $pattern  = '/(?:<\?php|\b(?:eval|assert|shell_exec|passthru|proc_open|system|base64_decode|gzinflate)\s*\(|<script\b|javascript:)/i';

        foreach ($rows as $row) {
            if (!is_array($row)) {
                continue;
            }
            $hook = (string) ($row['hook'] ?? '');
            $args = (string) ($row['args'] ?? '');
            $combined = $hook . ' ' . $args;
            if (preg_match($pattern, $combined, $m)) {
                $action_id  = (int) ($row['action_id'] ?? 0);
                $findings[] = new Finding([
                    'engine'       => 'database-fileless-persistence',
                    'type'         => 'actionscheduler_fileless_payload',
                    'severity'     => 'critical',
                    'confidence'   => 92,
                    'file_path'    => "db:{$table}#action_id={$action_id}",
                    'description'  => sprintf('Suspicious executable/script payload detected inside Action Scheduler row #%d (hook: %s).', $action_id, $hook),
                    'evidence'     => 'Matched fileless persistence token: ' . trim($m[0]),
                    'code_snippet' => substr($combined, 0, 300),
                ]);
            }
        }

        return $findings;
    }

    /**
     * Phase 4: Inspect Gutenberg block comment attributes (`<!-- wp:... {...} -->`) for
     * stored XSS / fileless script injections hidden inside block JSON attributes.
     *
     * @return Finding[]
     */
    public static function inspect_gutenberg_block_attributes(string $content, int $post_id = 0, string $scan_id = ''): array {
        if (!str_contains($content, '<!-- wp:')) {
            return [];
        }

        $findings = [];
        if (preg_match_all('/<!--\s*wp:([a-z0-9\/_-]+)\s+(\{[\s\S]*?\})\s*\/?-->/i', $content, $matches, PREG_SET_ORDER)) {
            $danger_rx = '/(?:<script\b|javascript\s*:|\bon(?:error|load|click|mouseover|focus)\s*=|eval\s*\(|atob\s*\(|fromCharCode\s*\(|base64_decode\s*\()/i';
            foreach ($matches as $block) {
                $block_name = (string) ($block[1] ?? 'unknown');
                $json_attr  = (string) ($block[2] ?? '');
                if (preg_match($danger_rx, $json_attr, $dm)) {
                    $findings[] = new Finding([
                        'engine'       => 'database-gutenberg-sentinel',
                        'type'         => 'gutenberg_block_attribute_injection',
                        'severity'     => 'high',
                        'confidence'   => 90,
                        'file_path'    => $post_id > 0 ? "db:posts#ID={$post_id}" : 'db:gutenberg-block',
                        'description'  => sprintf('Malicious script/event payload detected inside Gutenberg block "wp:%s" JSON attributes.', $block_name),
                        'evidence'     => 'Matched token in block JSON: ' . trim($dm[0]),
                        'code_snippet' => substr($json_attr, 0, 300),
                    ]);
                }
            }
        }

        return $findings;
    }

    public function get_table_scanner() {
        return $this->table_scanner;
    }

    public function get_option_scanner() {
        return $this->option_scanner;
    }
}
