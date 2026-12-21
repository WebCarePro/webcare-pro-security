<?php
declare(strict_types=1);
namespace WebCareProScanner\Findings;

if (!defined('ABSPATH')) {
    exit;
}

class CorrelationEngine {

    /**
     * Correlate findings across multiple engines to identify high-confidence compound threats.
     *
     * @param Finding[] $findings
     * @return Finding[] Correlated and elevated findings
     */
    public function correlate($findings) {
        if (empty($findings)) {
            return [];
        }

        // Group findings by normalized file_path or target identifier
        $grouped = [];
        foreach ($findings as $idx => $finding) {
            $raw_path = (string) ($finding->file_path ?? '');
            $key = !empty($raw_path) ? self::normalize_target_key($raw_path) : ('__global__' . $idx);
            $grouped[$key][] = $finding;
        }

        $correlated_findings = [];

        foreach ($grouped as $target => $target_findings) {
            $norm_target = str_replace('\\', '/', rtrim($target, '/'));
            if (
                strpos($norm_target, '/plugins/webcare-pro-security') !== false
            ) {
                continue; // Always drop findings on scanner's own code
            }

            // Deduplicate duplicate findings of the same issue type and line number on this target
            $deduped_target_findings = [];
            $seen_types = [];
            foreach ($target_findings as $f) {
                $type_key = strtolower(trim($f->type ?? '')) . '|' . (int) ($f->line_number ?? 0);
                if (isset($seen_types[$type_key])) {
                    $existing_idx = $seen_types[$type_key];
                    $existing = $deduped_target_findings[$existing_idx];
                    // Keep the one with higher confidence or richer evidence
                    if (($f->confidence ?? 0) > ($existing->confidence ?? 0) || (strlen($f->evidence ?? '') > strlen($existing->evidence ?? ''))) {
                        $deduped_target_findings[$existing_idx] = $f;
                    }
                    continue;
                }
                $seen_types[$type_key] = count($deduped_target_findings);
                $deduped_target_findings[] = $f;
            }
            // An unavailable checksum or handler review cannot corroborate another engine.
            $target_findings = [];
            foreach ($deduped_target_findings as $finding) {
                if ($finding->engine === 'extension-review' || str_ends_with($finding->type, '_checksums_unavailable')
                    || $finding->type === 'inactive_plugin_artifact') {
                    $correlated_findings[] = $finding;
                } else {
                    $target_findings[] = $finding;
                }
            }
            if (!$target_findings) {
                continue;
            }

            if (count($target_findings) === 1) {
                $correlated_findings[] = $target_findings[0];
                continue;
            }

            // Multiple findings for the same target! Check if from different engines
            $engines = [];
            $types = [];
            foreach ($target_findings as $f) {
                $engines[$f->engine] = true;
                $types[$f->type] = true;
            }

            $unique_engines = array_keys($engines);

            // Pattern 1: Modified Core/Plugin/Theme + Malware Heuristic / Obfuscation
            $has_integrity = isset($engines['integrity-core']) || isset($engines['integrity-plugin']) || isset($engines['integrity-theme']);
            $has_malware = isset($engines['malware-obfuscation']) || isset($engines['malware-webshell']) || isset($engines['malware-strings']);
            $is_upload = strpos($target, '/uploads/') !== false;

            if (($has_integrity && $has_malware) || ($is_upload && $has_malware)) {
                // Compound High-Confidence Threat!
                $reasons = [];
                if ($has_integrity) $reasons[] = 'modified checksum';
                if ($is_upload) $reasons[] = 'located in writable uploads directory';
                if (isset($engines['malware-webshell'])) $reasons[] = 'webshell command execution';
                if (isset($engines['malware-obfuscation'])) $reasons[] = 'obfuscated/encoded payload';

                $summary_evidence = "Multi-Engine Correlation Alert: [" . implode(' + ', $reasons) . "] detected on same target. Confirmed malicious attack vector.";

                foreach ($target_findings as $f) {
                    $f->severity = 'critical';
                    $f->confidence = 99;
                    $f->evidence = $f->evidence ? ($f->evidence . " | " . $summary_evidence) : $summary_evidence;
                    $f->description .= " [CORRELATED THREAT: Confirmed by multiple scanner engines]";
                    $correlated_findings[] = $f;
                }
            } else {
                // Keep original findings with slight confidence boost for multi-signal verification
                foreach ($target_findings as $f) {
                    if (count($unique_engines) > 1) {
                        $f->confidence = min(99, $f->confidence + 10);
                    }
                    $correlated_findings[] = $f;
                }
            }
        }

        return $correlated_findings;
    }

    /** Bounded local observations for human review. No recommendation contains an executable request. */
    public static function generate_telemetry_hierarchy(): array {
        $facts = [];
        $keys = [];
        $sources = ['scanner' => 'unavailable', 'firewall' => 'unavailable', 'watchdog' => 'unavailable'];
        $scan_id = null;
        $open = null;
        $add = static function (string $source, string $kind, ?int $time, string $target, int $finding = 0) use (&$facts, &$keys): void {
            $id = count($facts) + 1;
            $facts[] = ['id' => $id, 'source' => $source, 'kind' => $kind, 'time' => $time, 'finding' => $finding];
            if ($target !== '') {
                $keys[$target][] = $id;
            }
        };

        try {
            $scan = \WebCareProScanner\Vault\SqliteVault::listScans(1, null, true)[0] ?? null;
            if ($scan) {
                $scan_id = (int) $scan['id'];
                $page = (new \WebCareProScanner\Scan\ScanReportPage(0, 50, 'open'))->read($scan_id);
                $open = $page['matching_issues'];
                foreach ($page['issues'] as $issue) {
                    $time = !empty($issue['created_at_gmt']) ? strtotime($issue['created_at_gmt'] . ' UTC') : false;
                    $add('scanner', self::observation_type((string) ($issue['type'] ?? '')), $time ?: null,
                        self::resource((string) ($issue['file_path'] ?? '')), (int) $issue['id']);
                }
                $sources['scanner'] = 'sample';
            } else {
                $sources['scanner'] = 'none';
            }
        } catch (\Throwable) {
            $open = null;
        }

        try {
            $dir = \WebCareProScanner\Firewall\WafFileLogger::get_storage_dir();
            $file = $dir . '/' . \WebCareProScanner\Firewall\WafFileLogger::get_daily_filename();
            if ($dir !== '' && is_dir($dir) && !is_link($dir) && is_readable($dir) && !is_link($file)) {
                if (!file_exists($file)) {
                    $sources['firewall'] = 'none';
                } elseif (is_file($file) && is_readable($file)) {
                    $lines = \WebCareProScanner\Core\StreamIoHelper::read_last_lines($file, 40, 131072);
                    $sources['firewall'] = $lines ? 'sample' : (filesize($file) === 0 ? 'none' : 'unavailable');
                    foreach ($lines as $line) {
                        $entry = json_decode($line, true, 12);
                        if (!is_array($entry) || !is_string($entry['rule_category'] ?? null)) {
                            $sources['firewall'] = 'partial';
                            continue;
                        }
                        $ip = $entry['ip_address'] ?? '';
                        $key = is_string($ip) && filter_var($ip, FILTER_VALIDATE_IP) && !in_array($ip, ['0.0.0.0', '::'], true)
                            ? 'address/' . $ip : '';
                        $time = $entry['timestamp'] ?? null;
                        $add('firewall', self::observation_type($entry['rule_category']), is_int($time) ? $time : null, $key);
                    }
                }
            }
        } catch (\Throwable) {
            $sources['firewall'] = 'unavailable';
        }

        try {
            $alerts = get_option(\WebCareProScanner\Quarantine\ReinfectionWatchdog::OPTION_ALERTS, []);
            if (is_array($alerts)) {
                $sources['watchdog'] = $alerts ? 'sample' : 'none';
                foreach (array_slice($alerts, 0, 50) as $alert) {
                    if (!is_array($alert) || !is_string($alert['file_path'] ?? null) || !is_int($alert['detected_at'] ?? null)) {
                        $sources['watchdog'] = 'partial';
                        continue;
                    }
                    if (empty($alert['dismissed'])) {
                        $add('watchdog', 'changed_after_repair', $alert['detected_at'], self::resource($alert['file_path']));
                    }
                }
            }
        } catch (\Throwable) {
            $sources['watchdog'] = 'unavailable';
        }

        $connections = [];
        foreach ($keys as $key => $ids) {
            if (count($ids) >= 2) {
                $connections[] = ['kind' => str_starts_with($key, 'address/') ? 'address' : 'resource', 'observations' => $ids];
            }
        }
        return [
            'success' => true, 'generated_at' => time(), 'sources' => $sources,
            'scan_id' => $scan_id, 'open' => $open, 'observations' => $facts, 'connections' => $connections,
        ];
    }

    private static function observation_type(string $name): string {
        $type = strtolower($name);
        return match (true) {
            str_contains($type, 'sql') => 'database',
            (bool) preg_match('/user|account|auth|login|permission/', $type) => 'access',
            (bool) preg_match('/webshell|rce|executable|code|file|integrity|malware/', $type) => 'code',
            (bool) preg_match('/persist|cron|dropin|startup/', $type) => 'startup',
            (bool) preg_match('/canary|ghost|probe|honeypot|recon/', $type) => 'probe',
            default => 'other',
        };
    }

    private static function resource(string $path): string {
        if ($path === '' || strlen($path) > 4096 || in_array($path, ['unknown', 'system', 'site'], true)) {
            return '';
        }
        $normalized = wp_normalize_path($path);
        return 'resource/' . (str_starts_with($normalized, ABSPATH) ? substr($normalized, strlen(ABSPATH)) : $normalized);
    }

    /**
     * Normalize a finding target key (file path or entity ID) to canonical format.
     *
     * @param string $path
     * @return string Canonical normalized target key
     */
    public static function normalize_target_key(string $path): string {
        $clean = trim($path);
        if ($clean === '') {
            return '';
        }
        $normalized = str_replace('\\', '/', $clean);
        $normalized = preg_replace('#/+#', '/', $normalized);
        $normalized = strtolower(rtrim($normalized, '/'));

        if (defined('ABSPATH')) {
            $norm_abspath = strtolower(rtrim(str_replace('\\', '/', ABSPATH), '/'));
            if (!empty($norm_abspath) && str_starts_with($normalized, $norm_abspath)) {
                $normalized = ltrim(substr($normalized, strlen($norm_abspath)), '/');
            }
        }

        return $normalized;
    }
}
