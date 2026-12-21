<?php
declare(strict_types=1);

namespace WebCareProScanner\Scan;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * ScanVaultManager
 *
 * Enterprise-grade Scan Manifest Vault Engine.
 * Offloads file-level scanner telemetry from MySQL database to isolated,
 * structured JSON files in the WebCare Security Vault.
 *
 * File Naming Standard:
 * {domainname}_scan{scanID}_{date-time}.json
 *
 * Features:
 * - Reduces MySQL table size by 80%-95% (eliminates tens of thousands of scan_files rows).
 * - Collects rich forensic telemetry: full path, symlink detection, symlink target,
 *   file size, SHA-256 hash, octal file permissions, mtime, MIME/extension, and scan status.
 * - Incremental streaming buffer (.jsonl) during scanning batches ensures < 20MB PHP memory overhead.
 * - Atomic finalization into structured JSON upon scan completion.
 * - Built-in tamper prevention (.htaccess, index.php) and automated retention rotation.
 */
class ScanVaultManager {

    const CRON_HOOK = 'webcareproscan_scan_vault_temp_prune';
    const VAULT_FOLDER = 'webcare-pro-security/scan-vault';
    const MAX_HASHABLE_SIZE = 10485760; // 10 MB limit for on-the-fly SHA-256 hashing to protect CPU
    const OPTION_MANIFEST_PREFIX = 'webcareproscan_scan_vault_';
    const OPTION_TEMP_PREFIX = 'webcareproscan_scan_vault_temp_';

    /**
     * Register periodic cleanup for abandoned temporary scan buffers.
     */
    public static function register(): void {
        add_action(self::CRON_HOOK, [__CLASS__, 'prune_stale_temp_buffers']);
        add_action('init', static function (): void {
            if (!wp_next_scheduled(self::CRON_HOOK)) {
                wp_schedule_event(time() + HOUR_IN_SECONDS, 'daily', self::CRON_HOOK);
            }
        }, 20);
    }

    /**
     * Get or create the isolated, hardened scan vault directory.
     *
     * @return string Absolute directory path
     * @throws \RuntimeException
     */
    public static function get_vault_dir(): string {
        $vault = ScanWorkspace::directory('scan-vault');
        if ($vault === null) {
            throw new \RuntimeException('Private scan manifest storage is unavailable.');
        }
        return $vault;
    }

    /**
     * Delete a file owned by the isolated Scan Vault using WordPress filesystem handling.
     *
     * @param string $path Absolute path inside the Scan Vault.
     * @return bool True when the file was removed.
     */
    private static function delete_vault_file(string $path): bool {
        if (!file_exists($path)) {
            return false;
        }

        wp_delete_file($path);
        clearstatcache(true, $path);
        return !file_exists($path) && !is_link($path);
    }

    /**
     * Generate a deterministic, unguessable 24-character HMAC token for a scan ID
     * so vault files on Nginx/IIS/Caddy cannot be enumerated over HTTP.
     */
    public static function get_scan_vault_token(int $scan_id): string {
        $salt = function_exists('wp_salt') ? wp_salt('auth') : (defined('AUTH_KEY') ? AUTH_KEY : 'wcp_scan_vault_key');
        return substr(hash_hmac('sha256', 'wcp_scan_vault_manifest|' . $scan_id . '|' . ABSPATH, $salt), 0, 24);
    }

    /**
     * Get clean, cross-platform filesystem-safe domain name
     */
    public static function get_clean_domain(): string {
        $host = wp_parse_url(home_url(), PHP_URL_HOST);
        if (empty($host)) {
            $host = isset($_SERVER['HTTP_HOST']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_HOST'])) : 'localhost';
        }
        $host = preg_replace('/:[0-9]+$/', '', $host); // strip port
        $clean = preg_replace('/[^a-zA-Z0-9.-]/', '', (string) $host);
        $clean = str_replace('.', '-', strtolower(trim($clean, '.-')));
        return !empty($clean) ? $clean : 'site';
    }

    /**
     * Get path to temporary work buffer file for an in-progress scan.
     * Persists and resolves the active temp filename across WordPress salt rotations.
     */
    public static function get_temp_file_path(int $scan_id): string {
        $dir = self::get_vault_dir();

        // 1. Check persisted active temp filename option (survives mid-scan wp_salt rotation)
        if ($scan_id > 0) {
            $saved_temp = get_option(self::OPTION_TEMP_PREFIX . $scan_id);
            if (!empty($saved_temp) && is_string($saved_temp)) {
                $saved_path = rtrim($dir, '/\\') . '/' . sanitize_file_name($saved_temp);
                if (file_exists($saved_path)) {
                    return $saved_path;
                }
            }

            // 2. Discover any existing tokenized temp file on disk from a prior salt
            $existing_temps = glob(rtrim($dir, '/\\') . "/scan_{$scan_id}_*.temp.jsonl");
            if (!empty($existing_temps)) {
                rsort($existing_temps);
                update_option(self::OPTION_TEMP_PREFIX . $scan_id, basename($existing_temps[0]), false);
                return $existing_temps[0];
            }
        }

        // 3. Generate deterministic HMAC-tokenized temp filename and record reference
        $token = self::get_scan_vault_token($scan_id);
        $filename = "scan_{$scan_id}_{$token}.temp.jsonl";
        if ($scan_id > 0) {
            update_option(self::OPTION_TEMP_PREFIX . $scan_id, $filename, false);
        }
        return rtrim($dir, '/\\') . '/' . $filename;
    }

    /**
     * Generate canonical on-disk manifest filename (with HMAC token) or clean export filename
     */
    public static function get_manifest_filename(int $scan_id, string $datetime_str = '', bool $for_export = false): string {
        $domain = self::get_clean_domain();
        $dt     = !empty($datetime_str) ? $datetime_str : gmdate('Y-m-d_H-i-s');
        if ($for_export) {
            return "{$domain}_scan{$scan_id}_{$dt}.json";
        }
        $token = self::get_scan_vault_token($scan_id);
        return "{$domain}_scan{$scan_id}_{$dt}_{$token}.json";
    }

    /**
     * Locate existing finalized manifest file or active temp work file for a scan ID
     */
    public static function find_manifest_file(int $scan_id): ?string {
        if ($scan_id <= 0) {
            return null;
        }

        try {
            $dir = self::get_vault_dir();
        } catch (\Throwable $e) {
            return null;
        }

        // 1. Check direct finalized option reference
        $saved_filename = get_option(self::OPTION_MANIFEST_PREFIX . $scan_id);
        if (!empty($saved_filename) && is_string($saved_filename)) {
            $path = rtrim($dir, '/\\') . '/' . sanitize_file_name($saved_filename);
            if (file_exists($path)) {
                return $path;
            }
        }

        // 2. Search finalized directory pattern: *_scan{scan_id}_*.json
        $pattern = rtrim($dir, '/\\') . "/*_scan{$scan_id}_*.json";
        $matches = glob($pattern);
        if (!empty($matches)) {
            rsort($matches); // get newest if multiple
            return $matches[0];
        }

        // 3. Check persisted temp buffer option reference (survives salt rotation)
        $saved_temp = get_option(self::OPTION_TEMP_PREFIX . $scan_id);
        if (!empty($saved_temp) && is_string($saved_temp)) {
            $temp_opt_path = rtrim($dir, '/\\') . '/' . sanitize_file_name($saved_temp);
            if (file_exists($temp_opt_path)) {
                return $temp_opt_path;
            }
        }

        // 4. Search any tokenized temp buffer pattern: scan_{scan_id}_*.temp.jsonl
        $temp_matches = glob(rtrim($dir, '/\\') . "/scan_{$scan_id}_*.temp.jsonl");
        if (!empty($temp_matches)) {
            rsort($temp_matches);
            return $temp_matches[0];
        }

        // 5. Legacy fallback: scan_{scan_id}.temp.jsonl
        $legacy_temp = rtrim($dir, '/\\') . "/scan_{$scan_id}.temp.jsonl";
        if (file_exists($legacy_temp)) {
            return $legacy_temp;
        }

        return null;
    }

    /**
     * Append a batch of evaluated file records to the scan's temporary work buffer
     *
     * @param int   $scan_id
     * @param array $files_records Array of items: ['file_path' => ..., 'full_path' => ..., 'file_size' => ..., 'status' => ...]
     * @return bool
     */
    public static function append_batch(int $scan_id, array $files_records): bool {
        if ($scan_id <= 0 || empty($files_records)) {
            return false;
        }

        try {
            $temp_file = self::get_temp_file_path($scan_id);
            $lines = '';
            $now_iso = gmdate('Y-m-d\TH:i:s\Z');
            $abs_base = wp_normalize_path(ABSPATH);

            foreach ($files_records as $rec) {
                $full_path = !empty($rec['full_path']) ? wp_normalize_path($rec['full_path']) : '';
                $rel_path  = !empty($rec['file_path']) ? wp_normalize_path($rec['file_path']) : '';

                if (empty($full_path) && !empty($rel_path)) {
                    $full_path = wp_normalize_path(rtrim($abs_base, '/\\') . '/' . ltrim($rel_path, '/\\'));
                } elseif (empty($rel_path) && !empty($full_path)) {
                    $rel_path = ltrim(str_replace($abs_base, '', $full_path), '/\\');
                }

                $size = isset($rec['file_size']) ? (int) $rec['file_size'] : (@filesize($full_path) ?: 0);
                $exists = file_exists($full_path);

                // Symlink detection & target resolution
                $is_symlink = is_link($full_path);
                $symlink_target = $is_symlink ? @readlink($full_path) : null;

                // File permissions (octal format, e.g. '0644', '0755', '0777')
                $perms = $exists ? substr(sprintf('%o', @fileperms($full_path)), -4) : '0000';

                // Modification timestamps
                $mtime = $exists ? (int) @filemtime($full_path) : 0;
                $mtime_iso = $mtime > 0 ? gmdate('Y-m-d\TH:i:s\Z', $mtime) : null;

                // On-the-fly cryptographic SHA-256 hash for files <= 10MB
                $sha256 = '';
                if ($exists && !$is_symlink && $size > 0 && $size <= self::MAX_HASHABLE_SIZE) {
                    $sha256 = @hash_file('sha256', $full_path) ?: '';
                }

                $ext = strtolower(pathinfo($full_path, PATHINFO_EXTENSION));
                $status = !empty($rec['status']) ? $rec['status'] : 'engine_error';
                $threat_count = isset($rec['threat_count']) ? (int) $rec['threat_count'] : ($status === 'threat' ? 1 : 0);

                $entry = [
                    'path'           => $rel_path,
                    'full_path'      => $full_path,
                    'size'           => $size,
                    'size_human'     => size_format($size, 1),
                    'sha256'         => $sha256,
                    'is_symlink'     => $is_symlink,
                    'symlink_target' => $symlink_target,
                    'perms'          => $perms,
                    'mtime'          => $mtime,
                    'mtime_iso'      => $mtime_iso,
                    'ext'            => $ext,
                    'status'         => $status,
                    'coverage_status' => (string) ($rec['coverage_status'] ?? $status),
                    ...(($rec['token_budget_limited'] ?? false) === true && ($rec['coverage_status'] ?? '') === 'partial'
                        ? ['coverage_reason' => 'token_memory_budget'] : []),
                    ...(($rec['token_size_limited'] ?? false) === true && ($rec['coverage_status'] ?? '') === 'partial'
                        && ($rec['token_budget_limited'] ?? false) !== true
                        ? ['coverage_reason' => 'token_size_limit'] : []),
                    'threat_count'   => $threat_count,
                    'audited_at'     => $now_iso,
                ];

                $encoded = wp_json_encode($entry, JSON_UNESCAPED_SLASHES);
                if ($encoded === false || strlen($encoded) >= self::MAX_RECORD_BYTES) {
                    return false;
                }
                $lines .= $encoded . "\n";
            }

            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Hold an exclusive append lock through failure recovery.
            $stream = @fopen($temp_file, 'c+b');
            if ($stream === false) {
                return false;
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Private manifest contains filesystem inventory.
            @chmod($temp_file, 0600);
            try {
                if (!flock($stream, LOCK_EX | LOCK_NB) || fseek($stream, 0, SEEK_END) !== 0) {
                    return false;
                }
                $offset = ftell($stream);
                if ($offset === false) {
                    return false;
                }
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Append a bounded batch to the private manifest.
                if (@fwrite($stream, $lines) === strlen($lines) && @fflush($stream)) {
                    return true;
                }
                @ftruncate($stream, $offset);
                return false;
            } finally {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Releases the exclusive lock.
                fclose($stream);
            }
        } catch (\Throwable $e) {
            return false;
        }
    }

    private const int MAX_RECORD_BYTES = 65536;
    private const array COVERAGE_COUNTS = [
        'complete_files' => 0, 'partial_files' => 0, 'skipped_files' => 0,
        'error_files' => 0, 'reused_metadata' => 0, 'reused_verified_bytes' => 0,
    ];

    /** Fail the entire publication on a short write. The source journal remains available for retry. */
    private static function write_manifest_chunk($stream, string $bytes): void {
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Bounded streaming write to a private staging file.
        if (@fwrite($stream, $bytes) !== strlen($bytes)) {
            throw new \RuntimeException('Incomplete scan manifest write.');
        }
    }

    /**
     * Finalize the temporary work buffer into the canonical JSON manifest file
     *
     * @param int   $scan_id
     * @param array $scan_summary High-level scan metadata (status, total_files, issues, etc.)
     * @return string Path to finalized manifest file, or empty on failure
     */
    public static function finalize_manifest(int $scan_id, array $scan_summary = []): string {
        if ($scan_id <= 0) {
            return '';
        }

        $out_fp = $in_fp = null;
        $staging = '';
        try {
            $dir = self::get_vault_dir();
            $temp_file = self::get_temp_file_path($scan_id);
            if (is_file($temp_file)) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Lock the private journal until the manifest is published.
                $in_fp = @fopen($temp_file, 'r+b');
                if (!$in_fp || !flock($in_fp, LOCK_EX | LOCK_NB)) {
                    if ($in_fp) {
                        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Release handle when exclusive lock is unavailable.
                        @fclose($in_fp);
                    }
                    return '';
                }
            } elseif ((int) ($scan_summary['total_files'] ?? 0) > 0 || (int) ($scan_summary['scanned_files'] ?? 0) > 0) {
                return '';
            }

            $datetime_str = gmdate('Y-m-d_H-i-s');
            $filename = self::get_manifest_filename($scan_id, $datetime_str);
            $final_file = rtrim($dir, '/\\') . '/' . $filename;
            $tmp_final = $final_file . '.' . bin2hex(random_bytes(8)) . '.building.tmp';

            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
            $out_fp = @fopen($tmp_final, 'xb');
            if (!$out_fp) {
                return '';
            }
            $staging = $tmp_final;
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Restrict the file before writing inventory.
            if (!@chmod($tmp_final, 0600)) {
                return '';
            }

            $site_info = [
                'domain'      => self::get_clean_domain(),
                'site_url'    => home_url(),
                'wp_version'  => get_bloginfo('version'),
                'php_version' => PHP_VERSION,
            ];

            $scan_meta = array_merge([
                'scan_id'          => $scan_id,
                'scan_target'      => $scan_summary['scan_target'] ?? 'plugins_themes',
                'trigger_type'     => $scan_summary['trigger_type'] ?? 'manual',
                'status'           => $scan_summary['status'] ?? 'completed',
                'total_files'      => (int) ($scan_summary['total_files'] ?? 0),
                'scanned_files'    => (int) ($scan_summary['scanned_files'] ?? 0),
                'issues_found'     => (int) ($scan_summary['issues_found'] ?? 0),
                'risk_score'       => (int) ($scan_summary['risk_score'] ?? 0),
                'duration'         => (int) ($scan_summary['duration'] ?? 0),
                'started_at'       => $scan_summary['started_at'] ?? null,
                'completed_at'     => $scan_summary['completed_at'] ?? gmdate('Y-m-d H:i:s'),
            ], $scan_summary);

            $header = [
                'vault_format' => 'WEBCARE_SCAN_MANIFEST_V1',
                'generated_at' => gmdate('Y-m-d\TH:i:s\Z'),
                'site_info'    => $site_info,
                'scan_meta'    => $scan_meta,
            ];

            $header_json = wp_json_encode($header, JSON_UNESCAPED_SLASHES);
            if ($header_json === false) {
                return '';
            }
            // Remove only the outer brace, preserving the closing brace of scan_meta.
            self::write_manifest_chunk($out_fp, substr($header_json, 0, -1) . ",\n  \"files\": [\n");

            $counts = self::COVERAGE_COUNTS + ['token_budget_files' => 0, 'token_size_files' => 0];
            $file_count = $threat_count = 0;
            if (is_resource($in_fp)) {
                while (($line = fgets($in_fp, self::MAX_RECORD_BYTES + 1)) !== false) {
                    if (!str_ends_with($line, "\n")) {
                        return '';
                    }
                    $record = json_decode($line, true, 8, JSON_THROW_ON_ERROR);
                    if (!is_array($record) || !is_string($record['path'] ?? null)) {
                        return '';
                    }
                    $bucket = match ($record['coverage_status'] ?? null) {
                        'complete' => 'complete_files',
                        'partial' => 'partial_files',
                        'skipped_by_policy' => 'skipped_files',
                        'reused_metadata' => 'reused_metadata',
                        'reused_verified_bytes' => 'reused_verified_bytes',
                        default => 'error_files',
                    };
                    $counts[$bucket]++;
                    if ($bucket === 'partial_files' && ($record['coverage_reason'] ?? '') === 'token_memory_budget') {
                        ++$counts['token_budget_files'];
                    } elseif ($bucket === 'partial_files' && ($record['coverage_reason'] ?? '') === 'token_size_limit') {
                        ++$counts['token_size_files'];
                    }
                    if (($record['status'] ?? '') === 'threat') {
                        $threat_count++;
                    }
                    self::write_manifest_chunk($out_fp, ($file_count === 0 ? '    ' : ",\n    ") . rtrim($line));
                    $file_count++;
                }
                if (!feof($in_fp)) {
                    return '';
                }
            }

            $incomplete_engines = 0;
            foreach ($scan_meta['engine_diagnostics'] ?? [] as $engine) {
                if (($engine['status'] ?? '') !== 'completed') {
                    $incomplete_engines++;
                }
            }
            $coverage = wp_json_encode($counts + ['scan_id' => $scan_id, 'incomplete_engines' => $incomplete_engines]);
            if ($coverage === false) {
                return '';
            }
            self::write_manifest_chunk($out_fp, "\n  ],\n  \"files_count\": {$file_count},\n  \"threats_detected_in_files\": {$threat_count},\n  \"coverage\": {$coverage}\n}\n");
            if (!@fflush($out_fp)) {
                return '';
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the complete file before publication.
            if (!@fclose($out_fp)) {
                return '';
            }
            // Move the completed manifest into place through WordPress filesystem handling.
            global $wp_filesystem;
            if (empty($wp_filesystem) && file_exists(ABSPATH . 'wp-admin/includes/file.php')) {
                require_once ABSPATH . 'wp-admin/includes/file.php';
                WP_Filesystem();
            }

            $moved = false;
            if ($wp_filesystem instanceof \WP_Filesystem_Base && $wp_filesystem->method === 'direct') {
                $moved = (bool) $wp_filesystem->move($tmp_final, $final_file, true);
            }

            if (!$moved) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic same-directory finalization fallback when WP_Filesystem direct transport is unavailable.
                $moved = @rename($tmp_final, $final_file);
            }

            if ($moved) {
                $staging = '';
                // Retire only the journal we actually consumed.
                if (file_exists($temp_file)) {
                    self::delete_vault_file($temp_file);
                }
                delete_option(self::OPTION_TEMP_PREFIX . $scan_id);

                // Save reference in options for fast O(1) lookup
                update_option(self::OPTION_MANIFEST_PREFIX . $scan_id, $filename, false);

                // Run automated retention pruning
                self::prune_old_manifests(10, 30);

                return $final_file;
            }

            return '';
        } catch (\Throwable $e) {
            return '';
        } finally {
            foreach ([$in_fp, $out_fp] as $stream) {
                if (is_resource($stream)) {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Release journal and staging handles on every exit.
                    fclose($stream);
                }
            }
            if ($staging !== '') {
                self::delete_vault_file($staging);
            }
        }
    }

    /**
     * Retrieve manifest summary metadata without parsing the entire file into memory
     */
    public static function get_manifest_summary(int $scan_id, bool $count_pending = true): ?array {
        $file = self::find_manifest_file($scan_id);
        if (!$file || !file_exists($file)) {
            return null;
        }

        $filename = basename($file);
        $filesize = @filesize($file) ?: 0;
        $is_temp  = str_ends_with($file, '.temp.jsonl');

        if ($is_temp) {
            return [
                'exists'       => true,
                'is_finalized' => false,
                'filename'     => $filename,
                'file_path'    => $file,
                'file_size'    => $filesize,
                'files_count'  => $count_pending ? self::count_temp_lines($file) : null,
                'generated_at' => date_i18n('Y-m-d H:i:s', @filemtime($file)),
            ];
        }

        // Read only the metadata line and a bounded footer, even for a multi-gigabyte inventory.
        $head = (string) @file_get_contents($file, false, null, 0, 32768);
        $boundary = strpos($head, ",\n  \"files\": [");
        $header = json_decode($boundary === false ? $head : substr($head, 0, $boundary) . '}', true);
        $scan_meta = is_array($header['scan_meta'] ?? null) ? $header['scan_meta'] : [];
        $tail = (string) @file_get_contents($file, false, null, max(0, $filesize - 1024), 1024);
        $footer = strrpos($tail, "\n  ],\n  \"files_count\":");
        $data = $footer === false ? [] : json_decode('{' . substr($tail, $footer + 5), true);
        $files_count = (int) ($data['files_count'] ?? $header['files_count'] ?? 0);
        $coverage = $data['coverage'] ?? [];
        $valid = is_array($coverage) && ($coverage['scan_id'] ?? null) === $scan_id
            && ($scan_meta['scan_id'] ?? null) === $scan_id && ($scan_meta['status'] ?? '') === 'completed'
            && is_int($data['files_count'] ?? null) && $files_count > 0;
        foreach (self::COVERAGE_COUNTS + ['incomplete_engines' => 0, 'token_budget_files' => 0, 'token_size_files' => 0] as $key => $zero) {
            $valid = $valid && is_int($coverage[$key] ?? null) && $coverage[$key] >= $zero;
        }
        $valid = $valid && $coverage['token_budget_files'] + $coverage['token_size_files'] <= $coverage['partial_files']
            && array_sum(array_intersect_key($coverage, self::COVERAGE_COUNTS)) === $files_count;
        return [
            'exists'          => true,
            'is_finalized'    => true,
            'filename'        => $filename,
            'file_path'       => $file,
            'file_size'       => $filesize,
            'file_size_human' => size_format($filesize, 1),
            'files_count'     => $files_count,
            'coverage'        => $valid ? $coverage : null,
            'scan_meta'       => $scan_meta,
            'generated_at'    => date_i18n('Y-m-d H:i:s', @filemtime($file)),
        ];
    }

    /**
     * Retrieve a preview sample of audited files (up to $limit)
     */
    public static function get_manifest_sample(int $scan_id, int $limit = 100): array {
        $file = self::find_manifest_file($scan_id);
        if (!$file || !file_exists($file)) {
            return [];
        }

        $items = [];
        $is_temp = str_ends_with($file, '.temp.jsonl');

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fp = @fopen($file, 'r');
        if (!$fp) {
            return [];
        }

        // Stop on malformed or oversized inventories rather than searching the whole file.
        $limit = min(100, max(0, $limit));
        $remaining = $limit + 4;
        if ($is_temp) {
            while ($remaining-- > 0 && count($items) < $limit && ($line = fgets($fp, self::MAX_RECORD_BYTES + 1)) !== false) {
                $line = trim($line);
                if (!empty($line)) {
                    $dec = json_decode($line, true);
                    if (is_array($dec)) {
                        $items[] = $dec;
                    }
                }
            }
        } else {
            // Finalized JSON: locate "files": [ and extract objects line-by-line
            $in_files_block = false;
            while ($remaining-- > 0 && count($items) < $limit && ($line = fgets($fp, self::MAX_RECORD_BYTES + 12)) !== false) {
                if (!$in_files_block) {
                    if (strpos($line, '"files": [') !== false) {
                        $in_files_block = true;
                    }
                    continue;
                }

                $trimmed = trim($line, " \t\r\n,");
                if ($trimmed === ']' || strpos($trimmed, '"files_count"') !== false) {
                    break;
                }

                if (!empty($trimmed) && str_starts_with($trimmed, '{') && str_ends_with($trimmed, '}')) {
                    $dec = json_decode($trimmed, true);
                    if (is_array($dec)) {
                        $items[] = $dec;
                    }
                }
            }
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
        @fclose($fp);

        return $items;
    }

    /**
     * Query and paginate through audited files directly from the Vault JSON file
     */
    public static function get_manifest_files(int $scan_id, int $page = 1, int $limit = 50, string $status = '', string $search = ''): array {
        $file = self::find_manifest_file($scan_id);
        if (!$file || !file_exists($file)) {
            return [
                'success' => false,
                'message' => 'Manifest not found',
                'files'   => [],
                'total'   => 0,
            ];
        }

        $page = max(1, $page);
        $limit = max(1, min(200, $limit));
        $offset = ($page - 1) * $limit;

        $matched_files = [];
        $total_matched = 0;
        $is_temp = str_ends_with($file, '.temp.jsonl');

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fp = @fopen($file, 'r');
        if (!$fp) {
            return ['success' => false, 'files' => [], 'total' => 0];
        }

        $in_files_block = $is_temp;
        $search_lower = !empty($search) ? strtolower($search) : '';

        while (($line = fgets($fp)) !== false) {
            if (!$in_files_block) {
                if (strpos($line, '"files": [') !== false) {
                    $in_files_block = true;
                }
                continue;
            }

            $trimmed = trim($line, " \t\r\n,");
            if (!$is_temp && ($trimmed === ']' || strpos($trimmed, '"files_count"') !== false)) {
                break;
            }

            if (empty($trimmed) || !str_starts_with($trimmed, '{') || !str_ends_with($trimmed, '}')) {
                continue;
            }

            $entry = json_decode($trimmed, true);
            if (!is_array($entry)) {
                continue;
            }

            // Apply filters
            if (!empty($status) && ($entry['status'] ?? 'clean') !== $status) {
                continue;
            }
            if (!empty($search_lower)) {
                $path = strtolower($entry['path'] ?? '');
                $full = strtolower($entry['full_path'] ?? '');
                if (strpos($path, $search_lower) === false && strpos($full, $search_lower) === false) {
                    continue;
                }
            }

            if ($total_matched >= $offset && count($matched_files) < $limit) {
                $matched_files[] = $entry;
            }

            $total_matched++;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
        @fclose($fp);

        return [
            'success'     => true,
            'files'       => $matched_files,
            'total'       => $total_matched,
            'total_count' => $total_matched,
            'page'        => $page,
            'limit'       => $limit,
            'per_page'    => $limit,
            'total_pages' => max(1, (int) ceil($total_matched / $limit)),
            'source'      => 'scan_vault',
        ];
    }

    /**
     * Retrieve full raw manifest content for direct 1-click download
     */
    public static function get_full_manifest_content(int $scan_id): ?string {
        $file = self::find_manifest_file($scan_id);
        if (!$file || !file_exists($file)) {
            return null;
        }

        $memoryLimit = \WebCareProScanner\Kernel\MemoryGuard::getMemoryLimitBytes();
        $previewBudget = $memoryLimit > 0
            ? max(0, (int) floor($memoryLimit * 0.60) - memory_get_usage(true))
            : 16777216;
        if ($previewBudget < 262144) {
            return null;
        }

        if (str_ends_with($file, '.temp.jsonl')) {
            $parsed_files = [];
            $rowLimit = 1000;
            $stream_res   = \WebCareProScanner\Core\StreamIoHelper::iterate_lines(
                $file,
                static function (string $l) use (&$parsed_files, $rowLimit): bool {
                    $dec = json_decode($l, true);
                    if (is_array($dec)) {
                        $parsed_files[] = $dec;
                    }
                    return count($parsed_files) < $rowLimit;
                },
                min(524288, intdiv($previewBudget, 16))
            );

            return (string) wp_json_encode([
                'vault_format' => 'WEBCARE_SCAN_MANIFEST_V1_IN_PROGRESS',
                'scan_id'      => $scan_id,
                'files_count'  => count($parsed_files),
                'truncated'    => !empty($stream_res['truncated']) || count($parsed_files) >= $rowLimit,
                'files'        => $parsed_files,
            ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        }

        $bounded = \WebCareProScanner\Core\StreamIoHelper::read_bounded_prefix($file, min(16777216, intdiv($previewBudget, 4)));
        return $bounded['error'] || $bounded['truncated'] || $bounded['content'] === '' ? null : $bounded['content'];
    }

    /**
     * Delete all manifest and temp files associated with a specific scan ID
     */
    public static function delete_manifest(int $scan_id): bool {
        if ($scan_id <= 0) {
            return false;
        }

        try {
            $dir = self::get_vault_dir();
            $deleted = false;

            // Delete matching JSON files
            $pattern = rtrim($dir, '/\\') . "/*_scan{$scan_id}_*.json";
            foreach (glob($pattern) ?: [] as $f) {
                if (self::delete_vault_file($f)) {
                    $deleted = true;
                }
            }

            // Delete matching temp buffer(s) (current, salt-rotated, and legacy)
            foreach (glob(rtrim($dir, '/\\') . "/scan_{$scan_id}_*.temp.jsonl") ?: [] as $tf) {
                if (self::delete_vault_file($tf)) {
                    $deleted = true;
                }
            }
            $legacy_temp = rtrim($dir, '/\\') . "/scan_{$scan_id}.temp.jsonl";
            if (file_exists($legacy_temp)) {
                $deleted = self::delete_vault_file($legacy_temp) || $deleted;
            }

            delete_option(self::OPTION_TEMP_PREFIX . $scan_id);
            delete_option(self::OPTION_MANIFEST_PREFIX . $scan_id);
            return $deleted;
        } catch (\Throwable $e) {
            return false;
        }
    }

    /**
     * Clear historical scan manifests, preserving actively running scans
     */
    public static function clear_historical_manifests(array $preserved_scan_ids = []): int {
        try {
            $dir = self::get_vault_dir();
            $count = 0;
            $preserved_lookup = array_flip(array_map('intval', $preserved_scan_ids));

            foreach (glob(rtrim($dir, '/\\') . '/*.json*') ?: [] as $f) {
                if (basename($f) === 'index.php') {
                    continue;
                }

                $sid = 0;
                // Extract scan_id from filename (e.g. site_scan12_2026-11-18.json, scan_12.temp.jsonl, deep-audit-12.json)
                if (preg_match('/(?:deep-audit-|scan_?)([0-9]+)/i', basename($f), $m)) {
                    $sid = (int) $m[1];
                    if (isset($preserved_lookup[$sid])) {
                        continue; // Preserve active scan
                    }
                }

                if (self::delete_vault_file($f)) {
                    $count++;
                    if ($sid > 0) {
                        delete_option(self::OPTION_MANIFEST_PREFIX . $sid);
                        delete_option(self::OPTION_TEMP_PREFIX . $sid);
                    }
                }
            }

            return $count;
        } catch (\Throwable $e) {
            return 0;
        }
    }

    /**
     * Clear 100% of scan manifests in vault
     */
    public static function clear_all_manifests(): int {
        try {
            $dir = self::get_vault_dir();
            $count = 0;
            foreach (glob(rtrim($dir, '/\\') . '/*.json*') ?: [] as $f) {
                if (basename($f) === 'index.php') {
                    continue;
                }
                $sid = 0;
                if (preg_match('/(?:deep-audit-|scan_?)([0-9]+)/i', basename($f), $m)) {
                    $sid = (int) $m[1];
                }
                if (self::delete_vault_file($f)) {
                    $count++;
                    if ($sid > 0) {
                        delete_option(self::OPTION_MANIFEST_PREFIX . $sid);
                        delete_option(self::OPTION_TEMP_PREFIX . $sid);
                    }
                }
            }
            return $count;
        } catch (\Throwable $e) {
            return 0;
        }
    }

    /**
     * Remove expired abandoned scan buffers and repair or delete stale option references.
     *
     * @param int $retention_days
     * @return int Number of removed files and options
     */
    public static function prune_stale_temp_buffers(int $retention_days = 30): int {
        global $wpdb;

        try {
            $dir = self::get_vault_dir();
        } catch (\Throwable $e) {
            return 0;
        }

        $retention_days = max(1, min(3650, $retention_days));
        $cutoff = time() - ($retention_days * (defined('DAY_IN_SECONDS') ? DAY_IN_SECONDS : 86400));
        $removed = 0;
        $available_by_scan = [];

        $locked_scan_id = class_exists('\\WebCareProScanner\\Scan\\ScanLock') ? \WebCareProScanner\Scan\ScanLock::get_locked_scan_id() : 0;

        $temp_patterns = [
            rtrim($dir, '/\\') . '/scan_*_*.temp.jsonl',
            rtrim($dir, '/\\') . '/scan_*.temp.jsonl',
        ];
        $matched_files = [];
        foreach ($temp_patterns as $pattern) {
            foreach (glob($pattern) ?: [] as $matched_path) {
                $matched_files[$matched_path] = true;
            }
        }

        foreach (array_keys($matched_files) as $temp_file) {
            $filename = basename($temp_file);
            if (!preg_match('/\Ascan_([1-9][0-9]*)(?:_([a-f0-9]{24}))?\.temp\.jsonl\z/i', $filename, $matches)) {
                continue;
            }

            $scan_id = (int) $matches[1];

            // Active Scan Guard: Never delete buffers belonging to an in-progress scan
            if ($locked_scan_id > 0 && $scan_id === $locked_scan_id) {
                $available_by_scan[$scan_id][] = $temp_file;
                continue;
            }

            $mtime = @filemtime($temp_file);
            if ($mtime !== false && $mtime > 0 && $mtime < $cutoff) {
                wp_delete_file($temp_file);
                clearstatcache(true, $temp_file);
                if (!file_exists($temp_file)) {
                    $removed++;
                    continue;
                }
            }
            $available_by_scan[$scan_id][] = $temp_file;
        }

        foreach (glob($dir . '/deep-audit-*.json*') ?: [] as $checkpoint) {
            if (!preg_match('/\Adeep-audit-([1-9][0-9]*)\.json(?:\.tmp(?:\.[a-f0-9]{12})?)?\z/', basename($checkpoint), $matches) ||
                (int) $matches[1] === $locked_scan_id) {
                continue;
            }

            $modified = @filemtime($checkpoint);
            if ($modified !== false && $modified < $cutoff && !is_link($checkpoint) && self::delete_vault_file($checkpoint)) {
                $removed++;
            }
        }

        if (!isset($wpdb->options) || !method_exists($wpdb, 'prepare') || !method_exists($wpdb, 'esc_like')) {
            return $removed;
        }

        $option_like = $wpdb->esc_like(self::OPTION_TEMP_PREFIX) . '%';
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $option_rows = $wpdb->get_results(
            $wpdb->prepare('SELECT option_name, option_value FROM %i WHERE option_name LIKE %s', $wpdb->options, $option_like),
            ARRAY_A
        );

        foreach ((array) $option_rows as $option_row) {
            $option_name = (string) ($option_row['option_name'] ?? '');
            if (!preg_match('/\A' . preg_quote(self::OPTION_TEMP_PREFIX, '/') . '([1-9][0-9]*)\z/', $option_name, $matches)) {
                continue;
            }

            $scan_id = (int) $matches[1];

            // Never delete or overwrite option for an active scan
            if ($locked_scan_id > 0 && $scan_id === $locked_scan_id) {
                continue;
            }

            $saved_value = maybe_unserialize($option_row['option_value'] ?? '');
            $saved_name = is_string($saved_value) ? basename(sanitize_file_name($saved_value)) : '';
            $available = $available_by_scan[$scan_id] ?? [];
            $saved_path_exists = false;
            foreach ($available as $available_path) {
                if (basename($available_path) === $saved_name) {
                    $saved_path_exists = true;
                    break;
                }
            }

            if ($saved_path_exists) {
                continue;
            }

            if (empty($available)) {
                if (delete_option($option_name)) {
                    $removed++;
                }
                continue;
            }

            usort($available, static function (string $left, string $right): int {
                return ((int) (@filemtime($right) ?: 0)) <=> ((int) (@filemtime($left) ?: 0));
            });
            update_option($option_name, basename($available[0]), false);
        }

        return $removed;
    }

    /**
     * Automated retention pruning: retain newest $keep_count scan manifests and remove files older than $retention_days
     */
    public static function prune_old_manifests(int $keep_count = 10, int $retention_days = 30): int {
        try {
            $dir = self::get_vault_dir();
            $files = glob(rtrim($dir, '/\\') . '/*_scan*.json') ?: [];
            if (empty($files)) {
                return 0;
            }

            // Sort by mtime descending (newest first)
            usort($files, function ($a, $b) {
                return (@filemtime($b) ?: 0) <=> (@filemtime($a) ?: 0);
            });

            $pruned = 0;
            $cutoff = time() - ($retention_days * DAY_IN_SECONDS);
            $locked_scan_id = class_exists(ScanLock::class) ? ScanLock::get_locked_scan_id() : null;

            foreach ($files as $idx => $f) {
                if ($locked_scan_id !== null && preg_match('/_scan([1-9][0-9]*)_/i', basename($f), $m) && (int) $m[1] === $locked_scan_id) {
                    continue;
                }
                $mtime = @filemtime($f) ?: 0;
                // Prune if exceeds keep count or older than cutoff
                if ($idx >= $keep_count || ($mtime > 0 && $mtime < $cutoff)) {
                    if (self::delete_vault_file($f)) {
                        $pruned++;
                        if (preg_match('/_scan([1-9][0-9]*)_/i', basename($f), $m)) {
                            $sid = (int) $m[1];
                            delete_option(self::OPTION_MANIFEST_PREFIX . $sid);
                        }
                    }
                }
            }

            return $pruned;
        } catch (\Throwable $e) {
            return 0;
        }
    }

    /**
     * Helper to count lines in a file
     */
    private static function count_temp_lines(string $path): int {
        if (!file_exists($path)) {
            return 0;
        }
        $count = 0;
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fp = @fopen($path, 'r');
        if ($fp) {
            while (fgets($fp) !== false) {
                $count++;
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($fp);
        }
        return $count;
    }
}
