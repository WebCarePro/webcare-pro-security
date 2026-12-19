<?php
namespace WebCareProScanner\Integrity;

use WebCareProScanner\System\AuditLogger;
use WebCareProScanner\Filesystem\PathValidator;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * LocalSnapshotManager
 *
 * "Time-Machine" Local File & Snapshot Diff Engine:
 * Creates compressed, read-only baseline snapshots of custom client plugins,
 * child themes, and premium extensions outside the webroot.
 *
 * If an attacker or compromised credential injects webshell backdoors or alters code,
 * the administrator can visually inspect a side-by-side diff against the verified
 * local baseline and perform 1-click atomic restoration.
 */
class LocalSnapshotManager {

    public const OPTION_SNAPSHOTS = 'webcareproscan_local_snapshots';
    public const MAX_FILE_SIZE    = 2097152;  // 2MB max per single code file
    public const MAX_TOTAL_BYTES  = 52428800; // 50MB max uncompressed snapshot payload
    public const MAX_FILE_COUNT   = 2000;     // Max tracked files per snapshot
    public const MAX_ARCHIVE_RAW  = 67108864; // 64MB max decompressed JSON bytes

    /**
     * Get or create the isolated snapshot storage directory.
     *
     * @return string
     */
    public static function get_storage_dir(): string {
        if (class_exists(\WebCareProScanner\Vault\VaultLocator::class)) {
            $base = \WebCareProScanner\Vault\VaultLocator::resolveRoot();
            $dir  = rtrim(wp_normalize_path($base), '/') . '/snapshots';
        } else {
            $uploads = wp_upload_dir();
            $dir = untrailingslashit(wp_normalize_path((string) $uploads['basedir'])) . '/webcare-pro-security/.snapshots';
        }

        if (!is_dir($dir)) {
            wp_mkdir_p($dir);
        }
        if (is_dir($dir) && !is_link($dir)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($dir, 0750);
            $htaccess = $dir . '/.htaccess';
            if (!file_exists($htaccess)) {
                @file_put_contents($htaccess, "# WebCare Pro Security: Deny public access\nOptions -Indexes\n<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n    Deny from all\n</IfModule>\n");
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
                @chmod($htaccess, 0600);
            }
            $webconfig = $dir . '/web.config';
            if (!file_exists($webconfig)) {
                @file_put_contents($webconfig, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<configuration><system.webServer><authorization><deny users=\"*\" /></authorization></system.webServer></configuration>\n");
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
                @chmod($webconfig, 0600);
            }
            $index = $dir . '/index.html';
            if (!file_exists($index)) {
                @file_put_contents($index, '<!-- Directory listing disabled. -->');
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
                @chmod($index, 0600);
            }
        }

        return $dir;
    }

    /**
     * Validate a relative target path strictly inside ABSPATH without traversal or symlinks.
     */
    private static function resolve_safe_abs_path(string $rel_path, bool $must_exist = true): ?array {
        if ($rel_path === '' || str_contains($rel_path, "\0") || str_contains($rel_path, '\\')) {
            return null;
        }
        $clean_rel = ltrim(wp_normalize_path($rel_path), '/');
        if ($clean_rel === '' || $clean_rel === '.' || $clean_rel === '/') {
            return null;
        }
        foreach (explode('/', $clean_rel) as $segment) {
            if ($segment === '..' || $segment === '.') {
                return null;
            }
        }
        $root_real = realpath(ABSPATH);
        if (!is_string($root_real) || $root_real === '') {
            return null;
        }
        $root_norm = rtrim(wp_normalize_path($root_real), '/');
        $candidate = $root_norm . '/' . $clean_rel;
        if (is_link($candidate)) {
            return null;
        }
        if ($must_exist) {
            $real = realpath($candidate);
            if (!is_string($real) || is_link($candidate) || !PathValidator::is_inside_root($real, $root_norm)) {
                return null;
            }
            return ['rel' => $clean_rel, 'abs' => wp_normalize_path($real), 'root' => $root_norm];
        }
        // For writes where target may not yet exist, verify the nearest existing ancestor inside ABSPATH.
        $check = dirname($candidate);
        while (!file_exists($check)) {
            $parent = dirname($check);
            if ($parent === $check) {
                return null;
            }
            $check = $parent;
        }
        $real_ancestor = realpath($check);
        if (!is_string($real_ancestor) || !PathValidator::is_inside_root($real_ancestor, $root_norm)) {
            return null;
        }
        if (file_exists($candidate)) {
            $real = realpath($candidate);
            if (!is_string($real) || !PathValidator::is_inside_root($real, $root_norm)) {
                return null;
            }
        }
        return ['rel' => $clean_rel, 'abs' => $candidate, 'root' => $root_norm];
    }

    /**
     * Resolve a snapshot archive filename strictly inside snapshot storage.
     */
    private static function resolve_safe_archive_path(string $storage_dir, string $archive_filename): ?string {
        $base = basename(str_replace('\\', '/', $archive_filename));
        if ($base === '' || $base !== $archive_filename || !preg_match('/^snap_[A-Za-z0-9_]+\.snap\.gz$/', $base)) {
            return null;
        }
        $storage_real = realpath($storage_dir);
        if (!is_string($storage_real) || $storage_real === '') {
            return null;
        }
        $path = wp_normalize_path($storage_real) . '/' . $base;
        if (is_link($path)) {
            return null;
        }
        if (!PathValidator::is_inside_root($path, wp_normalize_path($storage_real))) {
            return null;
        }
        return $path;
    }

    /**
     * Create a verified baseline snapshot of a specific directory or file.
     *
     * @param string $target_rel_path Target path relative to ABSPATH (e.g. 'wp-content/themes/my-theme')
     * @param string $label           Human-readable descriptor (e.g. 'Pre-Update Baseline')
     * @return array
     */
    public static function create_snapshot(string $target_rel_path, string $label = ''): array {
        $resolved = self::resolve_safe_abs_path(sanitize_text_field($target_rel_path), true);
        if ($resolved === null) {
            return [
                'success' => false,
                'message' => esc_html__('Target path is invalid, outside WordPress root, a symlink, or does not exist on disk.', 'webcare-pro-security'),
            ];
        }
        $clean_rel = $resolved['rel'];
        $full_path = $resolved['abs'];
        $root_norm = $resolved['root'];

        $snapshot_id = 'snap_' . gmdate('Ymd_His') . '_' . bin2hex(random_bytes(4));
        $storage_dir = self::get_storage_dir();

        $manifest = [];
        $file_payloads = [];
        $total_bytes = 0;
        $file_count = 0;

        if (is_file($full_path)) {
            $size = @filesize($full_path);
            if (is_int($size) && $size <= self::MAX_FILE_SIZE) {
                $content = @file_get_contents($full_path, false, null, 0, self::MAX_FILE_SIZE + 1);
                if (is_string($content) && strlen($content) <= self::MAX_FILE_SIZE) {
                    $hash = hash('sha256', $content);
                    $manifest[$clean_rel] = [
                        'rel_path' => $clean_rel,
                        'size'     => strlen($content),
                        'sha256'   => $hash,
                        'mtime'    => filemtime($full_path) ?: time(),
                    ];
                    $file_payloads[$clean_rel] = base64_encode($content);
                    $total_bytes += strlen($content);
                    $file_count++;
                }
            }
        } else {
            // Recursive directory traversal (no symlink following, bounded RAM/file count)
            try {
                $dir_iter = new \RecursiveDirectoryIterator($full_path, \RecursiveDirectoryIterator::SKIP_DOTS);
                $filter = new \RecursiveCallbackFilterIterator($dir_iter, function ($current) {
                    if ($current->isLink()) {
                        return false;
                    }
                    if ($current->isDir()) {
                        $name = $current->getFilename();
                        if (in_array($name, ['.git', '.svn', 'node_modules', 'cache', '.webcare-quarantine'], true)) {
                            return false;
                        }
                    }
                    return true;
                });
                $iterator = new \RecursiveIteratorIterator($filter, \RecursiveIteratorIterator::SELF_FIRST);

                foreach ($iterator as $item) {
                    if ($item->isLink() || !$item->isFile()) {
                        continue;
                    }
                    if ($file_count >= self::MAX_FILE_COUNT || $total_bytes >= self::MAX_TOTAL_BYTES) {
                        break;
                    }
                    $p = wp_normalize_path($item->getPathname());
                    $real_p = realpath($p);
                    if (!is_string($real_p) || !PathValidator::is_inside_root($real_p, $root_norm)) {
                        continue;
                    }
                    $size = (int) $item->getSize();

                    // Only snapshot code and config files under size cap
                    $ext = strtolower($item->getExtension());
                    if (!in_array($ext, ['php', 'js', 'css', 'json', 'htaccess', 'ini', 'html', 'txt', 'svg'], true)) {
                        continue;
                    }
                    if ($size > self::MAX_FILE_SIZE || ($total_bytes + $size) > self::MAX_TOTAL_BYTES) {
                        continue;
                    }

                    $rel = ltrim(substr(wp_normalize_path($real_p), strlen($root_norm)), '/');
                    $content = @file_get_contents($real_p, false, null, 0, self::MAX_FILE_SIZE + 1);
                    if (is_string($content) && strlen($content) <= self::MAX_FILE_SIZE) {
                        $hash = hash('sha256', $content);
                        $manifest[$rel] = [
                            'rel_path' => $rel,
                            'size'     => strlen($content),
                            'sha256'   => $hash,
                            'mtime'    => (int) $item->getMTime(),
                        ];
                        $file_payloads[$rel] = base64_encode($content);
                        $total_bytes += strlen($content);
                        $file_count++;
                    }
                }
            } catch (\Throwable $e) {
                return [
                    'success' => false,
                    'message' => sprintf(
                        /* translators: %s: error message */
                        esc_html__('Failed to traverse directory: %s', 'webcare-pro-security'),
                        $e->getMessage()
                    ),
                ];
            }
        }

        if ($file_count === 0) {
            return [
                'success' => false,
                'message' => esc_html__('No suitable code files found to snapshot in the specified path.', 'webcare-pro-security'),
            ];
        }

        // Package into compressed archive payload
        $archive_data = [
            'version'     => 1,
            'snapshot_id' => $snapshot_id,
            'target_rel'  => $clean_rel,
            'label'       => sanitize_text_field($label ?: basename($clean_rel)),
            'created_at'  => current_time('mysql'),
            'file_count'  => $file_count,
            'total_bytes' => $total_bytes,
            'manifest'    => $manifest,
            'files'       => $file_payloads,
        ];

        $json_str = wp_json_encode($archive_data);
        $compressed = gzencode($json_str, 9);
        if ($compressed === false) {
            $compressed = $json_str; // Fallback to raw json if gz not available
        }

        $archive_filename = $snapshot_id . '.snap.gz';
        $archive_file = $storage_dir . '/' . $archive_filename;
        $tmp_file = $archive_file . '.tmp.' . bin2hex(random_bytes(4));

        if (@file_put_contents($tmp_file, $compressed, LOCK_EX) === false) {
            return [
                'success' => false,
                'message' => esc_html__('Failed to write compressed snapshot to storage vault.', 'webcare-pro-security'),
            ];
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($tmp_file, 0600);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename
        if (!@rename($tmp_file, $archive_file)) {
            wp_delete_file($tmp_file);
            return [
                'success' => false,
                'message' => esc_html__('Failed to finalize compressed snapshot in storage vault.', 'webcare-pro-security'),
            ];
        }

        // Record snapshot metadata in options
        $snapshots = get_option(self::OPTION_SNAPSHOTS, []);
        if (!is_array($snapshots)) {
            $snapshots = [];
        }

        $snapshots[$snapshot_id] = [
            'id'             => $snapshot_id,
            'label'          => sanitize_text_field($label ?: basename($clean_rel)),
            'target_rel'     => $clean_rel,
            'created_at'     => current_time('mysql'),
            'timestamp'      => time(),
            'file_count'     => $file_count,
            'archive_bytes'  => strlen($compressed),
            'archive_formatted' => size_format(strlen($compressed)),
            'raw_bytes'      => $total_bytes,
            'raw_formatted'  => size_format($total_bytes),
            'archive_file'   => $archive_filename,
        ];

        update_option(self::OPTION_SNAPSHOTS, $snapshots, false);

        AuditLogger::log(
            'snapshot_created',
            sprintf('Time-Machine baseline snapshot "%s" created for "%s" (%d files, %s).', $snapshots[$snapshot_id]['label'], $clean_rel, $file_count, size_format(strlen($compressed)))
        );

        return [
            'success'     => true,
            'snapshot_id' => $snapshot_id,
            'file_count'  => $file_count,
            'size'        => size_format(strlen($compressed)),
            'message'     => sprintf(
                /* translators: 1: label, 2: file count */
                esc_html__('Baseline snapshot "%1$s" successfully created with %2$d tracked files.', 'webcare-pro-security'),
                $snapshots[$snapshot_id]['label'],
                $file_count
            ),
        ];
    }

    /**
     * List all recorded baseline snapshots.
     *
     * @return array
     */
    public static function list_snapshots(): array {
        $snapshots = get_option(self::OPTION_SNAPSHOTS, []);
        if (!is_array($snapshots)) {
            $snapshots = [];
        }

        // Verify physical file exists on disk
        $storage_dir = self::get_storage_dir();
        $verified = [];

        foreach ($snapshots as $id => $snap) {
            $f = $storage_dir . '/' . ($snap['archive_file'] ?? '');
            if (file_exists($f)) {
                $verified[] = $snap;
            }
        }

        usort($verified, fn($a, $b) => ($b['timestamp'] ?? 0) <=> ($a['timestamp'] ?? 0));

        return [
            'success'   => true,
            'total'     => count($verified),
            'snapshots' => $verified,
        ];
    }

    /**
     * Compare live disk files against snapshot baseline manifest.
     * Identifies modified, added (injected), and deleted files.
     *
     * @param string $snapshot_id
     * @return array
     */
    public static function compare_snapshot(string $snapshot_id): array {
        $archive_data = self::load_snapshot_archive($snapshot_id);
        if (!$archive_data) {
            return [
                'success' => false,
                'message' => esc_html__('Snapshot archive could not be read or is corrupted.', 'webcare-pro-security'),
            ];
        }

        $manifest = $archive_data['manifest'] ?? [];
        $target_rel = $archive_data['target_rel'] ?? '';
        $root = wp_normalize_path(ABSPATH);
        $full_target = $root . $target_rel;

        $modified = [];
        $clean    = [];
        $deleted  = [];
        $added    = [];

        // Check manifest files against disk
        foreach ($manifest as $rel => $info) {
            $live_path = $root . $rel;
            if (!file_exists($live_path)) {
                $deleted[] = [
                    'rel_path' => $rel,
                    'status'   => 'deleted',
                    'original_size' => $info['size'],
                ];
                continue;
            }

            $live_content = @file_get_contents($live_path);
            if ($live_content === false) {
                continue;
            }

            $live_hash = hash('sha256', $live_content);
            if (hash_equals($info['sha256'], $live_hash)) {
                $clean[] = [
                    'rel_path' => $rel,
                    'status'   => 'clean',
                    'size'     => strlen($live_content),
                ];
            } else {
                $modified[] = [
                    'rel_path'     => $rel,
                    'status'       => 'modified',
                    'live_size'    => strlen($live_content),
                    'snapshot_size'=> $info['size'],
                    'live_mtime'   => filemtime($live_path) ?: time(),
                ];
            }
        }

        // Check for newly added files on disk not present in snapshot
        if (is_dir($full_target)) {
            try {
                $dir_iter = new \RecursiveDirectoryIterator($full_target, \RecursiveDirectoryIterator::SKIP_DOTS);
                $filter = new \RecursiveCallbackFilterIterator($dir_iter, function ($current) {
                    if ($current->isDir()) {
                        $name = $current->getFilename();
                        if (in_array($name, ['.git', '.svn', 'node_modules', 'cache'], true)) {
                            return false;
                        }
                    }
                    return true;
                });
                $iterator = new \RecursiveIteratorIterator($filter, \RecursiveIteratorIterator::SELF_FIRST);

                foreach ($iterator as $item) {
                    if ($item->isFile()) {
                        $p = wp_normalize_path($item->getPathname());
                        $rel = ltrim(str_replace($root, '', $p), '/');

                        if (!isset($manifest[$rel])) {
                            $ext = strtolower($item->getExtension());
                            if (in_array($ext, ['php', 'js', 'css', 'json', 'htaccess', 'ini', 'html', 'txt'], true)) {
                                $added[] = [
                                    'rel_path'   => $rel,
                                    'status'     => 'added_untracked',
                                    'size'       => (int) $item->getSize(),
                                    'live_mtime' => (int) $item->getMTime(),
                                ];
                            }
                        }
                    }
                }
            } catch (\Throwable $e) {
                // Ignore traversal error
            }
        }

        $is_identical = (count($modified) === 0 && count($deleted) === 0 && count($added) === 0);

        return [
            'success'      => true,
            'snapshot_id'  => $snapshot_id,
            'label'        => $archive_data['label'] ?? '',
            'target_rel'   => $target_rel,
            'is_identical' => $is_identical,
            'counts'       => [
                'clean'    => count($clean),
                'modified' => count($modified),
                'deleted'  => count($deleted),
                'added'    => count($added),
            ],
            'modified'     => $modified,
            'deleted'      => $deleted,
            'added'        => $added,
        ];
    }

    /**
     * Retrieve file content from snapshot archive and live disk for visual Myers diff.
     *
     * @param string $snapshot_id
     * @param string $rel_path
     * @return array
     */
    public static function get_file_diff(string $snapshot_id, string $rel_path): array {
        $archive_data = self::load_snapshot_archive($snapshot_id);
        if (!$archive_data) {
            return [
                'success' => false,
                'message' => esc_html__('Snapshot archive not found.', 'webcare-pro-security'),
            ];
        }

        $resolved = self::resolve_safe_abs_path(sanitize_text_field($rel_path), false);
        if ($resolved === null) {
            return [
                'success' => false,
                'message' => esc_html__('Invalid target path outside WordPress root.', 'webcare-pro-security'),
            ];
        }
        $clean_rel = $resolved['rel'];
        $encoded_original = $archive_data['files'][$clean_rel] ?? null;
        if (!is_string($encoded_original)) {
            return [
                'success' => false,
                'message' => esc_html__('Target file is not present in this snapshot baseline.', 'webcare-pro-security'),
            ];
        }

        $decoded = base64_decode($encoded_original, true);
        $original_content = is_string($decoded) ? $decoded : '';

        $live_path = $resolved['abs'];
        $live_content = (is_file($live_path) && !is_link($live_path)) ? (@file_get_contents($live_path, false, null, 0, self::MAX_FILE_SIZE + 1) ?: '') : '';

        return [
            'success'          => true,
            'rel_path'         => $clean_rel,
            'snapshot_id'      => $snapshot_id,
            'original_content' => $original_content,
            'live_content'     => $live_content,
            'is_modified'      => !hash_equals(hash('sha256', $original_content), hash('sha256', $live_content)),
        ];
    }

    /**
     * Restore an individual file from snapshot archive to disk.
     *
     * @param string $snapshot_id
     * @param string $rel_path
     * @return array
     */
    public static function restore_file(string $snapshot_id, string $rel_path): array {
        $is_cli_or_cron = (defined('WP_CLI') && WP_CLI) || (defined('DOING_CRON') && DOING_CRON);
        if (!current_user_can('manage_options') && !$is_cli_or_cron) {
            return ['success' => false, 'message' => esc_html__('Access Denied: manage_options capability required.', 'webcare-pro-security')];
        }
        $archive_data = self::load_snapshot_archive($snapshot_id);
        if (!$archive_data) {
            return ['success' => false, 'message' => esc_html__('Snapshot archive not found.', 'webcare-pro-security')];
        }

        $resolved = self::resolve_safe_abs_path(sanitize_text_field($rel_path), false);
        if ($resolved === null) {
            return ['success' => false, 'message' => esc_html__('Invalid target path outside WordPress root or symlink.', 'webcare-pro-security')];
        }
        $clean_rel = $resolved['rel'];
        $live_path = $resolved['abs'];
        if (!PathValidator::allows_direct_remediation($live_path)) {
            return ['success' => false, 'message' => esc_html__('Direct overwrite of this protected file path is not allowed.', 'webcare-pro-security')];
        }

        $encoded = $archive_data['files'][$clean_rel] ?? null;
        $expected_sha256 = (string) ($archive_data['manifest'][$clean_rel]['sha256'] ?? '');

        if (!is_string($encoded) || !preg_match('/^[a-f0-9]{64}$/', $expected_sha256)) {
            return ['success' => false, 'message' => esc_html__('Target file or integrity digest is missing in this snapshot baseline.', 'webcare-pro-security')];
        }

        $content = base64_decode($encoded, true);
        if (!is_string($content) || !hash_equals($expected_sha256, hash('sha256', $content))) {
            return ['success' => false, 'message' => esc_html__('Snapshot integrity verification failed; restore aborted.', 'webcare-pro-security')];
        }

        $parent = dirname($live_path);
        if (!is_dir($parent)) {
            wp_mkdir_p($parent);
        }
        $parent_real = realpath($parent);
        if (!is_string($parent_real) || !PathValidator::is_inside_root($parent_real, $resolved['root'])) {
            return ['success' => false, 'message' => esc_html__('Target parent directory resolves outside WordPress root.', 'webcare-pro-security')];
        }

        $target_atomic = rtrim(wp_normalize_path($parent_real), '/') . '/' . basename($live_path);
        $tmp_path = $target_atomic . '.wcp-restore-' . bin2hex(random_bytes(4));
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents, PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected -- Atomic restore of SHA-256 verified baseline file.
        $written = (@file_put_contents($tmp_path, $content, LOCK_EX) !== false);
        if ($written) {
            $mode = defined('FS_CHMOD_FILE') ? FS_CHMOD_FILE : 0644;
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($tmp_path, $mode);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename
            if (!@rename($tmp_path, $target_atomic)) {
                wp_delete_file($tmp_path);
                $written = false;
            }
        }

        if (!$written) {
            return ['success' => false, 'message' => esc_html__('Permission denied writing file to disk.', 'webcare-pro-security')];
        }

        AuditLogger::log(
            'snapshot_file_restored',
            sprintf('File "%s" atomically restored from baseline snapshot %s.', $clean_rel, $snapshot_id)
        );

        return [
            'success' => true,
            'message' => sprintf(
                /* translators: %s: relative file path */
                esc_html__('File "%s" successfully restored to baseline state.', 'webcare-pro-security'),
                $clean_rel
            ),
        ];
    }

    /**
     * Delete a snapshot archive and remove its metadata.
     *
     * @param string $snapshot_id
     * @return bool
     */
    public static function delete_snapshot(string $snapshot_id): bool {
        $snapshots = get_option(self::OPTION_SNAPSHOTS, []);
        if (!is_array($snapshots) || !isset($snapshots[$snapshot_id])) {
            return false;
        }

        $storage_dir = self::get_storage_dir();
        $file = self::resolve_safe_archive_path($storage_dir, (string) ($snapshots[$snapshot_id]['archive_file'] ?? ''));

        if ($file !== null && file_exists($file)) {
            wp_delete_file($file);
        }

        unset($snapshots[$snapshot_id]);
        update_option(self::OPTION_SNAPSHOTS, $snapshots, false);

        AuditLogger::log('snapshot_deleted', sprintf('Baseline snapshot "%s" deleted.', $snapshot_id));

        return true;
    }

    /**
     * Helper to load and decompress a snapshot archive.
     *
     * @param string $snapshot_id
     * @return array|null
     */
    private static function load_snapshot_archive(string $snapshot_id): ?array {
        $snapshots = get_option(self::OPTION_SNAPSHOTS, []);
        if (!is_array($snapshots) || !isset($snapshots[$snapshot_id])) {
            return null;
        }

        $storage_dir = self::get_storage_dir();
        $archive_file = self::resolve_safe_archive_path($storage_dir, (string) ($snapshots[$snapshot_id]['archive_file'] ?? ''));

        if ($archive_file === null || !file_exists($archive_file)) {
            return null;
        }

        $raw = @file_get_contents($archive_file, false, null, 0, self::MAX_ARCHIVE_RAW + 1);
        if (!is_string($raw) || strlen($raw) > self::MAX_ARCHIVE_RAW) {
            return null;
        }

        // Bounded gzdecode to prevent gzip bomb OOM
        $json = @gzdecode($raw, self::MAX_ARCHIVE_RAW);
        if ($json === false) {
            $json = $raw;
        }

        $data = json_decode($json, true);
        return is_array($data) ? $data : null;
    }
}
