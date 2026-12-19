<?php
declare(strict_types=1);
namespace WebCareProScanner\Remediation;

if (!defined('ABSPATH')) {
    exit;
}

class RemediationManager {

    private $backup_dir;

    public function __construct() {
        $uploads = wp_upload_dir();
        if (!empty($uploads['error']) || empty($uploads['basedir'])) {
            $this->backup_dir = '';
            return;
        }
        $base = untrailingslashit($uploads['basedir']);
        // Primary vault: Dot-prefixed protected directory blocked by Nginx /\.(?!well-known).* rules
        $this->backup_dir = $base . '/webcare-pro-security/.backups/remediation';
        $this->ensure_backup_directory();
    }

    /**
     * Ensure backup directory exists and is heavily locked down against public web access.
     */
    private function ensure_backup_directory() {
        if (!is_dir($this->backup_dir)) {
            wp_mkdir_p($this->backup_dir);
        }

        $htaccess = $this->backup_dir . '/.htaccess';
        if (!file_exists($htaccess)) {
            $rules = "# Block all public access\nOptions -Indexes\n<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n<FilesMatch \".*\">\n    <IfModule mod_authz_core.c>\n        Require all denied\n    </IfModule>\n</FilesMatch>\n";
            @file_put_contents($htaccess, $rules);
        }

        $index = $this->backup_dir . '/index.html';
        if (!file_exists($index)) {
            @file_put_contents($index, "<!-- Directory listing disabled. -->");
        }
    }

    /**
     * Automatically strip injected malware headers or webshell wrappers from a legitimate file.
     *
     * @param string $file_path Absolute or relative path to infected file
     * @param int|null $issue_id Optional scan issue ID to mark as repaired
     * @return array Result metadata
     */
    public function strip_malware_injection($file_path, $issue_id = null) {
        $path_validator = \WebCareProScanner\Filesystem\PathValidator::class;
        $candidate = $path_validator::is_absolute_path($file_path) ? $file_path : ABSPATH . $file_path;
        $real_path = str_contains($candidate, "\0") || str_contains($candidate, '://') ? false : realpath($candidate);
        if ($real_path === false || !is_file($real_path)) {
            return ['success' => false, 'message' => __('The target file could not be found.', 'webcare-pro-security')];
        }

        if (!$path_validator::allows_direct_remediation($real_path)) {
            return ['success' => false, 'message' => __('Direct repair of executable or managed files is unavailable. Reinstall the affected component through WordPress or restore it from a trusted host backup.', 'webcare-pro-security')];
        }

        $root = null;
        foreach ($path_validator::get_wordpress_roots() as $candidate_root) {
            if ($path_validator::is_inside_root($real_path, $candidate_root, true)) {
                $root = $candidate_root;
                break;
            }
        }
        if ($root === null) {
            return ['success' => false, 'message' => __('The target is outside configured WordPress directories.', 'webcare-pro-security')];
        }

        $original_content = @file_get_contents($real_path);
        if ($original_content === false || strlen($original_content) === 0) {
            return ['success' => false, 'message' => 'Could not read file content or file is empty.'];
        }

        // Common webshell prepends and obfuscated headers
        $patterns = [
            // 1. eval/assert/base64 wrapper at start of file
            '/\A\s*<\?php\s*(\/\*[\s\S]*?\*\/|\/\/[^\r\n]*[\r\n]+)*\s*@?(eval|assert)\s*\(\s*(base64_decode|gzinflate|gzuncompress)\s*\([\s\S]*?\)\s*\);?\s*(\?>)?/i',

            // 2. Direct eval of POST/GET/REQUEST variable
            '/\A\s*<\?php\s*(\/\*[\s\S]*?\*\/|\/\/[^\r\n]*[\r\n]+)*\s*@?(eval|assert)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)\[[\s\S]*?\]\s*\);?\s*(\?>)?/i',

            // 3. Obfuscated variable assignment followed by eval
            '/\A\s*<\?php\s*(\/\*[\s\S]*?\*\/|\/\/[^\r\n]*[\r\n]+)*\s*\$[a-zA-Z0-9_]{1,16}\s*=\s*[\'"][a-zA-Z0-9_\/+=]{30,}?[\'"];\s*@?(eval|assert)\s*\([\s\S]*?\);?\s*(\?>)?/i',

            // 4. Remote backdoor include at top
            '/\A\s*<\?php\s*(\/\*[\s\S]*?\*\/|\/\/[^\r\n]*[\r\n]+)*\s*@?(include|require|include_once|require_once)\s*\(\s*[\'"]https?:\/\/[\s\S]*?\);?\s*(\?>)?/i',

            // 5. Obfuscated GLOBALS array evaluation at top
            '/\A\s*<\?php\s*(\/\*[\s\S]*?\*\/|\/\/[^\r\n]*[\r\n]+)*\s*\$GLOBALS\[[\'"]_?[a-zA-Z0-9_]+[\'"]\]\s*=\s*Array\([\s\S]*?\);\s*@?eval\([\s\S]*?\);?\s*(\?>)?/i',
        ];

        $cleaned_content = $original_content;
        $stripped_count = 0;
        $matched_snippet = '';

        foreach ($patterns as $pattern) {
            if (preg_match($pattern, $cleaned_content, $matches)) {
                $matched_snippet = substr($matches[0], 0, 150);
                $cleaned_content = preg_replace($pattern, '', $cleaned_content, 1);
                $stripped_count++;
                break;
            }
        }

        // If no strict pattern matched, try generalized top-of-file eval stripping
        if ($stripped_count === 0) {
            if (preg_match('/\A\s*<\?php\s*(@?eval\s*\(|@?assert\s*\(|@?include\s*\(?[\'"]https?:)/i', $original_content)) {
                $cleaned_content = preg_replace('/\A\s*<\?php\s*[\s\S]*?;\s*(\?>)?/i', '', $original_content, 1);
                $stripped_count++;
            }
        }

        if ($stripped_count === 0 || $cleaned_content === $original_content) {
            return [
                'success' => false,
                'message' => 'No recognized prepended webshell wrapper detected at the top of this file. Use Code Diff or Quarantine to inspect and handle manually.',
            ];
        }

        // Ensure file still starts with <?php if it contains remaining PHP code
        $trimmed_cleaned = trim($cleaned_content);
        if (!preg_match('/^<\?(php|=|xml)/i', $trimmed_cleaned) && strpos($trimmed_cleaned, '<?php') !== false) {
            $cleaned_content = "<?php\n" . $trimmed_cleaned;
        }

        // Syntax safety check via tokenization
        if (function_exists('token_get_all')) {
            try {
                $tokens = @token_get_all($cleaned_content);
                if (empty($tokens)) {
                    return ['success' => false, 'message' => 'Sanitization aborted: Tokenizer returned empty structure.'];
                }
            } catch (\ParseError $e) {
                return [
                    'success' => false,
                    'message' => 'Sanitization aborted: Stripping produced a syntax error (' . $e->getMessage() . '). File left unmodified for safety.',
                ];
            }
        }

        // Create safety backup before writing
        $backup_result = $this->create_file_backup($real_path, 'webshell_strip');
        if (!$backup_result['success']) {
            return [
                'success' => false,
                'message' => 'Failed to generate safety backup before modification. Aborting to protect your files.',
            ];
        }

        // Atomically write sanitized content, preventing symlink follower races
        $bytes_written = \WebCareProScanner\Filesystem\PathValidator::safe_atomic_write($real_path, $cleaned_content, $root);
        if (!$bytes_written) {
            return ['success' => false, 'message' => 'Filesystem write permission denied. Could not update file.'];
        }

        // Mark issue as repaired in database
        $this->mark_file_issues_repaired($real_path, $issue_id);

        $orig_size = strlen($original_content);
        $new_size = strlen($cleaned_content);
        $saved_bytes = $orig_size - $new_size;

        return [
            'success'         => true,
            'message'         => sprintf(
                /* translators: %d: number of bytes */
                __('Malware wrapper successfully stripped! Removed %d bytes of injected malicious payload. Safety backup created.', 'webcare-pro-security'),
                $saved_bytes
            ),
            'backup_id'       => $backup_result['backup_id'],
            'original_size'   => size_format($orig_size),
            'cleaned_size'    => size_format($new_size),
            'stripped_bytes'  => $saved_bytes,
            'snippet'         => $matched_snippet,
        ];
    }

    /** Direct replacement of installed packages is reserved for WordPress and the site owner. */
    public function restore_official_plugin_file($file_path, $issue_id = null): array {
        return [
            'success' => false,
            'message' => __('Back up the site, then reinstall the plugin from its trusted publisher in Plugins. Run another scan to verify the result.', 'webcare-pro-security'),
            'redirect_url' => admin_url('plugins.php'),
        ];
    }

    public function restore_official_theme_file($file_path, $issue_id = null): array {
        return [
            'success' => false,
            'message' => __('Save customizations and reinstall the theme from its trusted publisher in Appearance. Run another scan to verify the result.', 'webcare-pro-security'),
            'redirect_url' => admin_url('themes.php'),
        ];
    }

    public function restore_official_core_file($file_path, $issue_id = null): array {
        return (new \WebCareProScanner\Quarantine\CoreRepairManager())->repair_core_file($file_path);
    }

    /**
     * Fix and harden unsafe file or directory permissions to standard WordPress security levels.
     *
     * @param string $file_path
     * @param string|int|null $target_perm Optional target permission octal string (defaults to 0644 for files, 0755 for directories)
     * @param int|null $issue_id
     * @return array
     */
    public function fix_permissions($file_path, $target_perm = null, $issue_id = null) {
        $real_path = realpath($file_path);
        if (!$real_path) {
            $candidate = wp_normalize_path(ABSPATH . ltrim($file_path, '/\\'));
            if (file_exists($candidate)) {
                $real_path = realpath($candidate);
            }
        }
        if (!$real_path || !file_exists($real_path)) {
            return ['success' => false, 'message' => __('Target file does not exist on server.', 'webcare-pro-security')];
        }

        $wp_roots = \WebCareProScanner\Filesystem\PathValidator::get_wordpress_roots();
        $is_wp_config_parent = (realpath(dirname(ABSPATH) . '/wp-config.php') && realpath($real_path) === realpath(dirname(ABSPATH) . '/wp-config.php'));
        if (!\WebCareProScanner\Filesystem\PathValidator::is_inside_any_root($real_path, $wp_roots) && !$is_wp_config_parent) {
            return ['success' => false, 'message' => __('Action Blocked: File is outside WordPress root directory.', 'webcare-pro-security')];
        }

        $is_dir = is_dir($real_path);
        $old_perm = substr(sprintf('%o', fileperms($real_path)), -4);

        if (empty($target_perm)) {
            $is_wp_config = (strtolower(basename($real_path)) === 'wp-config.php');
            $target_perm = $is_wp_config ? '0600' : ($is_dir ? '0755' : '0644');
        }
        $target_perm_str = (string) $target_perm;
        if (strlen($target_perm_str) === 3) {
            $target_perm_str = '0' . $target_perm_str;
        }
        $allowed_modes = $is_dir ? ['0750', '0755'] : ['0600', '0640', '0644'];
        if (is_link($file_path) || !in_array($target_perm_str, $allowed_modes, true)) {
            return ['success' => false, 'message' => __('Action Blocked: Invalid target permission mode or symlink path.', 'webcare-pro-security')];
        }
        $octal_mode = octdec($target_perm_str);

        // Attempt chmod using WP_Filesystem where available
        global $wp_filesystem;
        if (empty($wp_filesystem)) {
            if (!function_exists('WP_Filesystem')) {
                require_once ABSPATH . 'wp-admin/includes/file.php';
            }
            WP_Filesystem();
        }
        if (!empty($wp_filesystem) && method_exists($wp_filesystem, 'chmod')) {
            $changed = $wp_filesystem->chmod($real_path, $octal_mode);
        } else {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            $changed = @chmod($real_path, $octal_mode);
        }
        clearstatcache(true, $real_path);
        $new_perm = substr(sprintf('%o', fileperms($real_path)), -4);

        if (!$changed && $new_perm === $old_perm) {
            return [
                'success'             => false,
                'message'             => sprintf(
                    /* translators: 1: file basename, 2: old permission, 3: target permission */
                    __('Failed to change permissions for %1$s from %2$s to %3$s. Ensure the web server user has sufficient write privileges on this path.', 'webcare-pro-security'),
                    basename($real_path),
                    $old_perm,
                    $target_perm_str
                ),
                'old_permissions'     => $old_perm,
                'current_permissions' => $new_perm,
            ];
        }

        $this->mark_file_issues_repaired($real_path, $issue_id);

        return [
            'success'             => true,
            'message'             => sprintf(
                /* translators: 1: file basename, 2: old permission, 3: new permission */
                __('Permissions successfully hardened for %1$s from %2$s to %3$s.', 'webcare-pro-security'),
                basename($real_path),
                $old_perm,
                $new_perm
            ),
            'old_permissions'     => $old_perm,
            'new_permissions'     => $new_perm,
            'file_path'           => $real_path,
            'relative_path'       => ltrim(str_replace(wp_normalize_path(ABSPATH), '', wp_normalize_path($real_path)), '/'),
        ];
    }

    /**
     * Delete an unrecognized/rogue file or confirmed malware finding.
     * Takes an atomic safety snapshot in WebCare Vault before unlinking to allow recovery.
     *
     * @param string $file_path
     * @param int|null $issue_id
     * @return array
     */
    public function delete_file($file_path, $issue_id = null) {
        global $wpdb;

        $real_path = realpath($file_path);
        if (!$real_path) {
            $candidate = wp_normalize_path(ABSPATH . ltrim($file_path, '/\\'));
            if (file_exists($candidate)) {
                $real_path = realpath($candidate);
            }
        }
        if (is_link($file_path) || !$real_path || !file_exists($real_path) || is_dir($real_path) || is_link($real_path)) {
            return ['success' => false, 'message' => __('Target file does not exist, is a directory, or is a symbolic link.', 'webcare-pro-security')];
        }

        if (is_multisite() && !current_user_can('manage_network')) {
            return ['success' => false, 'message' => __('Multisite network administrator privileges required to delete system files.', 'webcare-pro-security')];
        }

        $wp_roots = \WebCareProScanner\Filesystem\PathValidator::get_wordpress_roots();
        if (!\WebCareProScanner\Filesystem\PathValidator::is_inside_any_root($real_path, $wp_roots)) {
            return ['success' => false, 'message' => __('Action Blocked: File is outside WordPress root directory.', 'webcare-pro-security')];
        }

        $normalized_real = wp_normalize_path($real_path);
        $real_root       = rtrim(wp_normalize_path(realpath(ABSPATH) ?: ABSPATH), '/') . '/';

        // 1. Never allow deleting WebCare Pro's own plugin files (WCP-09)
        if (strpos($normalized_real, '/plugins/webcare-pro-security/') !== false) {
            return ['success' => false, 'message' => __('Action Blocked: Cannot delete WebCare Pro Security plugin files.', 'webcare-pro-security')];
        }

        // 2. Prevent accidental deletion of protected root bootstrap files
        $base_name = strtolower(basename($real_path));
        $protected_files = [
            'wp-config.php', 'wp-settings.php', 'wp-load.php', 'index.php', '.htaccess',
            'wp-blog-header.php', 'wp-login.php', 'wp-cron.php', 'xmlrpc.php', '.user.ini', 'php.ini',
        ];
        if (in_array($base_name, $protected_files, true)) {
            return [
                'success' => false,
                'message' => sprintf(
                    /* translators: %s: file basename */
                    __('Action Blocked: %s is a protected WordPress core system file and cannot be deleted.', 'webcare-pro-security'),
                    $base_name
                ),
            ];
        }

        // 3. Prevent deleting official WordPress Core files inside wp-admin or wp-includes (WCP-09)
        $wp_includes_dir = wp_normalize_path(untrailingslashit(ABSPATH . WPINC)) . '/';
        $wp_admin_dir    = wp_normalize_path(untrailingslashit(ABSPATH . 'wp-admin')) . '/';
        if (strpos($normalized_real, $wp_includes_dir) === 0 || strpos($normalized_real, $wp_admin_dir) === 0) {
            $provider       = new \WebCareProScanner\Integrity\ChecksumProvider();
            $core_checksums = $provider->get_core_checksums();
            $rel_file       = ltrim(str_replace($real_root, '', $normalized_real), '/');
            if (empty($core_checksums) || isset($core_checksums[$rel_file])) {
                return [
                    'success' => false,
                    'message' => sprintf(
                        /* translators: %s: relative core file path */
                        __('Action Blocked: "%s" is inside WordPress core or core checksums are unavailable. Use Repair Core instead of Delete Rogue File.', 'webcare-pro-security'),
                        $rel_file
                    ),
                ];
            }
        }

        // 4. Prevent deleting modified official files that require Auto-Cure restoration (WCP-09)
        if ($issue_id) {
            $issue = \WebCareProScanner\Vault\SqliteVault::getFinding((int) $issue_id);
            $itype = is_array($issue) ? (string) ($issue['type'] ?? '') : '';
            if ($issue && (strpos($itype, 'modified_') === 0 || $itype === 'injected_wp_config')) {
                return [
                    'success' => false,
                    'message' => __('Action Blocked: Modified official files cannot be deleted. Please use Repair/Restore instead.', 'webcare-pro-security'),
                ];
            }
        }

        // 5. Enforce mandatory 14-day safety snapshot in WebCare Vault BEFORE unlinking (WCP-08)
        $backup_res = $this->create_file_backup($real_path, 'delete_rogue_file');
        if (empty($backup_res['success']) || empty($backup_res['backup_id'])) {
            return [
                'success' => false,
                'message' => __('Action Aborted: Could not create the mandatory 14-day safety backup in WebCare Vault. The file was not deleted.', 'webcare-pro-security'),
            ];
        }
        $backup_id = $backup_res['backup_id'];

        // TOCTOU Symlink Replacement Check: verify target has not been substituted with a symlink
        if (is_link($real_path) || is_link($file_path)) {
            return [
                'success' => false,
                'message' => __('Action Aborted: Symlink substitution detected immediately prior to deletion; file left untouched.', 'webcare-pro-security'),
            ];
        }

        // 6. Unlink the file and verify removal (wp_delete_file returns void)
        wp_delete_file($real_path);
        clearstatcache(true, $real_path);

        if (file_exists($real_path)) {
            return [
                'success' => false,
                'message' => sprintf(
                    /* translators: %s: file basename */
                    __('Failed to delete %s. Check server filesystem write permissions.', 'webcare-pro-security'),
                    basename($real_path)
                ),
            ];
        }

        $this->mark_file_issues_repaired($real_path, $issue_id);

        return [
            'success'   => true,
            'message'   => sprintf(
                /* translators: %s: file basename */
                __('Rogue file %s was permanently deleted from your server. A 14-day safety snapshot was retained in WebCare Vault.', 'webcare-pro-security'),
                basename($real_path)
            ),
            'backup_id' => $backup_id,
            'file_path' => $real_path,
        ];
    }

    /** Configuration belongs to the operator, even when the scanner detects debug output. */
    public function disable_wp_debug($file_path = null, $issue_id = null): array {
        return [
            'success' => false,
            'message' => __('Review debug mode with your hosting provider. WebCare Pro leaves wp-config.php unchanged.', 'webcare-pro-security'),
        ];
    }

    /**
     * Create a secure backup of a file prior to remediation.
     *
     * @param string $file_path
     * @param string $action_type
     * @return array Backup metadata
     */
    public function create_file_backup($file_path, $action_type) {
        if ($this->backup_dir === '') {
            return ['success' => false, 'message' => __('Private backup storage is unavailable.', 'webcare-pro-security')];
        }
        $backup_id = 'rem_' . bin2hex(random_bytes(16));
        $filename  = bin2hex(random_bytes(16)) . '.bak';
        $dest_path = $this->backup_dir . '/' . $filename;

        $file_size = (int) @filesize($file_path);
        $sha256    = @hash_file('sha256', $file_path) ?: '';
        if ($sha256 === '') {
            return ['success' => false];
        }


        $vault_res = \WebCareProScanner\Security\SecretVault::encrypt_file_to_vault($file_path, $dest_path);
        if (empty($vault_res['success'])) {
            return ['success' => false, 'error' => $vault_res['error'] ?? 'Backup encryption failed'];
        }

        global $wp_filesystem;
        if (empty($wp_filesystem)) {
            if (!function_exists('WP_Filesystem')) {
                require_once ABSPATH . 'wp-admin/includes/file.php';
            }
            WP_Filesystem();
        }
        if (!empty($wp_filesystem) && method_exists($wp_filesystem, 'chmod')) {
            $wp_filesystem->chmod($dest_path, 0600);
        } else {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($dest_path, 0600);
        }

        $backups = get_option('webcareproscan_remediation_backups', []);
        if (!is_array($backups)) {
            $backups = [];
        }

        $now_ts = time();
        $backups[$backup_id] = [
            'id'             => $backup_id,
            'original_path'  => $file_path,
            'backup_path'    => $dest_path,
            'backup_file'    => $filename,
            'action_type'    => $action_type,
            'created_at'     => current_time('mysql'),
            'created_at_ts'  => $now_ts,
            'expires_at_ts'  => $now_ts + (14 * DAY_IN_SECONDS),
            'size'           => $file_size,
            'sha256'         => $sha256,
        ];

        // Prune expired backups (>14 days old) first; only evict oldest if over 250 entries
        $retention_cutoff = $now_ts - (14 * DAY_IN_SECONDS);
        foreach ($backups as $bid => $bmeta) {
            if ($bid === $backup_id) {
                continue;
            }
            $bts = isset($bmeta['created_at_ts']) ? (int) $bmeta['created_at_ts'] : strtotime((string) ($bmeta['created_at'] ?? ''));
            if ($bts > 0 && $bts < $retention_cutoff) {
                if (!empty($bmeta['backup_path']) && file_exists($bmeta['backup_path'])) {
                    wp_delete_file($bmeta['backup_path']);
                }
                unset($backups[$bid]);
            }
        }

        while (count($backups) > 250) {
            $oldest = array_shift($backups);
            if (!empty($oldest['backup_path']) && file_exists($oldest['backup_path'])) {
                wp_delete_file($oldest['backup_path']);
            }
        }

        update_option('webcareproscan_remediation_backups', $backups, false);

        return ['success' => true, 'backup_id' => $backup_id];
    }

    /**
     * Rollback a remediation action using its backup ID
     */
    public function rollback_remediation($backup_id) {
        $backups = get_option('webcareproscan_remediation_backups', []);
        if (!isset($backups[$backup_id])) {
            return ['success' => false, 'message' => 'Backup record not found.'];
        }

        $record = $backups[$backup_id];
        $backup_path = $record['backup_path'];
        $original_path = $record['original_path'];

        if (!\WebCareProScanner\Filesystem\PathValidator::allows_direct_remediation($original_path)) {
            return ['success' => false, 'message' => __('Restore this file through WordPress or your hosting provider. The backup has been preserved.', 'webcare-pro-security')];
        }
        if (!file_exists($backup_path)) {
            return ['success' => false, 'message' => 'Physical backup file is missing from storage.'];
        }

        // Security boundary check: Ensure original rollback target strictly resides inside ABSPATH and is safe to write
        if (!\WebCareProScanner\Filesystem\PathValidator::is_safe_write_target($original_path, ABSPATH)) {
            return ['success' => false, 'message' => 'Security restriction: Rollback destination resides outside WordPress root directory.'];
        }

        $temp_dest = $original_path . '.webcare_rst_tmp_' . bin2hex(random_bytes(6));
        $dec_res   = \WebCareProScanner\Security\SecretVault::decrypt_vault_to_file($backup_path, $temp_dest, null, true);
        if (empty($dec_res['success'])) {
            if (file_exists($temp_dest)) {
                wp_delete_file($temp_dest);
            }
            return ['success' => false, 'message' => 'Cryptographic decryption failed: ' . ($dec_res['error'] ?? 'Invalid vault key or corrupted backup ciphertext.')];
        }

        // Cryptographic integrity verification: ensure decrypted data matches pre-modification SHA-256
        if (!empty($record['sha256'])) {
            $restored_hash = @hash_file('sha256', $temp_dest);
            if (!hash_equals((string) $record['sha256'], (string) $restored_hash)) {
                wp_delete_file($temp_dest);
                return ['success' => false, 'message' => 'Integrity verification failed: Restored backup content does not match original pre-remediation SHA-256 hash.'];
            }
        }

        // Atomically move restored backup to original path
        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic move of staging file
        if (!@rename($temp_dest, $original_path)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_copy -- Fallback copy when rename across filesystems fails
            if (!@copy($temp_dest, $original_path)) {
                wp_delete_file($temp_dest);
                return ['success' => false, 'message' => 'Could not restore backup to original path. Check write permissions.'];
            }
            wp_delete_file($temp_dest);
        }

        global $wp_filesystem;
        if (empty($wp_filesystem)) {
            if (!function_exists('WP_Filesystem')) {
                require_once ABSPATH . 'wp-admin/includes/file.php';
            }
            WP_Filesystem();
        }
        if (!empty($wp_filesystem) && method_exists($wp_filesystem, 'chmod')) {
            $wp_filesystem->chmod($original_path, 0644);
        } else {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($original_path, 0644);
        }

        if (class_exists('\\WebCareProScanner\\Notifications\\NotificationDispatcher')) {
            \WebCareProScanner\Notifications\NotificationDispatcher::trigger('remediation_transaction_rollback', [
                'severity' => 'warning',
                /* translators: 1: original file basename */
                'message'  => sprintf(__('Remediation rollback completed for "%1$s". File restored from snapshot.', 'webcare-pro-security'), basename($original_path)),
                'details'  => [
                    'Target File' => $original_path,
                    'Backup ID'   => $backup_id,
                    'SHA-256'     => $record['sha256'] ?? 'N/A',
                ],
            ]);
        }

        return [
            'success' => true,
            'message' => "Remediation successfully reverted! File restored from backup {$record['backup_file']}.",
        ];
    }

    /**
     * Retrieve list of remediation backups
     */
    public function get_backups() {
        $backups = get_option('webcareproscan_remediation_backups', []);
        if (!is_array($backups)) {
            return [];
        }
        return array_values(array_reverse($backups));
    }

    /**
     * Mark issue as repaired in database by ID
     */
    private function mark_issue_repaired($issue_id) {
        if (!$issue_id) {
            return;
        }
        \WebCareProScanner\Vault\SqliteVault::updateFinding((int) $issue_id, ['status' => 'repaired']);
    }

    /**
     * Mark issues associated with a file (and/or specific issue_id) as repaired in vault
     *
     * @param string $file_path File path to match
     * @param int|null $issue_id Optional scan issue ID
     */
    private function mark_file_issues_repaired($file_path, $issue_id = null) {
        if ($issue_id) {
            \WebCareProScanner\Vault\SqliteVault::updateFinding((int) $issue_id, ['status' => 'repaired']);
        }

        if (!empty($file_path)) {
            $normalized = wp_normalize_path($file_path);
            \WebCareProScanner\Vault\SqliteVault::updateFindingsWhere(
                ['file_paths' => [(string) $file_path, (string) $normalized], 'status_not' => 'repaired'],
                ['status' => 'repaired']
            );
        }
    }
}
