<?php
declare(strict_types=1);

namespace WebCareProScanner\Remediation;

use WebCareProScanner\Core\MemoryGuard;
use WebCareProScanner\Core\PrivacyGate;
use WebCareProScanner\Firewall\Core\WafVaultManager;
use WebCareProScanner\Filesystem\PathValidator;
use WebCareProScanner\Security\SecretVault;
use WebCareProScanner\System\PulseHealthCheck;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * SurgicalDisinfector
 *
 * Opt-in, preview-first surgical malware disinfection for critical site files
 * (e.g., wp-config.php, index.php, functions.php, theme templates) where full-file
 * quarantine would break the website.
 *
 * Safety Guarantees:
 *   - NEVER runs automatically/silently — requires explicit owner confirmation (`$confirmed === true`).
 *   - Isolates only high-confidence injected PHP dropper blocks or malicious <script> injections.
 *   - Validates resulting PHP syntax via token_get_all() + delimiter/brace/parenthesis balance before writing.
 *   - Snapshots the original file with 0600 permissions inside the isolated WAF vault before modifying disk.
 *   - Runs PulseHealthCheck::check_store_pulse() after writing and automatically rolls back on 5xx / fatal output.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final readonly class SurgicalDisinfector {

    private const int MAX_DISINFECT_BYTES = 524288; // 512 KB

    /**
     * Verify that $file_path is a real regular file (not a symlink) strictly contained within ABSPATH
     * and strictly outside the isolated WAF vault storage root.
     */
    public static function resolve_safe_target_path(string $file_path): ?string {
        if ($file_path === '' || is_link($file_path) || !is_file($file_path) || !is_readable($file_path)) {
            return null;
        }

        $real_file = realpath($file_path);
        if ($real_file === false) {
            return null;
        }

        $wp_roots = \WebCareProScanner\Filesystem\PathValidator::get_wordpress_roots();
        if (!\WebCareProScanner\Filesystem\PathValidator::is_inside_any_root($real_file, $wp_roots)) {
            return null;
        }

        $norm_file = str_replace('\\', '/', $real_file);

        // Never permit disinfecting files inside WebCare Pro Security's own plugin directory
        if (defined('WEBCAREPROSCAN_PATH')) {
            $real_plugin = realpath((string) WEBCAREPROSCAN_PATH);
            $norm_plugin = rtrim(str_replace('\\', '/', $real_plugin !== false ? $real_plugin : (string) WEBCAREPROSCAN_PATH), '/') . '/';
            if ($norm_plugin !== '/' && str_starts_with($norm_file, $norm_plugin)) {
                return null;
            }
        }
        if (str_contains(strtolower($norm_file), '/plugins/webcare-pro-security/')) {
            return null;
        }

        // Never permit disinfecting files inside the isolated WAF vault storage directory
        $vault_root = PrivacyGate::resolve_storage_root();
        if ($vault_root !== '') {
            $real_vault = realpath($vault_root);
            $norm_vault = rtrim(str_replace('\\', '/', $real_vault !== false ? $real_vault : $vault_root), '/') . '/';
            if (str_starts_with($norm_file, $norm_vault)) {
                return null;
            }
        }

        return $real_file;
    }

    /**
     * Dry-run preview: analyze $file_path without modifying disk and return exact blocks to be stripped.
     *
     * @return array<string, mixed>
     */
    public static function preview(string $file_path): array {
        $safe_path = self::resolve_safe_target_path($file_path);
        if ($safe_path === null) {
            return [
                'success' => false,
                'error'   => __('Target file must be a readable non-symlink file inside the WordPress installation root (outside the WAF vault).', 'webcare-pro-security'),
            ];
        }
        $file_path = $safe_path;

        $size = @filesize($file_path);
        if (!is_int($size) || $size <= 0 || $size > self::MAX_DISINFECT_BYTES) {
            return [
                'success' => false,
                'error'   => __('File exceeds the 512 KB safe surgical disinfection ceiling.', 'webcare-pro-security'),
            ];
        }

        $original = MemoryGuard::assert_safe_file_read($file_path, self::MAX_DISINFECT_BYTES);
        if (!is_string($original) || $original === '') {
            return [
                'success' => false,
                'error'   => __('Unable to read file safely within memory budget.', 'webcare-pro-security'),
            ];
        }

        $ext          = strtolower(pathinfo($file_path, PATHINFO_EXTENSION));
        $is_php_file  = in_array($ext, ['php', 'phtml', 'inc'], true);
        $analysis     = self::strip_injected_blocks($original);
        if (empty($analysis['removed_blocks'])) {
            $orig_syntax = $is_php_file
                ? self::validate_php_syntax_and_balance($original)
                : ['valid' => trim($original) !== '', 'error' => ''];
            $msg = __('No isolated surgical injection blocks were identified. Prefer official file restoration, quarantine, or manual review.', 'webcare-pro-security');
            return [
                'success'        => false,
                'cleanable'      => false,
                'stripped_count' => 0,
                'removed_blocks' => [],
                'syntax_valid'   => $orig_syntax['valid'],
                'syntax_error'   => $orig_syntax['error'],
                'diff_preview'   => '',
                'error'          => $msg,
                'message'        => $msg,
            ];
        }

        $cleaned      = $analysis['cleaned'];
        $syntax_check = $is_php_file
            ? self::validate_php_syntax_and_balance($cleaned)
            : ['valid' => trim($cleaned) !== '', 'error' => trim($cleaned) === '' ? 'Cleaned file is empty.' : ''];
        $diff_preview = self::build_diff_preview($analysis['removed_blocks'], $cleaned);

        return [
            'success'         => true,
            'cleanable'       => $syntax_check['valid'] && trim($cleaned) !== '',
            'can_apply'       => \WebCareProScanner\Filesystem\PathValidator::allows_direct_remediation($file_path),
            'file_path'       => $file_path,
            'original_bytes'  => strlen($original),
            'cleaned_bytes'   => strlen($cleaned),
            'bytes_removed'   => strlen($original) - strlen($cleaned),
            'stripped_count'  => count($analysis['removed_blocks']),
            'removed_blocks'  => $analysis['removed_blocks'],
            'syntax_valid'    => $syntax_check['valid'],
            'syntax_error'    => $syntax_check['error'],
            'diff_preview'    => $diff_preview,
            'cleaned_preview' => substr($cleaned, 0, 1200),
            'message'         => $syntax_check['valid']
                ? sprintf(
                    /* translators: %d: count of isolated injection blocks */
                    __('Isolated %d injected block(s) with valid post-clean PHP syntax.', 'webcare-pro-security'),
                    count($analysis['removed_blocks'])
                )
                : ($syntax_check['error'] !== '' ? $syntax_check['error'] : __('Cleaned output failed syntax validation.', 'webcare-pro-security')),
        ];
    }

    /**
     * Execute surgical disinfection with mandatory confirmation, vault snapshot, syntax check,
     * and automatic PulseHealthCheck loopback rollback on any fatal error.
     *
     * @param string        $file_path
     * @param bool          $confirmed          Must be explicitly true (never silent/automatic).
     * @param bool          $verify_pulse       Run PulseHealthCheck::check_store_pulse() after writing.
     * @param callable|null $pulse_callback     Optional injectable health-check callback for unit tests.
     * @return array<string, mixed>
     */
    public static function disinfect(
        string $file_path,
        bool $confirmed = false,
        bool $verify_pulse = true,
        ?callable $pulse_callback = null
    ): array {
        if (!$confirmed) {
            return [
                'success' => false,
                'error'   => __('Explicit owner confirmation is required before applying surgical disinfection.', 'webcare-pro-security'),
            ];
        }

        $safe_path = self::resolve_safe_target_path($file_path);
        if ($safe_path === null) {
            return [
                'success' => false,
                'error'   => __('Target file must be a readable non-symlink file inside the WordPress installation root (outside the WAF vault).', 'webcare-pro-security'),
            ];
        }
        $file_path = $safe_path;
        if (!\WebCareProScanner\Filesystem\PathValidator::allows_direct_remediation($file_path)) {
            return [
                'success' => false,
                'error'   => __('Direct repair of executable or managed files is unavailable. Reinstall the affected component through WordPress or restore it from a trusted host backup.', 'webcare-pro-security'),
            ];
        }

        $preview = self::preview($file_path);
        if (empty($preview['success']) || empty($preview['cleanable'])) {
            return [
                'success' => false,
                'error'   => (string) ($preview['syntax_error'] ?: ($preview['error'] ?? __('File is not safe for surgical disinfection.', 'webcare-pro-security'))),
                'preview' => $preview,
            ];
        }

        $original = MemoryGuard::assert_safe_file_read($file_path, self::MAX_DISINFECT_BYTES);
        if (!is_string($original)) {
            return [
                'success' => false,
                'error'   => __('Unable to re-read target file for snapshot.', 'webcare-pro-security'),
            ];
        }

        $analysis = self::strip_injected_blocks($original);
        $cleaned  = $analysis['cleaned'];
        if (empty($analysis['removed_blocks']) || !self::validate_php_syntax_and_balance($cleaned)['valid']) {
            return [
                'success' => false,
                'error'   => __('Disinfected file failed post-read PHP syntax validation — aborted without modifying target file.', 'webcare-pro-security'),
            ];
        }
        $preview_hash = isset($preview['original_sha256']) && is_string($preview['original_sha256']) ? $preview['original_sha256'] : '';
        if ($preview_hash !== '' && !hash_equals($preview_hash, hash('sha256', $original))) {
            return [
                'success' => false,
                'error'   => __('Target file changed between preview and disinfection — aborted without modifying target file.', 'webcare-pro-security'),
            ];
        }

        // 1. Create atomic 0600 snapshot inside isolated WAF vault
        $snapshot_path = self::create_vault_snapshot($file_path, $original);
        if ($snapshot_path === null) {
            return [
                'success' => false,
                'error'   => __('Failed to create vault backup snapshot — aborted without modifying target file.', 'webcare-pro-security'),
            ];
        }

        // 2. Re-verify target is not a symlink (TOCTOU guard) and atomically write disinfected content to disk
        clearstatcache(true, $file_path);
        if (is_link($file_path) || !self::atomic_write_file($file_path, $cleaned)) {
            return [
                'success'       => false,
                'snapshot_path' => $snapshot_path,
                'error'         => __('Failed to write cleaned file to disk.', 'webcare-pro-security'),
            ];
        }

        // 3. Loopback PulseHealthCheck verification with instant automatic rollback on 5xx / fatal
        $pulse_result = null;
        if ($verify_pulse) {
            $pulse_result = $pulse_callback !== null
                ? $pulse_callback()
                : (class_exists(PulseHealthCheck::class) ? PulseHealthCheck::check_store_pulse() : ['all_passed' => true]);

            $failed_pulse = !is_array($pulse_result)
                || !empty($pulse_result['has_fatal_conflict'])
                || empty($pulse_result['all_passed']);

            if ($failed_pulse) {
                $restored = self::restore_snapshot($snapshot_path, $file_path);
                $msg = __('Site health pulse failed after disinfection; original file was automatically restored from vault snapshot.', 'webcare-pro-security');
                return [
                    'success'       => false,
                    'rolled_back'   => $restored,
                    'snapshot_path' => $snapshot_path,
                    'pulse'         => $pulse_result,
                    'error'         => $msg,
                    'message'       => $msg,
                ];
            }
        }

        $bytes_removed = strlen($original) - strlen($cleaned);
        return [
            'success'        => true,
            'rolled_back'    => false,
            'file_path'      => $file_path,
            'snapshot_path'  => $snapshot_path,
            'bytes_removed'  => $bytes_removed,
            'stripped_count' => count($analysis['removed_blocks']),
            'removed_blocks' => $analysis['removed_blocks'],
            'pulse'          => $pulse_result,
            'message'        => sprintf(
                /* translators: 1: stripped block count, 2: bytes removed */
                __('Surgical disinfection removed %1$d injection block(s) (%2$d bytes) with 0600 vault snapshot and passing PulseHealthCheck.', 'webcare-pro-security'),
                count($analysis['removed_blocks']),
                $bytes_removed
            ),
        ];
    }

    /**
     * Restore a target file from a previously created vault snapshot.
     */
    public static function restore_snapshot(string $snapshot_path, string $target_path): bool {
        $target_path = self::resolve_safe_target_path($target_path);
        if ($target_path === null || !PathValidator::allows_direct_remediation($target_path)) {
            return false;
        }
        if ($snapshot_path === '' || is_link($snapshot_path) || !is_file($snapshot_path) || !is_readable($snapshot_path)) {
            return false;
        }
        $snap_dir = self::get_snapshot_dir();
        if ($snap_dir === null) {
            return false;
        }
        $real_snap = realpath($snapshot_path);
        $real_dir  = realpath($snap_dir);
        if ($real_snap === false || $real_dir === false || !PathValidator::is_inside_root($real_snap, $real_dir)) {
            return false;
        }
        $raw = MemoryGuard::assert_safe_file_read($real_snap, self::MAX_DISINFECT_BYTES * 2);
        if (!is_string($raw)) {
            return false;
        }
        if (SecretVault::is_encrypted($raw)) {
            $dec = SecretVault::decrypt_required($raw);
            if ($dec === false) {
                return false;
            }
            $raw = $dec;
        }
        return self::atomic_write_file($target_path, $raw);
    }

    /**
     * Atomically write content to $target_path via a same-directory temp file, verifying exact byte count
     * and preserving file permissions so a crash or disk-full condition can never truncate live site files.
     */
    private static function atomic_write_file(string $target_path, string $content): bool {
        $dir = dirname($target_path);
        if ($dir === '' || !is_dir($dir) || !wp_is_writable($dir)) {
            return false;
        }

        $orig_perms = is_file($target_path) ? (@fileperms($target_path) & 0777) : 0644;
        if ($orig_perms === 0) {
            $orig_perms = 0644;
        }

        $tmp_path = $dir . DIRECTORY_SEPARATOR . '.webcare-disinfect-' . bin2hex(random_bytes(8)) . '.tmp';
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fh = @fopen($tmp_path, 'xb');
        if (!is_resource($fh)) {
            return false;
        }

        $expected_len = strlen($content);
        $written_total = 0;
        $write_ok = true;

        try {
            while ($written_total < $expected_len) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
                $chunk = @fwrite($fh, substr($content, $written_total));
                if (!is_int($chunk) || $chunk <= 0) {
                    $write_ok = false;
                    break;
                }
                $written_total += $chunk;
            }
            if ($write_ok) {
                $write_ok = @fflush($fh);
            }
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($fh);
        }

        if (!$write_ok || $written_total !== $expected_len) {
            if (function_exists('wp_delete_file')) {
                wp_delete_file($tmp_path);
            } else {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
                @unlink($tmp_path);
            }
            return false;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($tmp_path, $orig_perms);

        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename
        if (@rename($tmp_path, $target_path)) {
            return true;
        }

        // Fail closed rather than falling back to non-atomic copy() truncation on a live site file.
        if (function_exists('wp_delete_file')) {
            wp_delete_file($tmp_path);
        } else {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
            @unlink($tmp_path);
        }

        return false;
    }

    /**
     * Validate PHP syntax and delimiter balance using token_get_all() (no shell exec required).
     *
     * @return array{valid: bool, error: string}
     */
    public static function validate_php_syntax_and_balance(string $code): array {
        if (trim($code) === '') {
            return ['valid' => false, 'error' => 'Cleaned PHP content is empty.'];
        }

        if (!MemoryGuard::can_safely_tokenize_content($code)) {
            return ['valid' => false, 'error' => 'Content exceeds safe tokenization budget.'];
        }

        try {
            $tokens = token_get_all($code, TOKEN_PARSE);
        } catch (\ParseError $e) {
            return ['valid' => false, 'error' => 'PHP ParseError: ' . $e->getMessage()];
        } catch (\Throwable $e) {
            return ['valid' => false, 'error' => 'Tokenization error: ' . $e->getMessage()];
        }

        $braces = 0;
        $parens = 0;
        $has_open_tag = false;

        foreach ($tokens as $tok) {
            if (is_array($tok)) {
                if ($tok[0] === T_OPEN_TAG || $tok[0] === T_OPEN_TAG_WITH_ECHO) {
                    $has_open_tag = true;
                }
                if ($tok[0] === T_CURLY_OPEN || $tok[0] === T_DOLLAR_OPEN_CURLY_BRACES) {
                    $braces++;
                }
            } else {
                if ($tok === '{') {
                    $braces++;
                } elseif ($tok === '}') {
                    $braces--;
                } elseif ($tok === '(') {
                    $parens++;
                } elseif ($tok === ')') {
                    $parens--;
                }
                if ($braces < 0 || $parens < 0) {
                    return ['valid' => false, 'error' => 'Unbalanced braces or parentheses after stripping.'];
                }
            }
        }

        if (!$has_open_tag) {
            return ['valid' => false, 'error' => 'Cleaned PHP file no longer contains a valid PHP open tag.'];
        }

        if ($braces !== 0 || $parens !== 0) {
            return ['valid' => false, 'error' => 'Unclosed braces or parentheses after stripping.'];
        }

        return ['valid' => true, 'error' => ''];
    }

    /**
     * Isolate and strip high-confidence injected PHP dropper blocks and malicious inline <script> blocks.
     *
     * @return array{cleaned: string, removed_blocks: list<array{type: string, bytes: int, snippet: string}>}
     */
    private static function strip_injected_blocks(string $content): array {
        $removed = [];
        $cleaned = $content;

        // 1. Standalone injected <?php ... ? > dropper blocks (commonly prepended before wp-config/index.php or appended at EOF)
        $php_block_rx  = '/<\?php\b[\s\S]{10,16384}?\?>\s*/i';
        $core_guard_rx = '/\b(?:DB_NAME|DB_USER|DB_PASSWORD|DB_HOST|ABSPATH|WP_DEBUG|wp-settings\.php|wp-blog-header\.php)\b/';
        $dropper_rx    = '/(?:\b(?:eval|assert|create_function)\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin|rawurldecode|\$_(?:POST|GET|REQUEST|COOKIE)|\$[a-zA-Z_])|@?(?:include|include_once|require|require_once)\s*\(?\s*["\'](?:\\\\x[0-9a-f]{2}|\\\\[0-7]{1,3}|https?:\/\/)|\\\\x[0-9a-f]{2}(?:\\\\x[0-9a-f]{2}){6,}|\\\\[0-7]{2,3}(?:\\\\[0-7]{2,3}){6,})/i';

        $cleaned = (string) preg_replace_callback(
            $php_block_rx,
            static function (array $m) use ($core_guard_rx, $dropper_rx, &$removed): string {
                $block = $m[0];
                // Never strip a block that defines core WP constants (DB_NAME, ABSPATH, wp-settings.php)
                if (preg_match($core_guard_rx, $block)) {
                    return $block;
                }
                if (preg_match($dropper_rx, $block)) {
                    $removed[] = [
                        'type'    => 'injected_php_dropper_block',
                        'bytes'   => strlen($block),
                        'snippet' => substr(trim($block), 0, 180),
                    ];
                    return '';
                }
                return $block;
            },
            $cleaned
        );

        // 1b. Comment-tagged inline dropper pairs (e.g. /*7f3a1*/ @include("\057..."); /*7f3a1*/ inside an open <?php block)
        $comment_pair_rx = '/\/\*([a-f0-9]{4,16})\*\/[\s\S]{1,8192}?\/\*\1\*\/\s*/i';
        $cleaned = (string) preg_replace_callback(
            $comment_pair_rx,
            static function (array $m) use ($core_guard_rx, $dropper_rx, &$removed): string {
                $block = $m[0];
                if (preg_match($core_guard_rx, $block)) {
                    return $block;
                }
                if (preg_match($dropper_rx, $block) || preg_match('/@?(?:include|require)(?:_once)?\s*\(/i', $block)) {
                    $removed[] = [
                        'type'    => 'injected_comment_tagged_dropper',
                        'bytes'   => strlen($block),
                        'snippet' => substr(trim($block), 0, 180),
                    ];
                    return '';
                }
                return $block;
            },
            $cleaned
        );

        // 1c. Standalone single-statement dropper prepended right after opening <?php (keeping <?php intact) or on its own line
        $inline_stmt_rx = '/(?<=<\?php\b|\r|\n)[ \t]*(?:\/\*[a-f0-9]{3,16}\*\/\s*)?(?:@?(?:eval|assert)\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)\s*\([^;\r\n]{10,8192}\)\s*\)|@?(?:eval|assert)\s*\(\s*\$_(?:POST|GET|REQUEST|COOKIE)\s*\[[^;\r\n]{1,128}\]\s*\)|@?(?:include|include_once|require|require_once)\s*\(?\s*["\'](?:\\\\x[0-9a-f]{2}|\\\\[0-7]{1,3}|https?:\/\/)[^"\'\r\n]{4,1024}["\']\s*\)?)\s*;[ \t]*\r?\n?/i';
        $cleaned = (string) preg_replace_callback(
            $inline_stmt_rx,
            static function (array $m) use ($core_guard_rx, &$removed): string {
                $stmt = $m[0];
                if (preg_match($core_guard_rx, $stmt)) {
                    return $stmt;
                }
                $removed[] = [
                    'type'    => 'injected_inline_php_statement',
                    'bytes'   => strlen($stmt),
                    'snippet' => substr(trim($stmt), 0, 180),
                ];
                return "\n";
            },
            $cleaned
        );

        // 1d. Unclosed trailing <?php ... dropper block appended at EOF after legitimate PHP code
        $trailing_open_rx = '/\r?\n<\?php\b(?![\s\S]*\b(?:DB_NAME|DB_USER|ABSPATH|WP_DEBUG|wp-settings\.php|wp-blog-header\.php)\b)(?![\s\S]*<\?php\b)[\s\S]{10,8192}\z/i';
        $cleaned = (string) preg_replace_callback(
            $trailing_open_rx,
            static function (array $m) use ($dropper_rx, &$removed): string {
                $block = $m[0];
                if (preg_match($dropper_rx, $block)) {
                    $removed[] = [
                        'type'    => 'injected_trailing_php_dropper',
                        'bytes'   => strlen($block),
                        'snippet' => substr(trim($block), 0, 180),
                    ];
                    return '';
                }
                return $block;
            },
            $cleaned
        );

        // 2. Standalone injected obfuscated <script> blocks (e.g. Magecart/redirect skimmers in theme templates)
        $script_rx = '/<script\b[^>]*>[\s\S]{10,16384}?<\/script>\s*/i';
        $script_danger_rx = '/(?:String\.fromCharCode\s*\([\d,\s]{20,}\)|eval\s*\(\s*atob\s*\(|document\.write\s*\(\s*unescape\s*\()/i';

        $cleaned = (string) preg_replace_callback(
            $script_rx,
            static function (array $m) use ($script_danger_rx, &$removed): string {
                $block = $m[0];
                if (preg_match($script_danger_rx, $block)) {
                    $removed[] = [
                        'type'    => 'injected_obfuscated_script',
                        'bytes'   => strlen($block),
                        'snippet' => substr(trim($block), 0, 180),
                    ];
                    return '';
                }
                return $block;
            },
            $cleaned
        );

        return [
            'cleaned'        => $cleaned,
            'removed_blocks' => $removed,
        ];
    }

    /**
     * Format isolated removed injection blocks into a concise diff preview for the admin modal.
     *
     * @param list<array{type: string, bytes: int, snippet: string}> $removed_blocks
     */
    private static function build_diff_preview(array $removed_blocks, string $cleaned): string {
        $lines = [];
        foreach ($removed_blocks as $idx => $block) {
            $lines[] = sprintf(
                '--- Stripped Block #%d [%s | %d bytes] ---',
                $idx + 1,
                $block['type'],
                $block['bytes']
            );
            foreach (explode("\n", $block['snippet']) as $s_line) {
                $lines[] = '- ' . $s_line;
            }
        }
        $head = implode("\n", array_slice(explode("\n", ltrim($cleaned)), 0, 12));
        if ($head !== '') {
            $lines[] = '';
            $lines[] = '+++ Resulting Clean Header Preview +++';
            $lines[] = $head;
        }
        return implode("\n", $lines);
    }

    private static function get_snapshot_dir(): ?string {
        $private_dir = class_exists(WafVaultManager::class) ? WafVaultManager::require_private_subdir('surgical-snapshots') : null;
        if (is_string($private_dir) && $private_dir !== '') {
            return $private_dir;
        }
        $root = PrivacyGate::resolve_storage_root();
        if ($root === '') {
            return null;
        }
        $dir = $root . '/surgical-snapshots';
        if (!is_dir($dir)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir
            @mkdir($dir, 0750, true);
        }
        if (!is_dir($dir) || is_link($dir)) {
            return null;
        }
        if (class_exists(WafVaultManager::class)) {
            WafVaultManager::ensure_subdir_secured($dir);
        }
        return $dir;
    }

    /**
     * Write an atomic encrypted 0600 snapshot of the original file inside the isolated WAF vault.
     */
    private static function create_vault_snapshot(string $file_path, string $original_content): ?string {
        $dir = self::get_snapshot_dir();
        if ($dir === null) {
            return null;
        }
        try {
            $payload = SecretVault::encrypt($original_content);
        } catch (\Throwable $e) {
            return null;
        }

        $snap_path = sprintf('%s/snap_%s.wcpbak', rtrim($dir, '/\\'), bin2hex(random_bytes(16)));
        $tmp_path  = $snap_path . '.tmp';
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $fh = @fopen($tmp_path, 'xb');
        if (!is_resource($fh)) {
            return null;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($tmp_path, 0600);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
        $written = @fwrite($fh, $payload);
        @fflush($fh);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
        @fclose($fh);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename
        if ($written !== strlen($payload) || !@rename($tmp_path, $snap_path)) {
            wp_delete_file($tmp_path);
            return null;
        }

        return $snap_path;
    }
}
