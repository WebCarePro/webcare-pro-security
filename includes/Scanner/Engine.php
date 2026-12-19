<?php
declare(strict_types=1);
namespace WebCareProScanner\Scanner;

if (!defined('ABSPATH')) {
    exit;
}

class Engine {
    /**
     * Scan a single file against malware rules.
     *
     * @param string $filepath
     * @return array
     */
    public static function scan_file($filepath) {
        $issues = [];

        if (!file_exists($filepath) || !is_readable($filepath)) {
            return $issues;
        }

        // Avoid false positives on scanner's own rule definitions and plugin files
        $norm_filepath = str_replace('\\', '/', $filepath);
        if (defined('WEBCAREPROSCAN_PATH')) {
            $plugin_root = str_replace('\\', '/', untrailingslashit(WEBCAREPROSCAN_PATH));
            if ($plugin_root !== '' && ($norm_filepath === $plugin_root || str_starts_with($norm_filepath, $plugin_root . '/'))) {
                return $issues;
            }
        }
        $rules_real = defined('WEBCAREPROSCAN_PATH') ? str_replace('\\', '/', untrailingslashit(WEBCAREPROSCAN_PATH)) . '/includes/Scanner/Rules.php' : '';
        if ($rules_real !== '' && $norm_filepath === $rules_real) {
            return $issues;
        }

        // Respect user-defined excluded paths / patterns
        if (class_exists('\\WebCareProScanner\\System\\SettingsManager') && \WebCareProScanner\System\SettingsManager::is_path_excluded($norm_filepath)) {
            return $issues;
        }

        // Limit scanning files larger than 5MB to avoid memory exhausted errors
        if (filesize($filepath) > 5 * 1024 * 1024) {
            return $issues;
        }

        // Skip cryptographically verified clean ecosystem / WordPress.org files outside Mandatory Deep-Scan Zones
        if (class_exists(CleanHashFilter::class) && CleanHashFilter::isKnownClean((string) $filepath)) {
            return $issues;
        }

        $content = class_exists(\WebCareProScanner\Core\MemoryGuard::class)
            ? \WebCareProScanner\Core\MemoryGuard::assert_safe_file_read($filepath, 5 * 1024 * 1024)
            : @file_get_contents($filepath, false, null, 0, (5 * 1024 * 1024) + 1);
        if (!is_string($content) || $content === '' || strlen($content) > 5 * 1024 * 1024) {
            return $issues;
        }

        $patterns = Rules::get_patterns();
        $ext = strtolower(pathinfo($filepath, PATHINFO_EXTENSION));
        $norm_lower = strtolower($norm_filepath);
        $in_uploads = str_contains($norm_lower, '/wp-content/uploads/');
        $in_plugin_or_theme = str_contains($norm_lower, '/wp-content/plugins/') || str_contains($norm_lower, '/wp-content/themes/');
        $is_php_file = in_array($ext, ['php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'pht', 'phar', 'hphp', 'phps', 'pgif', 'inc', 'module', 'suspected', 'shtml'], true);
        $is_doc_file = $in_plugin_or_theme && !$in_uploads && (
            in_array($ext, ['md', 'rst', 'po', 'pot', 'mo'], true)
            || ($ext === 'txt' && preg_match('/^(?:readme|changelog|changes|license|licence|notice|authors|credits|contributors|install|upgrade|history|todo|third-party|security)\.txt$/i', basename($norm_filepath)) === 1)
        );
        $code_without_comments = null;
        $lines = null;

        foreach ($patterns as $rule) {
            if (($rule['file_scope'] ?? '') === 'non_php' && ($is_php_file || $is_doc_file)) {
                continue;
            }

            $scan_content = $content;
            if (!empty($rule['strip_php_comments']) && $is_php_file) {
                if ($code_without_comments === null) {
                    $code_without_comments = self::strip_php_comments_preserve_lines($content);
                }
                $scan_content = $code_without_comments;
            }

            if (preg_match($rule['pattern'], $scan_content)) {
                $severity = (string) $rule['severity'];
                // Data decompression without eval/assert outside /uploads/ is not a critical webshell on its own
                if (($rule['id'] ?? '') === 'MAL-GZINFLATE-BASE64' && !$in_uploads && preg_match('/\b(?:' . 'ev' . 'al|ass' . 'ert)\s*\(/i', $scan_content) !== 1) {
                    $severity = 'medium';
                }
                // Find line number and excerpt
                $line_number = 1;
                $snippet = '';
                $lines ??= explode("\n", $content);
                $scan_lines = ($scan_content === $content) ? $lines : explode("\n", $scan_content);

                foreach ($scan_lines as $idx => $line) {
                    if (preg_match($rule['pattern'], $line)) {
                        $line_number = $idx + 1;
                        $snippet = trim($lines[$idx] ?? $line);
                        if (strlen($snippet) > 200) {
                            $snippet = substr($snippet, 0, 197) . '...';
                        }
                        break;
                    }
                }

                $issues[] = [
                    'type'         => 'malware_heuristic',
                    'severity'     => $severity,
                    'file_path'    => str_replace(untrailingslashit(ABSPATH) . '/', '', str_replace('\\', '/', $filepath)),
                    'line_number'  => $line_number,
                    'code_snippet' => $snippet,
                    'description'  => $rule['description'],
                ];
            }
        }

        return $issues;
    }

    /**
     * Strip PHP comments and docblocks while preserving line numbers.
     *
     * @param string $content
     * @return string
     */
    private static function strip_php_comments_preserve_lines(string $content): string {
        if (!str_contains($content, '<?')) {
            return $content;
        }
        if (class_exists(\WebCareProScanner\Core\MemoryGuard::class) && !\WebCareProScanner\Core\MemoryGuard::can_safely_tokenize_content($content)) {
            return $content;
        }

        $out = '';
        foreach (\PhpToken::tokenize($content) as $token) {
            $out .= $token->is([T_COMMENT, T_DOC_COMMENT]) ? str_repeat("\n", substr_count($token->text, "\n")) : $token->text;
        }

        return $out;
    }

    /**
     * Stream PHP, JS, and scannable code files in target directory via callback.
     * Prevents giant in-memory array allocations during large filesystem scans.
     *
     * @param string $dir Target directory
     * @param callable $callback Callback receiving each string filepath
     * @param int $limit 0 for unlimited (default)
     * @return int Number of files processed
     */
    public static function stream_scannable_files(string $dir, callable $callback, int $limit = 0): int {
        if (!is_dir($dir)) {
            return 0;
        }

        $count = 0;

        try {
            $flags = \FilesystemIterator::SKIP_DOTS;
            $symlink_policy = class_exists('\\WebCareProScanner\\System\\SettingsManager')
                ? \WebCareProScanner\System\SettingsManager::get('scan_symlink_policy', 'ignore')
                : 'ignore';
            if ($symlink_policy === 'follow_all' || $symlink_policy === 'follow_intree') {
                $flags |= \FilesystemIterator::FOLLOW_SYMLINKS;
            }

            $dir_iterator = new \RecursiveDirectoryIterator($dir, $flags);
            $has_settings_manager = class_exists('\\WebCareProScanner\\System\\SettingsManager');
            $skip_vcs = $has_settings_manager ? (bool) \WebCareProScanner\System\SettingsManager::get('scan_skip_vcs', true) : true;
            $skip_vendor = $has_settings_manager ? (bool) \WebCareProScanner\System\SettingsManager::get('scan_skip_vendor', true) : true;
            $skip_cache = $has_settings_manager ? (bool) \WebCareProScanner\System\SettingsManager::get('scan_skip_cache', false) : false;

            // Skip heavy non-code and runtime directories
            $filter_iterator = new \RecursiveCallbackFilterIterator($dir_iterator, function ($current) use ($has_settings_manager, $skip_vcs, $skip_vendor, $skip_cache) {
                $pathname = str_replace('\\', '/', $current->getPathname());
                if ($current->isDir()) {
                    $name = strtolower($current->getFilename());

                    // System VCS exclusions (skip heavy binary object stores, allow scanning hooks/root for dropped shells)
                    if ($skip_vcs && in_array($name, ['objects', 'logs'], true) && (str_contains($pathname, '/.git/') || str_contains($pathname, '/.svn/'))) {
                        return false;
                    }
                    if ($skip_vcs && in_array($name, ['.svn', '.hg'], true)) {
                        return false;
                    }
                    // Heavy vendor/dependency folders
                    if ($skip_vendor && in_array($name, ['node_modules', 'bower_components'], true)) {
                        return false;
                    }
                    // Cache folders (if skip_cache enabled, executables inside them are still audited below)
                    if ($skip_cache && in_array($name, ['cache', 'wfcache', 'w3tc-cache', 'et-cache', 'wpo-cache', 'litespeed', 'breeze', 'wp-rocket', 'autoptimize', 'sg-cachepress', 'siteground-cache', 'hummingbird-assets', 'fast-velocity-minify', 'borlabs-cookie', 'wp-fastest-cache', 'supercache', 'comet-cache'], true)) {
                        return false;
                    }

                    // Exclude ONLY our verified plugin/vault directories (never arbitrary folder names inside uploads)
                    if (defined('WEBCAREPROSCAN_PATH')) {
                        $plugin_root = str_replace('\\', '/', untrailingslashit(WEBCAREPROSCAN_PATH));
                        if ($plugin_root !== '' && ($pathname === $plugin_root || str_starts_with($pathname, $plugin_root . '/'))) {
                            return false;
                        }
                    }
                    if (class_exists(\WebCareProScanner\Vault\VaultLocator::class)) {
                        try {
                            $vault_root = str_replace('\\', '/', untrailingslashit(\WebCareProScanner\Vault\VaultLocator::resolveRoot()));
                            if ($vault_root !== '' && ($pathname === $vault_root || str_starts_with($pathname, $vault_root . '/'))) {
                                return false;
                            }
                        } catch (\Throwable) {
                            // Vault unavailable; do not skip scanning.
                        }
                    }
                    if (defined('WP_CONTENT_DIR')) {
                        $waf_root = str_replace('\\', '/', untrailingslashit(WP_CONTENT_DIR)) . '/webcare-waf';
                        if ($pathname === $waf_root || str_starts_with($pathname, $waf_root . '/')) {
                            return false;
                        }
                    }
                    if ($has_settings_manager && \WebCareProScanner\System\SettingsManager::is_path_excluded($pathname)) {
                        return false;
                    }
                }
                return true;
            });

            $iterator = new \RecursiveIteratorIterator($filter_iterator, \RecursiveIteratorIterator::SELF_FIRST);
            $allowed_exts = [
                'php', 'phtml', 'pht', 'php3', 'php4', 'php5', 'php7', 'php8', 'phar', 'hphp', 'phps', 'pgif', 'inc', 'module', 'suspected',
                'js', 'mjs', 'cjs', 'html', 'htm', 'shtml', 'svg', 'svgz',
                'sh', 'pl', 'cgi', 'py', 'rb', 'ini',
            ];
            $vcs_exec_exts = ['php', 'phtml', 'pht', 'php3', 'php4', 'php5', 'php7', 'php8', 'phar', 'hphp', 'phps', 'inc', 'suspected', 'sh', 'py', 'pl', 'cgi'];

            foreach ($iterator as $item) {
                $is_symlink = $item->isLink();
                if ($is_symlink || $item->isFile()) {
                    $pathname = str_replace('\\', '/', $item->getPathname());
                    if (defined('WEBCAREPROSCAN_PATH')) {
                        $plugin_root = str_replace('\\', '/', untrailingslashit(WEBCAREPROSCAN_PATH));
                        if ($plugin_root !== '' && ($pathname === $plugin_root || str_starts_with($pathname, $plugin_root . '/'))) {
                            continue;
                        }
                    }
                    if (strpos($pathname, '/plugins/webcare-pro-security/') !== false) {
                        continue; // Do not enqueue scanner's own files
                    }

                    // Respect user-defined excluded paths / patterns
                    if ($has_settings_manager && \WebCareProScanner\System\SettingsManager::is_path_excluded($pathname)) {
                        continue;
                    }

                    // Always enqueue symlinks so SymlinkScanner inspects out-of-root / /etc/passwd links
                    if ($is_symlink) {
                        $callback($item->getPathname());
                        $count++;
                        if ($limit > 0 && $count >= $limit) {
                            break;
                        }
                        continue;
                    }

                    $filename = $item->getFilename();
                    $ext = strtolower($item->getExtension());
                    $is_dotfile = str_starts_with($filename, '.');

                    // Inside .git/ metadata directory, only enqueue executable webshells or server override dotfiles
                    if ($skip_vcs && str_contains($pathname, '/.git/')) {
                        if (!in_array($ext, $vcs_exec_exts, true) && !in_array(strtolower($filename), ['.htaccess', '.user.ini', 'php.ini'], true)) {
                            continue;
                        }
                    }

                    // Check if file is executable code, recognized script extension, dotfile, or double-extension
                    if (in_array($ext, $allowed_exts, true) || $is_dotfile || substr_count($filename, '.') > 1) {
                        $callback($item->getPathname());
                        $count++;
                        if ($limit > 0 && $count >= $limit) {
                            break;
                        }
                    }
                }
            }

            // If cache directories were skipped during general traversal, inspect known cache trees
            // specifically for rogue dropped executables (.php, .phtml, .phar, etc.) without reading .js/.css
            if ($skip_cache && ($limit === 0 || $count < $limit)) {
                $walker = new \WebCareProScanner\Filesystem\DirectoryWalker();
                $cache_execs = $walker->scan_cache_dirs_for_executables($dir);
                foreach ($cache_execs as $exec_path) {
                    if ($has_settings_manager && \WebCareProScanner\System\SettingsManager::is_path_excluded($exec_path)) {
                        continue;
                    }
                    $callback($exec_path);
                    $count++;
                    if ($limit > 0 && $count >= $limit) {
                        break;
                    }
                }
            }
        } catch (\Throwable $e) {
            // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
            error_log('WebCare Pro: File discovery error in ' . $dir . ': ' . $e->getMessage());
        }

        return $count;
    }

    /**
     * Recursively list PHP, JS, and scannable code files in target directory.
     *
     * @param string $dir
     * @param int $limit 0 for unlimited (default)
     * @return array
     */
    public static function get_scannable_files($dir, $limit = 0) {
        $files = [];
        self::stream_scannable_files((string) $dir, function ($path) use (&$files) {
            $files[] = $path;
        }, (int) $limit);
        return $files;
    }
}
