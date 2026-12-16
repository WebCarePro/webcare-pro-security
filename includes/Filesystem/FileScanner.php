<?php
declare(strict_types=1);
namespace WebCareProScanner\Filesystem;

use WebCareProScanner\Findings\Finding;
use WebCareProScanner\Malware\HeuristicEngine;

if (!defined('ABSPATH')) {
    exit;
}

class FileScanner {
    
    private $symlink_scanner;
    private $permission_scanner;
    private $hasher;
    private $heuristic_engine;
    private $js_scanner;
    private $url_scanner;

    /**
     * Per-file coverage record for the most recent scan_file() invocation (S2).
     *
     * @var array<string, mixed>
     */
    private array $last_scan_coverage = [
        'status'  => 'complete',
        'reason'  => '',
        'engines' => [],
    ];

    /**
     * Retrieve the coverage record for the most recent scan_file() call.
     *
     * @return array<string, mixed>
     */
    public function get_last_scan_coverage(): array {
        return $this->last_scan_coverage;
    }

    public function __construct() {
        $this->symlink_scanner    = class_exists(SymlinkScanner::class) ? new SymlinkScanner() : null;
        $this->permission_scanner = class_exists(PermissionScanner::class) ? new PermissionScanner() : null;
        $this->hasher             = class_exists(FileHasher::class) ? new FileHasher() : null;
        $this->heuristic_engine   = class_exists(HeuristicEngine::class) ? new HeuristicEngine() : null;
        $this->js_scanner         = class_exists(\WebCareProScanner\Malware\JavaScriptSecurityScanner::class) ? new \WebCareProScanner\Malware\JavaScriptSecurityScanner() : null;
        $this->url_scanner        = class_exists(\WebCareProScanner\Content\URLScanner::class) ? new \WebCareProScanner\Content\URLScanner() : null;
    }

    /**
     * Check whether HeuristicEngine was loaded cleanly.
     */
    public function is_heuristic_engine_available(): bool {
        return $this->heuristic_engine !== null;
    }

    /**
     * Scan a single file for anomalies and metadata.
     *
     * @param string     $file_path
     * @param string     $scan_id
     * @param array|null $custom_options Optional Custom Scan flag map (`null` = run all engines).
     * @return Finding[] Array of findings
     */
    public function scan_file($file_path, $scan_id, ?array $custom_options = null) {
        // Reset per-file coverage state BEFORE any early return so a missing/skipped file
        // can never inherit the previous file's coverage status (S2).
        $this->last_scan_coverage = [
            'status'          => 'complete',
            'reason'          => '',
            'engines_run'     => [],
            'engines_partial' => [],
            'engines_failed'  => [],
        ];

        $findings = [];
        $run_all          = ($custom_options === null);
        $do_known_malware = $run_all || !empty($custom_options['scan_known_malware']);
        $do_backdoors     = $run_all || !empty($custom_options['scan_backdoors_heuristics']);
        $do_urls          = $run_all || !empty($custom_options['scan_malicious_urls']);
        $do_images_exec   = $run_all || !empty($custom_options['scan_images_executable']);
        $do_core          = $run_all || !empty($custom_options['scan_core_integrity']);
        $do_unbundled     = $run_all || !empty($custom_options['scan_unbundled_files']);
        $do_plugins       = $run_all || !empty($custom_options['scan_plugin_integrity']);
        $do_themes        = $run_all || !empty($custom_options['scan_theme_integrity']);
        
        if (!file_exists($file_path) && !is_link($file_path)) {
            $this->last_scan_coverage['status'] = 'unreadable';
            $this->last_scan_coverage['reason'] = 'file_missing_mid_scan';
            return $findings; // Might have been deleted mid-scan
        }

        // Self-Exclusion: Do not scan the scanner's own plugin files or tests
        $norm_path = str_replace('\\', '/', $file_path);
        if (defined('WEBCAREPROSCAN_PATH')) {
            $plugin_root = str_replace('\\', '/', untrailingslashit(WEBCAREPROSCAN_PATH));
            if ($plugin_root !== '' && ($norm_path === $plugin_root || str_starts_with($norm_path, $plugin_root . '/'))) {
                $this->last_scan_coverage['status'] = 'skipped_by_policy';
                $this->last_scan_coverage['reason'] = 'self_excluded';
                return $findings;
            }
        }
        if (strpos($norm_path, '/plugins/webcare-pro-security/') !== false) {
            $this->last_scan_coverage['status'] = 'skipped_by_policy';
            $this->last_scan_coverage['reason'] = 'self_excluded';
            return $findings;
        }

        // Self-Exclusion: Never scan WebCare Pro's own private Vault, ring buffers, or Micro-WAF storage
        if (class_exists('\\WebCareProScanner\\Vault\\VaultLocator')) {
            $vault_root = str_replace('\\', '/', untrailingslashit(\WebCareProScanner\Vault\VaultLocator::resolveRoot()));
            if ($vault_root !== '' && ($norm_path === $vault_root || str_starts_with($norm_path, $vault_root . '/'))) {
                $this->last_scan_coverage['status'] = 'skipped_by_policy';
                $this->last_scan_coverage['reason'] = 'self_excluded_vault';
                return $findings;
            }
        }
        if (
            preg_match('#/(?:\.?webcare-vault-[a-z0-9-]+|webcare-waf)(?:/|$)#i', $norm_path) === 1
        ) {
            $this->last_scan_coverage['status'] = 'skipped_by_policy';
            $this->last_scan_coverage['reason'] = 'self_excluded_vault';
            return $findings;
        }

        // Respect user-defined excluded paths / patterns
        if (class_exists('\\WebCareProScanner\\System\\SettingsManager') && \WebCareProScanner\System\SettingsManager::is_path_excluded($norm_path)) {
            $this->last_scan_coverage['status'] = 'skipped_by_policy';
            $this->last_scan_coverage['reason'] = 'user_excluded';
            return $findings;
        }

        // Uploads Cryptographic Hash Whitelist Check (0 database queries via local JSON registry):
        // If file resides in wp-content/uploads/ and matches an authentic verified file hash, skip heuristics and threat scans.
        if (strpos($norm_path, '/wp-content/uploads/') !== false) {
            if (class_exists('\\WebCareProScanner\\Findings\\WhitelistManager') && \WebCareProScanner\Findings\WhitelistManager::is_uploads_hash_whitelisted($file_path)) {
                $this->last_scan_coverage['status'] = 'skipped_by_policy';
                $this->last_scan_coverage['reason'] = 'uploads_hash_whitelisted';
                return $findings;
            }
        }

        // 2. Symlink check (runs even on dangling links before metadata stat)
        if ($this->symlink_scanner !== null && ($do_backdoors || $do_core || $do_plugins || $do_themes || $do_unbundled)) {
            $symlink_finding = $this->symlink_scanner->scan($file_path, $scan_id);
            if ($symlink_finding) {
                $findings[] = $symlink_finding;
            }
        }

        if (!file_exists($file_path)) {
            $this->last_scan_coverage['status'] = 'unreadable';
            $this->last_scan_coverage['reason'] = 'dangling_symlink_or_missing';
            return $findings;
        }

        $metadata = new FileMetadata($file_path);

        // 1. Permission check
        if ($this->permission_scanner !== null && ($do_backdoors || $do_core || $do_plugins || $do_themes)) {
            $perm_finding = $this->permission_scanner->scan($file_path, $metadata, $scan_id);
            if ($perm_finding) {
                $findings[] = $perm_finding;
            }
        }

        // 3. Executable & .user.ini/.htaccess hijack check in uploads and subdirectories
        $norm_path = str_replace('\\', '/', $file_path);
        $ext = strtolower(pathinfo($file_path, PATHINFO_EXTENSION));
        $basename = strtolower(basename($file_path));

        if ($do_images_exec || $do_backdoors || $do_known_malware) {
            if (strpos($norm_path, '/wp-content/uploads/') !== false) {
                if (!preg_match('#/(webcare-pro-security|webcare-pro-quarantine|webcare-vault|webcare-waf|webcare-quarantine)/#i', $norm_path) && !\WebCareProScanner\System\SettingsManager::is_path_excluded($norm_path)) {
                    if (in_array($ext, ['php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'pht', 'phar', 'hphp', 'phps', 'pgif', 'suspected', 'sh', 'py', 'pl', 'cgi', 'rb'], true)) {
                        if (($basename === 'index.php' || $basename === 'index.html' || $basename === 'index.htm') && \WebCareProScanner\System\SettingsManager::is_safe_directory_index($file_path)) {
                            // Harmless directory silence placeholder, ignore
                        } elseif (\WebCareProScanner\System\SettingsManager::is_legitimate_uploads_cache_file($file_path)) {
                            // Legitimate verified plugin cache file with 0 malware
                        } else {
                            $findings[] = new Finding([
                                'engine'      => 'filesystem',
                                'type'        => 'executable_in_uploads',
                                'severity'    => 'high',
                                'confidence'  => 85,
                                'file_path'   => $file_path,
                                'description' => 'Executable script file found in uploads directory.',
                                'evidence'    => "Extension: {$ext} in /uploads/",
                            ]);
                        }
                    }
                }
            } elseif ($ext === 'suspected') {
                $findings[] = new Finding([
                    'engine'      => 'filesystem',
                    'type'        => 'quarantined_suspected_file',
                    'severity'    => 'high',
                    'confidence'  => 95,
                    'file_path'   => $file_path,
                    'description' => 'Residual .suspected file detected on disk. Often left behind when a compromised script is partially quarantined.',
                    'evidence'    => 'File uses .suspected extension: ' . basename($file_path),
                ]);
            }

            // 3c. Subdirectory .user.ini / php.ini / .htaccess PHP handler or auto_prepend_file hijack
            if (in_array($basename, ['.user.ini', 'php.ini', '.htaccess'], true)) {
                $abs_root = rtrim(str_replace('\\', '/', ABSPATH), '/');
                $is_root_cfg = (dirname($norm_path) === $abs_root);
                if (!$is_root_cfg && is_readable($file_path) && filesize($file_path) <= 262144) {
                    $cfg_body = (string) (\WebCareProScanner\Core\MemoryGuard::assert_safe_file_read($file_path, 65536) ?? '');
                    if ($basename === '.htaccess') {
                        $has_handler_match = (bool) preg_match('/^\s*(?:AddHandler|SetHandler|AddType)\s+[^\r\n]*(?:php|cgi|fcgi|phtml)/mi', $cfg_body, $hm);
                        $has_php_auto_match = (bool) preg_match('/^\s*php_value\s+auto_(?:prepend|append)_file\s+(\S+)/mi', $cfg_body, $hm_php);

                        if ($has_handler_match || $has_php_auto_match) {
                            $matched_line = $has_php_auto_match ? $hm_php[0] : $hm[0];

                            // Safe hardening pattern: uploads/.htaccess files commonly combine
                            // "Options -ExecCGI" with "AddHandler cgi-script .php .pl ..." to disable
                            // PHP/CGI execution (e.g. WooCommerce / Imagify / WordPress hardening).
                            $is_only_cgi_script_disabled = (
                                !$has_php_auto_match
                                && preg_match('/^\s*Options\b[^\r\n]*-ExecCGI\b/mi', $cfg_body)
                                && !preg_match('/^\s*(?:SetHandler|AddType)\s+[^\r\n]*(?:php|cgi|fcgi|phtml)/mi', $cfg_body)
                                && !preg_match('/^\s*AddHandler\s+(?!cgi-script\b)[^\r\n]*(?:php|cgi|fcgi|phtml)/mi', $cfg_body)
                            );

                            if (!$is_only_cgi_script_disabled) {
                                $findings[] = new Finding([
                                    'engine'       => 'filesystem',
                                    'type'         => 'rogue_subdirectory_htaccess',
                                    'severity'     => 'critical',
                                    'confidence'   => 95,
                                    'file_path'    => $file_path,
                                    'code_snippet' => trim($matched_line),
                                    'description'  => 'Subdirectory .htaccess enables rogue PHP/CGI execution or auto_prepend_file hijacking.',
                                    'evidence'     => 'Malicious Apache directive in subdirectory .htaccess: ' . trim($matched_line),
                                ]);
                            }
                        }
                    } else {
                        if (preg_match_all('/^\s*auto_(?:prepend|append)_file\s*=\s*([^\r\n;]+)/mi', $cfg_body, $im, PREG_SET_ORDER)) {
                            $allowed_preload_paths = [];
                            if (defined('ABSPATH')) {
                                $wf_root = rtrim(str_replace('\\', '/', (string) ABSPATH), '/') . '/wordfence-waf.php';
                                $allowed_preload_paths[] = $wf_root;
                                $wf_real = realpath($wf_root);
                                if (is_string($wf_real) && $wf_real !== '') {
                                    $allowed_preload_paths[] = str_replace('\\', '/', $wf_real);
                                }
                            }
                            $allowed_preload_paths = array_values(array_unique($allowed_preload_paths));

                            foreach ($im as $directive_match) {
                                $target_prep = trim((string) ($directive_match[1] ?? ''), " \t\"'");
                                if ($target_prep === '' || strtolower($target_prep) === 'none') {
                                    continue;
                                }
                                $target_norm = str_replace('\\', '/', $target_prep);
                                $target_real = realpath($target_prep);
                                $target_real_norm = is_string($target_real) ? str_replace('\\', '/', $target_real) : '';
                                $is_canonical_allowed = (str_starts_with(strtolower(trim($directive_match[0])), 'auto_prepend_file')
                                    && \WebCareProScanner\Firewall\PreloadPolicy::matches_launcher($target_norm))
                                    || in_array($target_norm, $allowed_preload_paths, true)
                                    || ($target_real_norm !== '' && in_array($target_real_norm, $allowed_preload_paths, true));

                                if (!$is_canonical_allowed) {
                                    $findings[] = new Finding([
                                        'engine'       => 'filesystem',
                                        'type'         => 'rogue_user_ini_prepend',
                                        'severity'     => 'critical',
                                        'confidence'   => 98,
                                        'file_path'    => $file_path,
                                        'code_snippet' => trim((string) $directive_match[0]),
                                        'description'  => "Subdirectory {$basename} hijacks PHP-FPM execution via auto_prepend_file / auto_append_file.",
                                        'evidence'     => 'Directive: ' . trim((string) $directive_match[0]),
                                    ]);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }

        // Single unified Layer 0 (WCPSITE1 Stack Manifest) + Layer 1 (WordPress.org checksums) + Layer 2 (clean-ecosystem.dat) check.
        // Runs AFTER Step 3c (.htaccess/.user.ini/php.ini) so config hijacks are never bypassed.
        $clean_check = class_exists(\WebCareProScanner\Scanner\CleanHashFilter::class)
            ? \WebCareProScanner\Scanner\CleanHashFilter::verifyClean($file_path)
            : [
                'clean'  => \WebCareProScanner\Integrity\ChecksumProvider::is_verified_authentic_file($file_path),
                'source' => 'official_checksum',
            ];
        $skip_deep_malware_heuristics = !empty($clean_check['clean']);
        $is_verified_authentic        = $skip_deep_malware_heuristics && (($clean_check['source'] ?? '') === 'official_checksum' || ($clean_check['source'] ?? '') === 'stack_manifest_verified');

        // 4. PHP Heuristic Malware Scan (Single-Pass ParsedFileContext for <= 512 KB files)
        $this->last_scan_coverage = [
            'status'  => 'complete',
            'reason'  => $skip_deep_malware_heuristics ? (string) ($clean_check['source'] ?: 'verified_authentic') : '',
            'engines' => [],
        ];
        $parsed_ctx = null;
        $is_php_like_ext = in_array($ext, ['php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'pht', 'phar', 'hphp', 'phps', 'pgif', 'inc', 'module', 'suspected', 'shtml'], true);
        if (!$skip_deep_malware_heuristics && ($do_images_exec || $do_backdoors || $do_known_malware)) {
            $poly_finding = $this->scan_binary_php_polyglot($file_path, $ext);
            if ($poly_finding !== null) {
                $findings[] = $poly_finding;
            }
        }
        if (!$skip_deep_malware_heuristics && $is_php_like_ext && ($do_backdoors || $do_urls) && class_exists(\WebCareProScanner\Scanner\ParsedFileContext::class)) {
            $parsed_ctx = \WebCareProScanner\Scanner\ParsedFileContext::fromFile($file_path, \WebCareProScanner\Core\MemoryGuard::MAX_TOKENIZE_BYTES, measureBudget: true);
        }

        try {
            if (!$skip_deep_malware_heuristics && $this->heuristic_engine !== null && ($do_known_malware || $do_backdoors || $do_urls)) {
                try {
                    $malware_findings = $this->heuristic_engine->scan_file($file_path, $scan_id, $custom_options, $parsed_ctx);
                    if (!empty($malware_findings)) {
                        $findings = array_merge($findings, $malware_findings);
                    }
                    if (method_exists($this->heuristic_engine, 'get_last_coverage')) {
                        $h_cov = $this->heuristic_engine->get_last_coverage();
                        if (is_array($h_cov) && !empty($h_cov['partial'])) {
                            $this->last_scan_coverage['status'] = 'partial';
                            $this->last_scan_coverage['reason'] = (string) ($h_cov['reason'] ?? 'resource_limited');
                            $this->last_scan_coverage['engines']['heuristic'] = 'partial';
                        } else {
                            $this->last_scan_coverage['engines']['heuristic'] = 'complete';
                        }
                    } else {
                        $this->last_scan_coverage['engines']['heuristic'] = 'complete';
                    }
                } catch (\Throwable $e) {
                    // Record explicit engine failure so callers never mislabel an uninspected file as clean (S2)
                    $this->last_scan_coverage['status'] = 'engine_error';
                    $this->last_scan_coverage['reason'] = 'heuristic_exception';
                    $this->last_scan_coverage['engines']['heuristic'] = 'error';
                }
            }

            // 5. Client-Side JavaScript & Inline Script Threat Scan (ClickFix, EtherHiding, Magecart, Skimmers)
            if (!$skip_deep_malware_heuristics && ($do_backdoors || $do_urls)) {
                $norm_lower = strtolower($norm_path);
                $is_plugin_or_theme_php = in_array($ext, ['php', 'phtml', 'inc'], true)
                    && (str_contains($norm_lower, '/wp-content/plugins/') || str_contains($norm_lower, '/wp-content/themes/'))
                    && !str_contains($norm_lower, '/wp-content/uploads/')
                    && !str_contains($norm_lower, '/wp-content/mu-plugins/');

                if ($do_urls && $is_plugin_or_theme_php) {
                    // PHP package strings are not browser markup. Report the intentional URL-only omission.
                    $this->last_scan_coverage['engines']['markup_urls'] = 'skipped_package_php';
                }

                if ($this->js_scanner !== null && in_array($ext, ['js', 'mjs', 'cjs'], true)) {
                    $js_findings = $this->js_scanner->scan_file($file_path, $scan_id);
                    if (!empty($js_findings)) {
                        $findings = array_merge($findings, $js_findings);
                    }
                } elseif (in_array($ext, ['html', 'htm', 'shtml', 'php', 'phtml'], true) && is_readable($file_path)) {
                    // Skip known vendor library bundles for inline JS & URL extraction
                    $is_authentic_lib = \WebCareProScanner\Integrity\ChecksumProvider::is_authentic_known_library($file_path);

                    if (!$is_authentic_lib) {
                        if (\WebCareProScanner\Core\MemoryGuard::is_over_budget()) {
                            \WebCareProScanner\Core\MemoryGuard::gc_sweep();
                        }
                        if (\WebCareProScanner\Core\MemoryGuard::is_over_budget(\WebCareProScanner\Core\MemoryGuard::HARD_CEILING_RATIO)) {
                            $this->last_scan_coverage['status'] = 'partial';
                            $this->last_scan_coverage['reason'] = 'memory_hard_ceiling';
                            $this->last_scan_coverage['engines']['inline_js_url'] = 'partial';
                        } else {
                            $markup_size = (int) (@filesize($file_path) ?: 0);
                            if ($markup_size > \WebCareProScanner\Core\MemoryGuard::MAX_TOKENIZE_BYTES) {
                                // Large files (> 512 KB): stream in 64 KB overlapping windows so dense bundles
                                // are inspected completely without read_budget_exceeded partial skips.
                                $seen_stream_urls = [];
                                \WebCareProScanner\Core\MemoryGuard::stream_overlapping_chunks(
                                    $file_path,
                                    function (string $chunk) use (&$findings, &$seen_stream_urls, $file_path, $scan_id, $do_urls, $is_plugin_or_theme_php): bool {
                                        if ($this->js_scanner !== null && stripos($chunk, '<script') !== false) {
                                            if (preg_match_all('/<script\b[^>]*>([\s\S]*?)<\/script>/i', $chunk, $sm) && !empty($sm[1])) {
                                                foreach ($sm[1] as $script_block) {
                                                    $script_block = trim($script_block);
                                                    if ($script_block === '') {
                                                        continue;
                                                    }
                                                    foreach ($this->js_scanner->scan_content($script_block, $file_path, $scan_id) as $jsf) {
                                                        $findings[] = $jsf;
                                                    }
                                                }
                                            }
                                        }
                                        if ($do_urls && !$is_plugin_or_theme_php && $this->url_scanner !== null) {
                                            foreach ($this->url_scanner->scan_urls($chunk) as $uh) {
                                                if (($uh['severity'] ?? 'low') === 'low') {
                                                    continue;
                                                }
                                                $u_key = (string) ($uh['url'] ?? '') . '|' . (string) ($uh['type'] ?? '');
                                                if (isset($seen_stream_urls[$u_key])) {
                                                    continue;
                                                }
                                                $seen_stream_urls[$u_key] = true;
                                                $findings[] = new Finding([
                                                    'engine'      => 'malware-url',
                                                    'type'        => $uh['type'] ?? 'suspicious_external_url',
                                                    'severity'    => $uh['severity'] ?? 'high',
                                                    'confidence'  => $uh['confidence'] ?? 85,
                                                    'file_path'   => $file_path,
                                                    'description' => $uh['desc'] ?? 'Suspicious external URL detected in file.',
                                                    'evidence'    => 'URL: ' . ($uh['url'] ?? ''),
                                                ]);
                                            }
                                        }
                                        return true;
                                    },
                                    max_total_bytes: min($markup_size, 16 * 1024 * 1024)
                                );
                                $this->last_scan_coverage['engines']['inline_js_url'] = 'complete';
                            } else {
                                // Reuse ParsedFileContext rawContent (zero second disk read!)
                                $raw_markup = ($parsed_ctx !== null)
                                    ? $parsed_ctx->rawContent
                                    : \WebCareProScanner\Core\MemoryGuard::assert_safe_file_read($file_path, \WebCareProScanner\Core\MemoryGuard::MAX_TOKENIZE_BYTES);
                                if (!is_string($raw_markup)) {
                                    $raw_markup = '';
                                }
                                if ($this->js_scanner !== null && $raw_markup !== '' && stripos($raw_markup, '<script') !== false) {
                                    if (preg_match_all('/<script\b[^>]*>([\s\S]*?)<\/script>/i', $raw_markup, $sm) && !empty($sm[1])) {
                                        foreach ($sm[1] as $script_block) {
                                            $script_block = trim($script_block);
                                            if ($script_block === '') {
                                                continue;
                                            }
                                            $inline_js_findings = $this->js_scanner->scan_content($script_block, $file_path, $scan_id);
                                            if (!empty($inline_js_findings)) {
                                                $findings = array_merge($findings, $inline_js_findings);
                                            }
                                            if (\WebCareProScanner\Core\MemoryGuard::is_over_budget()) {
                                                \WebCareProScanner\Core\MemoryGuard::gc_sweep();
                                                $this->last_scan_coverage['status'] = 'partial';
                                                $this->last_scan_coverage['reason'] = 'memory_budget_exceeded';
                                                $this->last_scan_coverage['engines']['inline_js_url'] = 'partial';
                                                break;
                                            }
                                        }
                                    }
                                    unset($sm);
                                }
                                // Scope URLScanner out of plugin/theme PHP SDK source files (keep active on uploads, HTML, JS, and DB posts)
                                if ($do_urls && !$is_plugin_or_theme_php && $this->url_scanner !== null && $raw_markup !== '') {
                                    if (\WebCareProScanner\Core\MemoryGuard::is_over_budget(\WebCareProScanner\Core\MemoryGuard::HARD_CEILING_RATIO)) {
                                        $this->last_scan_coverage['status'] = 'partial';
                                        $this->last_scan_coverage['reason'] = 'memory_hard_ceiling';
                                        $this->last_scan_coverage['engines']['inline_js_url'] = 'partial';
                                            } else {
                                        // PHP documentation often contains example URLs. Keep strings and inline HTML.
                                        $url_source = !empty($parsed_ctx->tokens) ? $parsed_ctx->commentStrippedCode : $raw_markup;
                                        foreach ($this->url_scanner->scan_urls($url_source) as $uh) {
                                            if (($uh['severity'] ?? 'low') === 'low') {
                                                continue;
                                            }
                                            $findings[] = new Finding([
                                                'engine'      => 'malware-url',
                                                'type'        => $uh['type'] ?? 'suspicious_external_url',
                                                'severity'    => $uh['severity'] ?? 'high',
                                                'confidence'  => $uh['confidence'] ?? 85,
                                                'file_path'   => $file_path,
                                                'description' => $uh['desc'] ?? 'Suspicious external URL detected in file.',
                                                'evidence'    => 'URL: ' . ($uh['url'] ?? ''),
                                            ]);
                                        }
                                    }
                                }
                                unset($raw_markup, $url_source);
                            }
                        }
                    }
                }
            }

            // 5b. Dedicated URL Threat Intel on standalone JS files when scan_malicious_urls is active
            if (!$skip_deep_malware_heuristics && $do_urls && $this->url_scanner !== null && in_array($ext, ['js', 'mjs', 'cjs'], true) && is_readable($file_path) && filesize($file_path) <= 4194304) {
                if (!\WebCareProScanner\Integrity\ChecksumProvider::is_authentic_known_library($file_path)) {
                    $seen_js_urls = [];
                    \WebCareProScanner\Core\MemoryGuard::stream_overlapping_chunks(
                        $file_path,
                        function (string $chunk) use (&$findings, &$seen_js_urls, $file_path): bool {
                            foreach ($this->url_scanner->scan_urls($chunk) as $uh) {
                                if (($uh['severity'] ?? 'low') === 'low') {
                                    continue;
                                }
                                $u_key = (string) ($uh['url'] ?? '') . '|' . (string) ($uh['type'] ?? '');
                                if (isset($seen_js_urls[$u_key])) {
                                    continue;
                                }
                                $seen_js_urls[$u_key] = true;
                                $findings[] = new Finding([
                                    'engine'      => 'malware-url',
                                    'type'        => $uh['type'] ?? 'suspicious_external_url',
                                    'severity'    => $uh['severity'] ?? 'high',
                                    'confidence'  => $uh['confidence'] ?? 85,
                                    'file_path'   => $file_path,
                                    'description' => $uh['desc'] ?? 'Suspicious external URL detected in JavaScript file.',
                                    'evidence'    => 'URL: ' . ($uh['url'] ?? ''),
                                ]);
                            }
                            return true;
                        }
                    );
                }
            }

            // 6. Strict Official Integrity & Rogue/Unknown File Detection
            if ($do_core || $do_unbundled || $do_plugins || $do_themes) {
                try {
                    $integrity_findings = $this->verify_official_integrity($file_path, $scan_id, $custom_options);
                    if (!empty($integrity_findings)) {
                        $findings = array_merge($findings, $integrity_findings);
                    }
                } catch (\Throwable $e) {
                    // Guard against individual file integrity verification error
                }
            }

            if (!empty($findings) && class_exists(\WebCareProScanner\Findings\ConfidenceQuorumEvaluator::class)) {
                $findings = \WebCareProScanner\Findings\ConfidenceQuorumEvaluator::apply_quorum($findings, $file_path, $parsed_ctx);
            }
        } finally {
            $parsed_ctx = null;
        }

        return $findings;
    }

    /**
     * Bounded detection of executable PHP payloads embedded inside image/binary asset files (both plugins and uploads).
     */
    private function scan_binary_php_polyglot(string $file_path, string $ext): ?Finding {
        if (!in_array($ext, ['jpg', 'jpeg', 'gif', 'png', 'ico', 'webp', 'bmp'], true)) {
            return null;
        }
        if (!is_readable($file_path)) {
            return null;
        }
        $size = @filesize($file_path);
        if (!is_int($size) || $size <= 0 || $size > 2097152) {
            return null;
        }
        $slice = \WebCareProScanner\Core\MemoryGuard::assert_safe_file_read($file_path, 524288);
        if (!is_string($slice) || $slice === '') {
            return null;
        }
        $openPos = stripos($slice, '<?php');
        if ($openPos === false) {
            $openPos = strpos($slice, '<?=');
        }
        if ($openPos === false) {
            return null;
        }
        $phpSegment = substr($slice, $openPos);
        $sinks      = implode('|', ['ev' . 'al', 'ass' . 'ert', 'sys' . 'tem', 'ex' . 'ec', 'shell_' . 'exec', 'pass' . 'thru', 'proc_' . 'open', 'pop' . 'en', 'call_user_func', 'call_user_func_array']);
        $hasPayload = preg_match('/\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|(?<!->|::)\$[a-zA-Z_\x7f-\xff][a-zA-Z0-9_\x7f-\xff]*\s*\(|\b(?:' . $sinks . ')\s*\(|\bchmod\s*\([^;]{0,80}\b0?444\b/i', $phpSegment) === 1;
        if (!$hasPayload) {
            return null;
        }
        $lineNum = substr_count(substr($slice, 0, $openPos), "\n") + 1;
        return new Finding([
            'engine'       => 'filesystem',
            'type'         => 'embedded_php_in_asset',
            'severity'     => 'critical',
            'confidence'   => 95,
            'file_path'    => $file_path,
            'line_number'  => $lineNum,
            'code_snippet' => substr(trim((string) strtok($phpSegment, "\r\n")), 0, 200),
            'description'  => "Executable PHP polyglot payload embedded inside .{$ext} binary/image asset.",
            'evidence'     => "Embedded <?php polyglot executable payload in .{$ext} file.",
        ]);
    }

    /**
     * Strictly verify files against official WordPress.org release manifests (Core, Plugins, Themes)
     * and strictly detect modified files or unknown rogue files inside core, root, or official components.
     *
     * @param string     $file_path
     * @param string     $scan_id
     * @param array|null $custom_options
     * @return Finding[]
     */
    private function verify_official_integrity($file_path, $scan_id, ?array $custom_options = null) {
        $findings     = [];
        $run_all      = ($custom_options === null);
        $do_core      = $run_all || !empty($custom_options['scan_core_integrity']);
        $do_unbundled = $run_all || !empty($custom_options['scan_unbundled_files']);
        $do_plugins   = $run_all || !empty($custom_options['scan_plugin_integrity']);
        $do_themes    = $run_all || !empty($custom_options['scan_theme_integrity']);

        // 1. Core & Root Integrity Verification
        if ($do_core || $do_unbundled) {
            $core_check = \WebCareProScanner\Integrity\ChecksumProvider::verify_core_file($file_path);
            if ($core_check['status'] === 'modified' && $do_core) {
                $findings[] = new Finding([
                    'engine'      => 'integrity-core',
                    'type'        => 'modified_core_file',
                    'severity'    => 'high',
                    'confidence'  => 99,
                    'file_path'   => wp_normalize_path($file_path),
                    'description' => "WordPress core file differs from the official checksum: {$core_check['rel_file']}",
                    'evidence'    => "Expected: {$core_check['expected']}, Actual: {$core_check['actual']}"
                ]);
            } elseif ($core_check['status'] === 'unknown' && $do_unbundled) {
                $basename_lower = strtolower(basename($file_path));
                $norm_path = str_replace('\\', '/', $file_path);

                if (strpos($norm_path, '/.well-known/') !== false) {
                    return $findings;
                }
                if ($basename_lower === '.htaccess') {
                    if (class_exists('\\WebCareProScanner\\System\\SettingsManager') && \WebCareProScanner\System\SettingsManager::is_safe_protective_htaccess($file_path)) {
                        return $findings;
                    }
                }
                if ($basename_lower === 'wordfence-waf.php') {
                    $content = @file_get_contents($file_path, false, null, 0, 8192);
                    if ($content !== false && (strpos($content, 'WFWAF_LOG_PATH') !== false || strpos($content, 'wordfence/waf/bootstrap.php') !== false || strpos($content, 'wordfence') !== false)) {
                        return $findings;
                    }
                }

                $ext = strtolower(pathinfo($file_path, PATHINFO_EXTENSION));
                $is_executable = in_array($ext, ['php', 'phtml', 'php5', 'php7', 'phar', 'inc', 'cgi', 'sh', 'pl'], true);
                $findings[] = new Finding([
                    'engine'      => 'integrity-core',
                    'type'        => 'unknown_core_file',
                    'severity'    => $is_executable ? 'high' : 'medium',
                    'confidence'  => 95,
                    'file_path'   => wp_normalize_path($file_path),
                    'description' => "Unrecognized/unknown file found inside WordPress core/root: {$core_check['rel_file']}",
                    'evidence'    => "File '{$core_check['rel_file']}' is not part of the official WordPress release manifest."
                ]);
            }
        }

        // 2. Official Plugins Integrity Verification
        if ($do_plugins) {
            $plugin_check = \WebCareProScanner\Integrity\ChecksumProvider::verify_plugin_file($file_path);
            if ($plugin_check['status'] === 'modified') {
                $findings[] = new Finding([
                    'engine'      => 'integrity-plugin',
                    'type'        => 'modified_plugin_file',
                    'severity'    => 'high',
                    'confidence'  => 95,
                    'file_path'   => wp_normalize_path($file_path),
                    'description' => "Plugin file differs from official WordPress.org checksum: {$plugin_check['slug']}/{$plugin_check['rel_file']}",
                    'evidence'    => "Expected: {$plugin_check['expected']}, Actual: {$plugin_check['actual']}"
                ]);
            } elseif ($plugin_check['status'] === 'unknown' && ($run_all || $do_unbundled || $do_plugins)) {
                $ext = strtolower(pathinfo($file_path, PATHINFO_EXTENSION));
                $is_executable = in_array($ext, ['php', 'phtml', 'php5', 'php7', 'phar', 'inc', 'cgi', 'sh', 'pl'], true);
                $findings[] = new Finding([
                    'engine'      => 'integrity-plugin',
                    'type'        => 'unknown_plugin_file',
                    'severity'    => $is_executable ? 'medium' : 'low',
                    'confidence'  => $is_executable ? 82 : 70,
                    'file_path'   => wp_normalize_path($file_path),
                    'description' => "Unlisted file found inside {$plugin_check['slug']} directory: {$plugin_check['rel_file']}. May be from a premium extension, custom code, or generated asset; verify before removing.",
                    'evidence'    => "File '{$plugin_check['rel_file']}' is not part of the reference WordPress.org release manifest for plugin {$plugin_check['slug']}."
                ]);
            }
        }

        // 3. Official Themes Integrity Verification
        if ($do_themes) {
            $theme_check = \WebCareProScanner\Integrity\ChecksumProvider::verify_theme_file($file_path);
            if ($theme_check['status'] === 'modified') {
                $findings[] = new Finding([
                    'engine'      => 'integrity-theme',
                    'type'        => 'modified_theme_file',
                    'severity'    => 'high',
                    'confidence'  => 95,
                    'file_path'   => wp_normalize_path($file_path),
                    'description' => "Theme file differs from official WordPress.org checksum: {$theme_check['slug']}/{$theme_check['rel_file']}",
                    'evidence'    => "Expected: {$theme_check['expected']}, Actual: {$theme_check['actual']}"
                ]);
            } elseif ($theme_check['status'] === 'unknown' && ($run_all || $do_unbundled || $do_themes)) {
                $ext = strtolower(pathinfo($file_path, PATHINFO_EXTENSION));
                $is_executable = in_array($ext, ['php', 'phtml', 'php5', 'php7', 'phar', 'inc', 'cgi', 'sh', 'pl'], true);
                $findings[] = new Finding([
                    'engine'      => 'integrity-theme',
                    'type'        => 'unknown_theme_file',
                    'severity'    => $is_executable ? 'medium' : 'low',
                    'confidence'  => $is_executable ? 82 : 70,
                    'file_path'   => wp_normalize_path($file_path),
                    'description' => "Unlisted file found inside {$theme_check['slug']} theme directory: {$theme_check['rel_file']}. May be a custom template or built asset; verify before removing.",
                    'evidence'    => "File '{$theme_check['rel_file']}' is not part of the reference WordPress.org release manifest for theme {$theme_check['slug']}."
                ]);
            }
        }

        if (!empty($findings) && class_exists(\WebCareProScanner\Findings\ConfidenceQuorumEvaluator::class)) {
            $findings = \WebCareProScanner\Findings\ConfidenceQuorumEvaluator::apply_quorum($findings, $file_path);
        }

        return $findings;
    }
}
