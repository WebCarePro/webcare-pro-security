<?php
namespace WebCareProScanner\Database;

use WebCareProScanner\Findings\Finding;

if (!defined('ABSPATH')) {
    exit;
}

class OptionScanner {

    private $serialized_scanner;

    public function __construct() {
        $this->serialized_scanner = new SerializedDataScanner();
    }

    /**
     * Scan wp_options table for suspicious options and configuration anomalies.
     *
     * @param string $scan_id
     * @return Finding[]
     */
    public function scan_options($scan_id) {
        global $wpdb;
        $findings = [];
        $options_table = $wpdb->prefix . 'options';

        // 1. Check home & siteurl options for suspicious external redirection & baseline integrity
        $siteurl = get_option('siteurl');
        $home = get_option('home');

        if (!empty($siteurl) && !empty($home)) {
            $parsed_siteurl = wp_parse_url($siteurl, PHP_URL_HOST);
            $parsed_home = wp_parse_url($home, PHP_URL_HOST);
            if ($parsed_siteurl && $parsed_home && strtolower($parsed_siteurl) !== strtolower($parsed_home)) {
                $findings[] = new Finding([
                    'engine'      => 'database-options',
                    'type'        => 'siteurl_home_mismatch',
                    'severity'    => 'medium',
                    'confidence'  => 85,
                    'file_path'   => $options_table . ':siteurl/home',
                    'description' => "siteurl ($siteurl) does not match home ($home) host. Possible domain hijacking or redirection.",
                    'evidence'    => "siteurl host: $parsed_siteurl, home host: $parsed_home"
                ]);
            }
        }

        if (class_exists('\\WebCareProScanner\\Firewall\\RedirectCanaryEngine')) {
            $baseline_check = \WebCareProScanner\Firewall\RedirectCanaryEngine::verify_database_core_urls();
            if (!empty($baseline_check) && empty($baseline_check['clean']) && !empty($baseline_check['message'])) {
                $findings[] = new Finding([
                    'engine'      => 'database-options',
                    'type'        => 'database_url_hijacking',
                    'severity'    => 'critical',
                    'confidence'  => 100,
                    'file_path'   => $options_table . ':siteurl/home',
                    'description' => sprintf(
                        /* translators: %s: details */
                        __('Core WordPress database URL hijacking detected! %s', 'webcare-pro-security'),
                        $baseline_check['message']
                    ),
                    'evidence'    => "siteurl: {$siteurl} | home: {$home}",
                ]);
            }
        }

        // 1b. In-Memory Object Cache (Redis / Memcached / APCu) RAM vs Disk Differential Audit
        if (class_exists('\\WebCareProScanner\\Integrity\\ObjectCacheIntegritySentinel')) {
            $cache_audit = \WebCareProScanner\Integrity\ObjectCacheIntegritySentinel::audit_ram_vs_disk();
            if (!empty($cache_audit['critical_issues'])) {
                foreach ($cache_audit['critical_issues'] as $crit) {
                    $findings[] = new Finding([
                        'engine'      => 'database-options',
                        'type'        => 'object_cache_poisoning_detected',
                        'severity'    => 'critical',
                        'confidence'  => 100,
                        'file_path'   => 'ram:object-cache:' . $crit['option_name'],
                        'description' => sprintf(
                            /* translators: 1: option name, 2: threat forensics */
                            __('In-Memory Object Cache Poisoning on "%1$s": %2$s', 'webcare-pro-security'),
                            $crit['option_name'],
                            $crit['forensics']
                        ),
                        'evidence'    => "Key: {$crit['option_name']} | DB Truth: {$crit['db_value']} | Live RAM: {$crit['ram_value']}",
                    ]);
                }
            }
            if (!empty($cache_audit['suspicious_sinks'])) {
                foreach ($cache_audit['suspicious_sinks'] as $sink) {
                    $findings[] = new Finding([
                        'engine'      => 'database-options',
                        'type'        => 'object_cache_execution_sink',
                        'severity'    => 'critical',
                        'confidence'  => 95,
                        'file_path'   => 'ram:object-cache:' . $sink['option_name'],
                        'description' => sprintf(
                            /* translators: 1: option name, 2: sink message */
                            __('Fileless Execution Sink in Object Cache "%1$s": %2$s', 'webcare-pro-security'),
                            $sink['option_name'],
                            $sink['message']
                        ),
                        'evidence'    => 'Snippet: ' . $sink['snippet'],
                        'code_snippet'=> substr($sink['snippet'], 0, 150),
                    ]);
                }
            }
        }

        // 1c. Privilege-Escalation Takeover Check: default_role + users_can_register & upload_path hijacking
        $default_role = strtolower((string) get_option('default_role', 'subscriber'));
        $anyone_can_register = (bool) get_option('users_can_register', false);
        $role_object = get_role($default_role);
        $sensitive_caps = ['manage_options', 'promote_users', 'edit_users', 'install_plugins', 'activate_plugins', 'unfiltered_html'];
        $privileged_caps = $role_object ? array_intersect($sensitive_caps, array_keys(array_filter($role_object->capabilities))) : [];
        if ($privileged_caps !== [] || in_array($default_role, ['administrator', 'editor', 'shop_manager', 'author'], true)) {
            $is_crit = ($default_role === 'administrator' || ($anyone_can_register && $privileged_caps !== []));
            $findings[] = new Finding([
                'engine'      => 'database-options',
                'type'        => 'rogue_default_role_escalation',
                'severity'    => $is_crit ? 'critical' : 'high',
                'confidence'  => 100,
                'file_path'   => $options_table . ':default_role',
                'description' => sprintf(
                    "The default registration role '%s' has elevated access%s. Review the role assigned to new accounts.",
                    $default_role,
                    $anyone_can_register ? ' while open user registration (users_can_register=1) is ENABLED' : ''
                ),
                'evidence'    => "default_role={$default_role}, users_can_register=" . ($anyone_can_register ? '1' : '0'),
            ]);
        }

        $upload_path_opt = trim((string) get_option('upload_path', ''));
        if ($upload_path_opt !== '' && (str_contains($upload_path_opt, '..') || str_starts_with($upload_path_opt, '/tmp') || str_starts_with($upload_path_opt, '/var/tmp'))) {
            $findings[] = new Finding([
                'engine'      => 'database-options',
                'type'        => 'suspicious_upload_path_option',
                'severity'    => 'high',
                'confidence'  => 95,
                'file_path'   => $options_table . ':upload_path',
                'description' => "Database option 'upload_path' points to a suspicious traversal or temporary directory ('{$upload_path_opt}').",
                'evidence'    => "upload_path={$upload_path_opt}",
            ]);
        }

        // 2. Check for oversized autoloaded options (WP 7.0+ autoload values: 'yes', 'on', 'auto', 'auto-on')
        $large_options_sql = "SELECT option_name, LENGTH(option_value) AS value_len FROM `{$options_table}` WHERE autoload IN ('yes', 'on', 'auto', 'auto-on') HAVING value_len > 500000 ORDER BY value_len DESC LIMIT 10";
        // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared
        $large_options = $wpdb->get_results($large_options_sql);

        if (!empty($large_options)) {
            foreach ($large_options as $opt) {
                $kb = round($opt->value_len / 1024, 2);
                $findings[] = new Finding([
                    'engine'      => 'database-options',
                    'type'        => 'oversized_autoload_option',
                    'severity'    => 'medium',
                    'confidence'  => 95,
                    'file_path'   => $options_table . ':' . $opt->option_name,
                    'description' => "Autoloaded option '{$opt->option_name}' is unusually large ({$kb} KB). May cause severe performance degradation or conceal payloads.",
                    'evidence'    => "Option: {$opt->option_name}, Size: {$kb} KB"
                ]);
            }
        }

        // 3. Inspect cron option for suspicious hooks or callbacks
        $cron_data = get_option('cron');
        if (is_array($cron_data)) {
            $caf_contracts   = (
                class_exists(\WebCareProScanner\Core\CompiledStackManifest::class)
                && method_exists(\WebCareProScanner\Core\CompiledStackManifest::class, 'get_caf_contracts')
            )
                ? \WebCareProScanner\Core\CompiledStackManifest::get_caf_contracts()
                : [];
            $safe_cron_hooks = is_array($caf_contracts['safe_cron_hooks'] ?? null)
                ? $caf_contracts['safe_cron_hooks']
                : [];

            foreach ($cron_data as $timestamp => $hooks) {
                if (!is_array($hooks)) continue;
                foreach ($hooks as $hook => $details) {
                    if (is_string($hook) && isset($safe_cron_hooks[strtolower($hook)])) {
                        continue;
                    }
                    // Check for eval or base64 patterns at token boundaries in hook name (never substrings like 'revalidate')
                    if (preg_match('/(?:^|[^a-z0-9])(eval|base64|assert|passthru|shell_exec|system)(?:$|[^a-z0-9])/i', (string) $hook)) {
                        $findings[] = new Finding([
                            'engine'      => 'database-options',
                            'type'        => 'suspicious_cron_hook',
                            'severity'    => 'critical',
                            'confidence'  => 99,
                            'file_path'   => $options_table . ':cron',
                            'description' => "Suspicious cron hook detected: '{$hook}'. Cron tasks are a common malware persistence vector.",
                            'evidence'    => "Hook: $hook, Timestamp: $timestamp"
                        ]);
                    }
                }
            }
        }

        // 4. Inspect active_plugins option for phantom or hidden plugins
        $active_plugins = get_option('active_plugins');
        if (is_array($active_plugins)) {
            foreach ($active_plugins as $plugin_rel_path) {
                $full_path = WP_PLUGIN_DIR . '/' . $plugin_rel_path;
                if (!file_exists($full_path)) {
                    $findings[] = new Finding([
                        'engine'      => 'database-options',
                        'type'        => 'phantom_active_plugin',
                        'severity'    => 'medium',
                        'confidence'  => 90,
                        'file_path'   => $options_table . ':active_plugins',
                        'description' => "Active plugin entry references a non-existent file: '{$plugin_rel_path}'.",
                        'evidence'    => "Missing file: $full_path"
                    ]);
                }
            }
        }

        // 5. Inspect widget and script injection options for cloaked redirects, meta-refresh, and Web3 loaders
        $target_option_patterns = [
            'widget_text',
            'widget_custom_html',
            'widget_block',
            'sidebars_widgets',
            'insert_headers_and_footers',
            'insert_headers_and_footers_scripts',
            'wp_head_scripts',
            'wp_footer_scripts',
            'header_scripts',
            'footer_scripts',
            'custom_css_post_id',
            'elementor_custom_snippets',
            'genesis_header_scripts',
            'genesis_footer_scripts',
            'wp_scripts',
            'custom_js',
        ];

        $escaped_options = "'" . implode("', '", array_map('esc_sql', $target_option_patterns)) . "'";
        $script_options_sql = "SELECT option_name, option_value FROM `{$options_table}` WHERE option_name IN ({$escaped_options}) OR option_name LIKE 'widget_%' LIMIT 200";
        // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared
        $script_options = $wpdb->get_results($script_options_sql);

        if (!empty($script_options)) {
            $html_analyzer = new \WebCareProScanner\Content\HTMLAnalyzer();
            $url_scanner   = new \WebCareProScanner\Content\URLScanner();

            foreach ($script_options as $s_opt) {
                if (SerializedDataScanner::is_serialized($s_opt->option_value)) {
                    $pop_hit = $this->serialized_scanner->inspect_serialized_string((string) $s_opt->option_value);
                    if ($pop_hit !== null) {
                        $findings[] = new Finding([
                            'engine'       => 'database-options',
                            'type'         => $pop_hit['type'] ?? 'serialized_object_injection',
                            'severity'     => $pop_hit['severity'] ?? 'critical',
                            'confidence'   => $pop_hit['confidence'] ?? 95,
                            'file_path'    => $options_table . ':' . $s_opt->option_name,
                            'description'  => sprintf('PHP Object Injection POP-chain gadget detected in option "%s": %s', $s_opt->option_name, $pop_hit['desc'] ?? ''),
                            'evidence'     => $pop_hit['evidence'] ?? '',
                            'code_snippet' => substr((string) $s_opt->option_value, 0, 200),
                        ]);
                    }
                }

                $raw_val = SerializedDataScanner::safe_unserialize($s_opt->option_value);
                $opt_text = stripslashes(is_array($raw_val) || is_object($raw_val) ? wp_json_encode($raw_val, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) : (string) $raw_val);

                if (empty($opt_text) || strlen($opt_text) < 15) {
                    continue;
                }

                // Check HTML analyzer detections for meta refresh, base href, prompt injection, and inline redirects
                $hits = $html_analyzer->detect_hidden_elements($opt_text);
                foreach ($hits as $hit) {
                    if (in_array($hit['type'], ['content_meta_refresh_redirect', 'content_base_href_hijack', 'content_dom_redirect', 'content_malicious_inline_js', 'hidden_iframe', 'remote_script_injection', 'unicode_tag_smuggling', 'indirect_prompt_injection'], true)) {
                        $findings[] = new Finding([
                            'engine'      => 'database-options',
                            'type'        => 'option_script_redirect_injection',
                            'severity'    => 'critical',
                            'confidence'  => 98,
                            'file_path'   => $options_table . ':' . $s_opt->option_name,
                            'description' => sprintf(
                                /* translators: 1: option name, 2: threat description */
                                __('Injected redirect or script exploit detected in database option "%1$s": %2$s', 'webcare-pro-security'),
                                $s_opt->option_name,
                                $hit['desc']
                            ),
                            'evidence'    => 'Option: ' . $s_opt->option_name . ' | Snippet: ' . $hit['snippet'],
                            'code_snippet'=> substr($hit['snippet'], 0, 150),
                        ]);
                    }
                }

                // Check URL threat intelligence on widget/header/footer options
                foreach ($url_scanner->scan_urls($opt_text) as $uh) {
                    if (($uh['severity'] ?? 'low') === 'low') {
                        continue;
                    }
                    $findings[] = new Finding([
                        'engine'      => 'database-options',
                        'type'        => $uh['type'] ?? 'suspicious_option_url',
                        'severity'    => $uh['severity'] ?? 'high',
                        'confidence'  => $uh['confidence'] ?? 85,
                        'file_path'   => $options_table . ':' . $s_opt->option_name,
                        'description' => sprintf('Suspicious external URL in option "%s": %s', $s_opt->option_name, $uh['desc'] ?? ''),
                        'evidence'    => 'URL: ' . ($uh['url'] ?? ''),
                    ]);
                }
            }
        }

        return $findings;
    }
}
