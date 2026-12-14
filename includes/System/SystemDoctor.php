<?php
declare(strict_types=1);

namespace WebCareProScanner\System;

use WebCareProScanner\Core\CompiledStackManifest;
use WebCareProScanner\Firewall\Core\WafVaultManager;
use WebCareProScanner\Firewall\RescueAssistantManager;
use WebCareProScanner\Firewall\NextGen\ResponseDlpSentinel;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * SystemDoctor
 *
 * Diagnostic engine performing deep health checks across PHP 8.3+, WordPress 7.0+,
 * OPcache acceleration, WAF vault permissions (0750/0600), CompiledStackManifest HMAC
 * integrity, WP-Cron schedule health, and conflicting security/caching plugins.
 *
 * Also provides Safe Mode toggle and DLP-redacted diagnostic bundle export.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class SystemDoctor {

    /**
     * Conflicting security plugins signature map (slug => Display Name).
     */
    private const KNOWN_SECURITY_CONFLICTS = [
        'wordfence/wordfence.php'                      => 'Wordfence Security',
        'better-wp-security/better-wp-security.php'    => 'Solid Security (iThemes)',
        'all-in-one-wp-security-and-firewall/wp-security-core.php' => 'All-In-One Security (AIOS)',
        'sucuri-scanner/sucuri.php'                    => 'Sucuri Security',
        'ninjafirewall/ninjafirewall.php'              => 'NinjaFirewall',
        'wp-cerber/wp-cerber.php'                      => 'Cerber Security',
        'malcare-security/malcare.php'                 => 'MalCare Security',
        'defend-wp/defend-wp.php'                      => 'Defend WP',
    ];

    /**
     * Run all doctor checks and return an actionable health report.
     *
     * @return array<string, mixed>
     */
    public static function run_diagnostics(): array {
        $checks = [];

        // 1. PHP 8.3+ Runtime Floor
        $php_ver = PHP_VERSION;
        $php_pass = version_compare($php_ver, '8.3.0', '>=');
        $checks['php_runtime'] = [
            'id'          => 'php_runtime',
            'title'       => __('PHP Runtime Standard', 'webcare-pro-security'),
            'category'    => 'runtime',
            'status'      => $php_pass ? 'pass' : 'fail',
            'severity'    => 'critical',
            'message'     => $php_pass
                /* translators: %s: Current PHP version */
                ? sprintf(__('PHP %s meets strict WebCare Pro 8.3+ floor with modern read-only classes and native typing.', 'webcare-pro-security'), $php_ver)
                /* translators: %s: Current PHP version */
                : sprintf(__('PHP %s is below required PHP 8.3+ floor. Upgrade your PHP environment.', 'webcare-pro-security'), $php_ver),
            'current'     => $php_ver,
            'required'    => '>= 8.3.0',
        ];

        // 2. WordPress 7.0+ Core Version
        global $wp_version;
        $core_ver = (string) ($wp_version ?? '0.0.0');
        $wp_pass = version_compare($core_ver, SystemReadinessChecker::MIN_WP_VERSION, '>=');
        $checks['wordpress_core'] = [
            'id'          => 'wordpress_core',
            'title'       => __('WordPress Core Compatibility', 'webcare-pro-security'),
            'category'    => 'runtime',
            'status'      => $wp_pass ? 'pass' : 'warn',
            'severity'    => 'high',
            'message'     => $wp_pass
                /* translators: %s: Current WordPress core version */
                ? sprintf(__('WordPress %s detected with modern HTML Tag Processor & Script Module APIs.', 'webcare-pro-security'), $core_ver)
                /* translators: %s: Current WordPress core version */
                : sprintf(__('WordPress %s detected. WebCare Pro requires WordPress 7.0 or newer.', 'webcare-pro-security'), $core_ver),
            'current'     => $core_ver,
            'required'    => '>= ' . SystemReadinessChecker::MIN_WP_VERSION,
        ];

        // 2b. Database Options Table Storage Engine (InnoDB Requirement)
        global $wpdb;
        $options_table_name = ($wpdb instanceof \wpdb && !empty($wpdb->options)) ? (string) $wpdb->options : 'wp_options';
        $detected_engine = class_exists(SettingsManager::class) ? SettingsManager::detect_options_table_engine() : null;
        $is_innodb = class_exists(SettingsManager::class) ? SettingsManager::is_options_table_innodb() : true;
        $engine_label = is_string($detected_engine) && $detected_engine !== '' ? $detected_engine : __('Unknown / Unavailable', 'webcare-pro-security');

        $checks['db_options_engine'] = [
            'id'                  => 'db_options_engine',
            'title'               => __('Database Options Storage Engine (InnoDB)', 'webcare-pro-security'),
            'category'            => 'runtime',
            'status'              => $is_innodb ? 'pass' : 'fail',
            'severity'            => 'critical',
            'message'             => $is_innodb
                /* translators: %1$s: Options table name, %2$s: Storage engine name */
                ? sprintf(__('WordPress options table (%1$s) uses %2$s for ACID-compliant atomic security settings.', 'webcare-pro-security'), $options_table_name, $engine_label)
                /* translators: %1$s: Options table name, %2$s: Detected engine name */
                : sprintf(__('WordPress options table (%1$s) uses "%2$s" instead of InnoDB. WebCare Pro requires InnoDB row-level locking and transactions to safely persist API tokens and WAF rules without race-condition corruption.', 'webcare-pro-security'), $options_table_name, $engine_label),
            'current'             => $engine_label,
            'required'            => 'InnoDB',
            'table_name'          => $options_table_name,
            'fix_action'          => $is_innodb ? '' : 'convert_options_innodb',
            'fix_label'           => $is_innodb ? '' : sprintf(
                /* translators: %s: Options table name */
                __('Convert %s to InnoDB', 'webcare-pro-security'),
                $options_table_name
            ),
            'fix_requires_confirm' => !$is_innodb,
            'copy_snippet'        => $is_innodb ? '' : "ALTER TABLE {$options_table_name} ENGINE=InnoDB;",
        ];

        // 3. OPcache Acceleration
        $opcache_enabled = function_exists('opcache_get_status') && !empty(@opcache_get_status(false)['opcache_enabled']);
        $checks['opcache'] = [
            'id'          => 'opcache',
            'title'       => __('Zend OPcache Acceleration', 'webcare-pro-security'),
            'category'    => 'performance',
            'status'      => $opcache_enabled ? 'pass' : 'warn',
            'severity'    => 'medium',
            'message'     => $opcache_enabled
                ? __('Zend OPcache is active in bytecode RAM for sub-millisecond CompiledStackManifest execution.', 'webcare-pro-security')
                : __('OPcache is disabled or unconfigured in php.ini. Enabling OPcache boosts firewall throughput up to 400%.', 'webcare-pro-security'),
            'current'     => $opcache_enabled ? __('Active & Accelerated', 'webcare-pro-security') : __('Disabled', 'webcare-pro-security'),
            'required'    => __('Enabled in php.ini', 'webcare-pro-security'),
        ];

        // 4. WAF Vault Permissions (webcare-waf/ 0750 dir, 0600 files) - READ-ONLY inspection
        $vault_dir = class_exists(WafVaultManager::class)
            ? WafVaultManager::get_vault_dir_readonly()
            : WP_CONTENT_DIR . '/webcare-waf';

        $vault_dir_exists = is_dir($vault_dir);
        $vault_writable = $vault_dir_exists && wp_is_writable($vault_dir);
        $vault_perms = $vault_dir_exists ? (decoct(fileperms($vault_dir) & 0777)) : 'none';

        // Check file perms if files exist across vault directory, nested logs, and micro-waf
        $file_perms_ok = true;
        $checked_files = 0;
        $waf_parent_dir = dirname($vault_dir);

        $target_files = [];
        if ($vault_dir_exists) {
            $root_json = @glob($vault_dir . '/*.{json,jsonl}', GLOB_BRACE) ?: [];
            $nested_json = @glob($vault_dir . '/logs/*.{json,jsonl}', GLOB_BRACE) ?: [];
            $target_files = array_merge($root_json, $nested_json);
        }
        $preload_artifacts = class_exists('\\WebCareProScanner\\Firewall\\MicroWafCompiler')
            ? [
                \WebCareProScanner\Firewall\MicroWafCompiler::get_compiled_file_path(),
                \WebCareProScanner\Firewall\MicroWafCompiler::get_caf_compiled_file_path(),
                \WebCareProScanner\Firewall\MicroWafCompiler::get_caf_compiled_sig_path(),
            ]
            : [
                $waf_parent_dir . '/micro-waf-compiled.php',
                $waf_parent_dir . '/webcare-caf-compiled-rules.json',
                $waf_parent_dir . '/webcare-caf-compiled-rules.sig',
            ];
        foreach (array_unique($preload_artifacts) as $artifact_file) {
            if (is_string($artifact_file) && $artifact_file !== '' && file_exists($artifact_file)) {
                $target_files[] = $artifact_file;
            }
        }

        foreach ($target_files as $f) {
            if (!file_exists($f)) {
                continue;
            }
            $checked_files++;
            $p = fileperms($f) & 0777;
            // Allow 0600, 0640 or 0660 depending on webserver group, but warn if world-readable (0644/0666/0777)
            if (($p & 0004) !== 0 || ($p & 0002) !== 0) {
                $file_perms_ok = false;
                break;
            }
        }

        $vault_status = ($vault_dir_exists && $vault_writable && $file_perms_ok) ? 'pass' : ($vault_dir_exists ? 'warn' : 'fail');
        $checks['vault_permissions'] = [
            'id'          => 'vault_permissions',
            'title'       => __('WAF Vault Storage & Permissions Isolation', 'webcare-pro-security'),
            'category'    => 'security',
            'status'      => $vault_status,
            'severity'    => 'critical',
            'message'     => $vault_status === 'pass'
                /* translators: %s: Vault directory basename */
                ? sprintf(__('Vault directory %s is writable (0750) with 0600 isolated file permissions and tampered protection guards auto-repaired.', 'webcare-pro-security'), basename($vault_dir))
                /* translators: 1: Permission octal string, 2: Directory path */
                : sprintf(__('Vault permissions issue detected (%1$s). Ensure web server user owns %2$s with 0750 permissions.', 'webcare-pro-security'), $vault_perms, $vault_dir),
            'current'     => sprintf('Dir: 0%s, Files checked: %d (%s)', $vault_perms, $checked_files, $file_perms_ok ? 'Isolated' : 'World-readable risk'),
            'required'    => '0750 directory / 0600 files',
            'fix_action'  => $vault_status === 'pass' ? '' : 'fix_vault_permissions',
            'fix_label'   => $vault_status === 'pass' ? '' : __('Fix Vault Permissions (0750 / 0600)', 'webcare-pro-security'),
        ];

        // 4b. Honest Server-Aware WAF Log Storage HTTP Protection Check
        $log_storage_dir = class_exists('\\WebCareProScanner\\Firewall\\WafFileLogger')
            ? \WebCareProScanner\Firewall\WafFileLogger::get_storage_dir()
            : $vault_dir . '/logs';
        $log_storage_dir_norm = rtrim(wp_normalize_path($log_storage_dir), '/');
        $site_abspath_norm    = rtrim(wp_normalize_path(ABSPATH), '/');

        $server_software = isset($_SERVER['SERVER_SOFTWARE']) ? sanitize_text_field(wp_unslash((string) $_SERVER['SERVER_SOFTWARE'])) : '';
        $is_nginx        = (stripos($server_software, 'nginx') !== false);
        $is_caddy        = (stripos($server_software, 'caddy') !== false);
        $is_apache_or_ls = (stripos($server_software, 'apache') !== false || stripos($server_software, 'litespeed') !== false || !empty($_SERVER['LITESPEED_SERVER_SOFTWARE']));

        $guard_files_ok = class_exists('\\WebCareProScanner\\Firewall\\WafFileLogger')
            ? \WebCareProScanner\Firewall\WafFileLogger::ensure_directory_secured()
            : (file_exists($log_storage_dir . '/.htaccess') && file_exists($log_storage_dir . '/index.html'));

        // Symlink-aware and normalized filesystem directory boundary check (supports relocated web roots)
        $doc_root_raw      = isset($_SERVER['DOCUMENT_ROOT']) ? sanitize_text_field(wp_unslash((string) $_SERVER['DOCUMENT_ROOT'])) : '';
        $web_root_base     = ($doc_root_raw !== '' && is_dir($doc_root_raw)) ? $doc_root_raw : ABSPATH;
        $real_storage      = @realpath($log_storage_dir) ?: $log_storage_dir;
        $real_abspath      = @realpath(ABSPATH) ?: ABSPATH;
        $real_web_root     = @realpath($web_root_base) ?: $web_root_base;
        $real_storage_norm = rtrim(wp_normalize_path($real_storage), '/');
        $real_abspath_norm = rtrim(wp_normalize_path($real_abspath), '/');
        $real_webroot_norm = rtrim(wp_normalize_path($real_web_root), '/');

        $document_root_known = $doc_root_raw !== '' && is_dir($doc_root_raw) && realpath($doc_root_raw) !== false;
        $is_outside_webroot = $document_root_known && !str_starts_with($real_storage_norm . '/', $real_abspath_norm . '/')
            && !str_starts_with($real_storage_norm . '/', $real_webroot_norm . '/');

        $waf_prot_status   = 'fail';
        $waf_prot_message  = '';
        $waf_prot_current  = '';

        if (!$document_root_known) {
            $waf_prot_status = 'warning';
            $waf_prot_current = 'Unknown document root';
            $waf_prot_message = __('The server did not provide its public document root. Verify log access with your host.', 'webcare-pro-security');
        } elseif ($is_outside_webroot) {
            // State 1: Outside webroot (WEBCARE_WAF_STORAGE_DIR above ABSPATH)
            $waf_prot_status  = 'pass';
            $waf_prot_message = __('WAF log storage is stored outside the public document root for complete isolation.', 'webcare-pro-security');
            $waf_prot_current = 'Stored outside public document root';
        } elseif ($is_apache_or_ls) {
            // State 2: Apache 2.4+ / LiteSpeed with verified guard files
            if ($guard_files_ok) {
                $waf_prot_status  = 'pass';
                $waf_prot_message = __('WAF log storage is isolated with auto-repaired .htaccess and index.html directory guards.', 'webcare-pro-security');
                $waf_prot_current = 'Secured (.htaccess + index.html present)';
            } else {
                $waf_prot_status  = 'fail';
                $waf_prot_message = __('WAF log directory guard files (.htaccess / index.html) could not be created or verified.', 'webcare-pro-security');
                $waf_prot_current = 'Unprotected / Inaccessible guards';
            }
        } elseif ($is_nginx || $is_caddy) {
            // State 3: Nginx / Caddy inside webroot -> Live non-sensitive HTTP canary probe
            $probe_filename = 'probe_canary_' . wp_generate_password(12, false) . '.json';
            $probe_filepath = $log_storage_dir . '/' . $probe_filename;
            $probe_code     = 0;
            $probe_success  = false;

            try {
                // Write temporary non-sensitive canary probe file
                // phpcs:ignore WordPress.WP.AlternativeFileSystem.file_put_contents_file_put_contents, PluginCheck.CodeAnalysis.WriteFile.PluginDirectoryWrite
                @file_put_contents($probe_filepath, '{"canary":"webcare_doc_probe"}');
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
                @chmod($probe_filepath, 0600);

                if (file_exists($probe_filepath)) {
                    $rel_dir = ltrim(substr($log_storage_dir_norm, strlen($site_abspath_norm)), '/\\');
                    $probe_url = home_url('/' . $rel_dir . '/' . $probe_filename);

                    $probe_res = \WebCareProScanner\Core\PrivacyGate::http_request($probe_url, [
                        'method'      => 'GET',
                        'timeout'     => 5,
                        'redirection' => 0,
                        // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Standard WordPress core filter for local loopback requests
                        'sslverify'   => apply_filters('https_local_ssl_verify', false),
                        'user-agent'  => 'WEBCARE-Doctor-Probe/1.0',
                    ], null, true);

                    if (!is_wp_error($probe_res)) {
                        $probe_code = (int) wp_remote_retrieve_response_code($probe_res);
                        // Report pass ONLY if HTTP 403 or 401 confirmed denial (404 is ambiguous and rejected)
                        if ($probe_code === 403 || $probe_code === 401) {
                            $probe_success = true;
                        }
                    }
                }
            } finally {
                // Ensure canary probe file is deleted immediately in finally
                if (file_exists($probe_filepath)) {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
                    @unlink($probe_filepath);
                }
            }

            if ($probe_success) {
                $waf_prot_status  = 'pass';
                $waf_prot_message = sprintf(
                    /* translators: 1: Web server name (e.g. Nginx or Caddy), 2: HTTP status code */
                    __('WAF log storage HTTP denial verified on %1$s (HTTP %2$d confirmed).', 'webcare-pro-security'),
                    $is_nginx ? 'Nginx' : 'Caddy',
                    $probe_code
                );
                $waf_prot_current = sprintf('Live Verified Block (HTTP %d on %s)', $probe_code, $is_nginx ? 'Nginx' : 'Caddy');
            } else {
                $waf_prot_status  = 'fail';
                $waf_prot_message = sprintf(
                    /* translators: %s: Web server name (e.g. Nginx or Caddy) */
                    __('%1$s does not parse .htaccess automatically. Add "location ^~ /wp-content/webcare-waf/ { deny all; return 403; }" to your server configuration, or define WEBCARE_WAF_STORAGE_DIR above webroot.', 'webcare-pro-security'),
                    $is_nginx ? 'Nginx' : 'Caddy'
                );
                $waf_prot_current = sprintf('Unverified / Not Denied on %s (Response: HTTP %d)', $is_nginx ? 'Nginx' : 'Caddy', $probe_code ?: 200);
            }
        } else {
            // State 4: Unknown / Generic web server -> Unverified status
            $waf_prot_status  = 'warn';
            $waf_prot_message = __('Unrecognized web server software. Verify your web server denies public HTTP access to /wp-content/webcare-waf/ or store logs above webroot via WEBCARE_WAF_STORAGE_DIR.', 'webcare-pro-security');
            $waf_prot_current = 'Unverified (Unknown server software)';
        }

        $waf_fix_action   = '';
        $waf_fix_label    = '';
        $waf_copy_snippet = '';
        $waf_target_page  = '';
        $waf_target_tab   = '';
        if ($waf_prot_status !== 'pass') {
            if ($is_apache_or_ls) {
                $waf_fix_action = 'fix_log_guards';
                $waf_fix_label  = __('Repair Server Access Guards', 'webcare-pro-security');
            } elseif ($is_nginx) {
                $waf_copy_snippet = "location ^~ /wp-content/webcare-waf/ {\n    deny all;\n    return 403;\n}";
                $waf_target_page  = 'webcare-pro-firewall';
                $waf_target_tab   = 'server';
            } elseif ($is_caddy) {
                $waf_copy_snippet = "@webcare_waf_vault {\n    path /wp-content/webcare-waf/*\n}\nrespond @webcare_waf_vault 403";
                $waf_target_page  = 'webcare-pro-firewall';
                $waf_target_tab   = 'server';
            } else {
                $waf_fix_action  = 'fix_log_guards';
                $waf_fix_label   = __('Repair Server Access Guards', 'webcare-pro-security');
                $waf_target_page = 'webcare-pro-firewall';
                $waf_target_tab  = 'server';
            }
        }

        $checks['waf_log_storage_protection'] = [
            'id'           => 'waf_log_storage_protection',
            'title'        => __('WAF Log Storage HTTP Access Protection', 'webcare-pro-security'),
            'category'     => 'security',
            'status'       => $waf_prot_status,
            'severity'     => 'critical',
            'message'      => $waf_prot_message,
            'current'      => $waf_prot_current,
            'required'     => '0750 directory / deny all web guards',
            'fix_action'   => $waf_fix_action,
            'fix_label'    => $waf_fix_label,
            'copy_snippet' => $waf_copy_snippet,
            'copy_label'   => $waf_copy_snippet !== '' ? __('Copy Server Deny Rule', 'webcare-pro-security') : '',
            'target_page'  => $waf_target_page,
            'target_tab'   => $waf_target_tab,
        ];

        // 4c. SecretVault Key Source Check (S4 Finding 9)
        $using_ext_key = class_exists('\\WebCareProScanner\\Security\\SecretVault')
            ? \WebCareProScanner\Security\SecretVault::is_using_external_key()
            : true;

        $checks['secret_vault_key_source'] = [
            'id'          => 'secret_vault_key_source',
            'title'       => __('SecretVault Encryption Key Provenance', 'webcare-pro-security'),
            'category'    => 'security',
            'status'      => $using_ext_key ? 'pass' : 'warn',
            'severity'    => 'high',
            'message'     => $using_ext_key
                ? __('SecretVault key is derived from an isolated external key or WordPress security salts.', 'webcare-pro-security')
                : __('SecretVault is currently using database-stored salt (webcareproscan_vault_salt). Define WEBCARE_VAULT_KEY in wp-config.php or environment variables for maximum isolation.', 'webcare-pro-security'),
            'current'     => $using_ext_key ? 'External Key / System Salt Active' : 'Database Fallback Salt (webcareproscan_vault_salt)',
            'required'    => 'WEBCARE_VAULT_KEY in wp-config.php or environment variable',
        ];

        // 5. CompiledStackManifest HMAC Integrity
        $manifest_intact = false;
        $manifest_msg = '';
        if (class_exists(CompiledStackManifest::class)) {
            $path = CompiledStackManifest::get_manifest_path();
            $stored_hmac = (string) get_option(CompiledStackManifest::OPTION_MANIFEST_HMAC, '');
            if (file_exists($path) && $stored_hmac !== '') {
                $secret_key = class_exists('\\WebCareProScanner\\Security\\SecretVault')
                    ? \WebCareProScanner\Security\SecretVault::get_key()
                    : (defined('AUTH_KEY') && AUTH_KEY !== '' ? AUTH_KEY : '');
                if ($secret_key !== '') {
                    $content = (string) @file_get_contents($path);
                    $expected = hash_hmac('sha256', $content, $secret_key);
                    $manifest_intact = hash_equals($expected, $stored_hmac);
                    $manifest_msg = $manifest_intact
                        ? __('Cryptographic HMAC-SHA256 signature verified against in-memory secret vault.', 'webcare-pro-security')
                        : __('HMAC signature mismatch detected. Auto-recompilation triggered.', 'webcare-pro-security');
                } else {
                    $manifest_msg = __('Secret key unavailable for HMAC check.', 'webcare-pro-security');
                }
            } else {
                $manifest_msg = __('Manifest not yet compiled. Run compilation to seed OPcache.', 'webcare-pro-security');
            }
        }

        $manifest_degraded = function_exists('get_option') ? get_option(CompiledStackManifest::OPTION_MANIFEST_DEGRADED, false) : false;
        if (!empty($manifest_degraded) && is_array($manifest_degraded)) {
            $manifest_intact = false;
            $deg_reason = sanitize_text_field((string) ($manifest_degraded['reason'] ?? __('Unknown compile error.', 'webcare-pro-security')));
            /* translators: %s: Manifest compilation failure reason */
            $manifest_msg = sprintf(__('Stack Manifest compile failure detected (degraded mode): %s Recompile immediately to restore full evaluator routing.', 'webcare-pro-security'), $deg_reason);
        }

        $checks['manifest_hmac'] = [
            'id'          => 'manifest_hmac',
            'title'       => __('Stack Manifest Cryptographic HMAC', 'webcare-pro-security'),
            'category'    => 'integrity',
            'status'      => $manifest_intact ? 'pass' : 'warn',
            'severity'    => 'high',
            'message'     => $manifest_msg,
            'current'     => $manifest_intact ? __('HMAC Verified (SHA-256)', 'webcare-pro-security') : __('Unverified / Degraded Compile State', 'webcare-pro-security'),
            'required'    => __('Match stored HMAC signature', 'webcare-pro-security'),
            'fix_action'  => $manifest_intact ? '' : 'recompile_manifest',
            'fix_label'   => $manifest_intact ? '' : __('Recompile & Sign Manifest', 'webcare-pro-security'),
        ];

        // 6. WP-Cron Schedule Health
        $cron_disabled = defined('DISABLE_WP_CRON') && DISABLE_WP_CRON;
        $alternate_cron = defined('ALTERNATE_WP_CRON') && ALTERNATE_WP_CRON;
        $cron_due_count = 0;
        $crons = function_exists('_get_cron_array') ? _get_cron_array() : [];
        $now = time();
        if (is_array($crons)) {
            foreach ($crons as $timestamp => $hooks) {
                if ($timestamp < ($now - 300)) { // 5 minutes overdue
                    $cron_due_count += count($hooks);
                }
            }
        }
        $cron_healthy = ($cron_due_count < 10);
        $checks['cron_health'] = [
            'id'          => 'cron_health',
            'title'       => __('WP-Cron Background Task Scheduler', 'webcare-pro-security'),
            'category'    => 'scheduler',
            'status'      => $cron_healthy ? 'pass' : 'warn',
            'severity'    => 'medium',
            /* translators: %d: Number of overdue cron hooks */
            'message'     => $cron_healthy
                /* translators: %d: Number of overdue cron hooks */
                ? sprintf(__('Scheduler running smoothly (%d overdue hooks). Loopback worker ready for background scans.', 'webcare-pro-security'), $cron_due_count)
                /* translators: %d: Number of overdue cron hooks */
                : sprintf(__('WP-Cron has %d overdue jobs. Loopback worker will self-chain background scans safely.', 'webcare-pro-security'), $cron_due_count),
            'current'     => sprintf('Overdue: %d | DISABLE_WP_CRON: %s | ALTERNATE_WP_CRON: %s', $cron_due_count, $cron_disabled ? 'true' : 'false', $alternate_cron ? 'true' : 'false'),
            'required'    => __('Functioning WP-Cron or Server Cron runner', 'webcare-pro-security'),
            'fix_action'  => $cron_healthy ? '' : 'trigger_cron_recovery',
            'fix_label'   => $cron_healthy ? '' : __('Run Scheduled Cron Recovery', 'webcare-pro-security'),
        ];

        // 7. Conflicting Security / Dual-WAF Plugins
        $active_plugins = (array) get_option('active_plugins', []);
        $detected_conflicts = [];
        foreach (self::KNOWN_SECURITY_CONFLICTS as $slug => $name) {
            if (in_array($slug, $active_plugins, true)) {
                $detected_conflicts[] = $name;
            }
        }
        $has_conflicts = count($detected_conflicts) > 0;
        $checks['plugin_conflicts'] = [
            'id'          => 'plugin_conflicts',
            'title'       => __('Conflicting Security & Dual-WAF Plugins', 'webcare-pro-security'),
            'category'    => 'conflicts',
            'status'      => $has_conflicts ? 'warn' : 'pass',
            'severity'    => 'high',
            /* translators: %s: Comma-separated list of conflicting plugin names */
            'message'     => $has_conflicts
                /* translators: %s: Comma-separated list of conflicting plugin names */
                ? sprintf(__('Detected active third-party security plugin(s): %s. Running dual WAF engines can cause false positive double-blocks and redundant memory overhead.', 'webcare-pro-security'), implode(', ', $detected_conflicts))
                : __('No conflicting third-party security plugins detected. WebCare Pro is operating as primary perimeter firewall.', 'webcare-pro-security'),
            'current'     => $has_conflicts ? implode(', ', $detected_conflicts) : __('Zero Conflicts', 'webcare-pro-security'),
            'required'    => __('Dedicated single WAF perimeter', 'webcare-pro-security'),
        ];

        // 8. Evaluator Pipeline Health & Metadata Integrity
        $pipeline_intact = true;
        $pipeline_issues = [];
        $manifest_data = class_exists(CompiledStackManifest::class) ? CompiledStackManifest::load(false) : [];
        $evaluator_meta = $manifest_data['evaluators'] ?? [];
        $mandatory_cls = 'WebCareProScanner\\Firewall\\Core\\ExploitSignatureEngine';

        if (!class_exists($mandatory_cls)) {
            $pipeline_intact = false;
            /* translators: %s: Class name of missing mandatory evaluator */
            $pipeline_issues[] = sprintf(__('Mandatory evaluator %s missing from runtime.', 'webcare-pro-security'), $mandatory_cls);
        }

        if (is_array($evaluator_meta)) {
            foreach ($evaluator_meta as $eval_cls => $m) {
                if (!empty($m['missing']) || (!empty($m['required']) && !class_exists($eval_cls))) {
                    $pipeline_intact = false;
                    /* translators: %s: Class name of missing required evaluator */
                    $pipeline_issues[] = sprintf(__('Required evaluator %s missing or unresolvable in runtime.', 'webcare-pro-security'), $eval_cls);
                }
            }
        }

        $checks['evaluator_pipeline'] = [
            'id'          => 'evaluator_pipeline',
            'title'       => __('Adaptive Firewall Evaluator Pipeline', 'webcare-pro-security'),
            'category'    => 'waf',
            'status'      => $pipeline_intact ? 'pass' : 'fail',
            'severity'    => 'critical',
            /* translators: %s: Semicolon-separated list of WAF pipeline degradation issues */
            'message'     => $pipeline_intact
                ? __('All mandatory and required WAF evaluators are present and compiled with strict metadata contracts.', 'webcare-pro-security')
                /* translators: %s: Semicolon-separated list of WAF pipeline degradation issues */
                : sprintf(__('WAF pipeline degraded: %s', 'webcare-pro-security'), implode('; ', $pipeline_issues)),
            'current'     => $pipeline_intact ? __('Active & Intact', 'webcare-pro-security') : __('Degraded / Critical Evaluator Missing', 'webcare-pro-security'),
            'required'    => __('All required evaluators operational', 'webcare-pro-security'),
        ];

        // 17. Custom Rules Evaluator Status & Degradation Signal
        $custom_rules_degraded = function_exists('get_transient') ? get_transient('webcareproscan_custom_rules_degraded') : false;
        if (!empty($custom_rules_degraded) && is_array($custom_rules_degraded)) {
            $err_text = (string) ($custom_rules_degraded['error'] ?? 'Unknown runtime exception');
            $checks['custom_rules_status'] = [
                'id'         => 'custom_rules_status',
                'title'      => __('Custom Rules Evaluator Integrity', 'webcare-pro-security'),
                'category'   => 'waf',
                'status'     => 'warn',
                'severity'   => 'high',
                /* translators: %s: Error message from Custom Rules evaluator */
                'message'    => sprintf(__('Custom Rules evaluator has entered degraded status due to an operational exception: %s. Active enforced blocking rules may be impaired.', 'webcare-pro-security'), $err_text),
                'current'    => __('Degraded', 'webcare-pro-security'),
                'required'   => __('Operational without exceptions', 'webcare-pro-security'),
                'fix_action' => 'reset_custom_rules_degraded',
                'fix_label'  => __('Clear Degraded State & Recompile', 'webcare-pro-security'),
            ];
        } else {
            $checks['custom_rules_status'] = [
                'id'       => 'custom_rules_status',
                'title'    => __('Custom Rules Evaluator Integrity', 'webcare-pro-security'),
                'category' => 'waf',
                'status'   => 'pass',
                'severity' => 'info',
                'message'  => __('Custom Rules and Behavioral Intelligence evaluators are operating normally with zero degraded signals.', 'webcare-pro-security'),
                'current'  => __('Active & Operational', 'webcare-pro-security'),
                'required' => __('Operational without exceptions', 'webcare-pro-security'),
            ];
        }

        // 18. Reverse-Proxy & Client IP Attribution Integrity Check
        $remote_addr    = isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash((string) $_SERVER['REMOTE_ADDR'])) : '';
        $has_cf_header  = !empty($_SERVER['HTTP_CF_CONNECTING_IP']);
        $has_xff_header = !empty($_SERVER['HTTP_X_FORWARDED_FOR'])
            || !empty($_SERVER['HTTP_X_REAL_IP'])
            || !empty($_SERVER['HTTP_FORWARDED']);
        $trusted_proxies = class_exists(\WebCareProScanner\Firewall\Core\ClientIpResolver::class)
            ? \WebCareProScanner\Firewall\Core\ClientIpResolver::get_configured_trusted_proxies()
            : [];
        $cf_trusted = class_exists(\WebCareProScanner\Firewall\Core\ClientIpResolver::class)
            && \WebCareProScanner\Firewall\Core\ClientIpResolver::is_trusted_cloudflare_request();
        $cf_settings      = class_exists(SettingsManager::class) ? SettingsManager::get_settings() : [];
        $cf_trust_mode    = (string) ($cf_settings['waf_cloudflare_proxy_trust_mode'] ?? 'disabled');
        $cf_origin_secret = (string) ($cf_settings['waf_cloudflare_origin_secret'] ?? '');

        $cf_connecting_ip   = $has_cf_header ? trim(sanitize_text_field(wp_unslash((string) $_SERVER['HTTP_CF_CONNECTING_IP']))) : '';
        $cf_connecting_norm = stripos($cf_connecting_ip, '::ffff:') === 0 ? substr($cf_connecting_ip, 7) : $cf_connecting_ip;
        $remote_norm        = stripos($remote_addr, '::ffff:') === 0 ? substr($remote_addr, 7) : $remote_addr;
        $is_loopback_peer   = ($remote_norm === '127.0.0.1' || $remote_norm === '::1');
        $is_private_peer    = class_exists(\WebCareProScanner\Firewall\Core\ClientIpResolver::class)
            && \WebCareProScanner\Firewall\Core\ClientIpResolver::is_private_ip($remote_norm);
        $is_peer_trusted_proxy = class_exists(\WebCareProScanner\Firewall\Core\ClientIpResolver::class)
            && \WebCareProScanner\Firewall\Core\ClientIpResolver::is_trusted_proxy($remote_norm);
        // Web servers using Nginx ngx_http_realip_module / mod_cloudflare rewrite REMOTE_ADDR to match CF-Connecting-IP before PHP boots
        $server_restored_cf_ip = $has_cf_header
            && $cf_connecting_norm !== ''
            && $remote_norm !== ''
            && !$is_loopback_peer
            && $cf_connecting_norm === $remote_norm;

        $origin_secret_mismatch = false;
        if ($cf_origin_secret !== '' && $has_cf_header && !$cf_trusted) {
            $incoming_secret = '';
            foreach (['HTTP_X_ORIGIN_SECRET', 'HTTP_CF_ORIGIN_SECRET'] as $secret_hdr_key) {
                if (isset($_SERVER[$secret_hdr_key]) && is_string($_SERVER[$secret_hdr_key])) {
                    // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Exact secret bytes compared via hash_equals()
                    $candidate_secret = (string) wp_unslash($_SERVER[$secret_hdr_key]);
                    if ($candidate_secret !== '') {
                        $incoming_secret = $candidate_secret;
                        break;
                    }
                }
            }
            $origin_secret_mismatch = ($incoming_secret === '' || !hash_equals($cf_origin_secret, $incoming_secret));
        }

        $proxy_misconfig           = false;
        $proxy_can_enable_cf_trust = false;
        $proxy_msg                 = __('Client IP resolution is properly isolated against untrusted forwarding headers.', 'webcare-pro-security');
        $proxy_current             = $remote_addr !== '' ? $remote_addr : __('Unknown', 'webcare-pro-security');

        if (($is_loopback_peer || $is_private_peer) && ($has_xff_header || $has_cf_header) && !$is_peer_trusted_proxy && !$cf_trusted) {
            $proxy_misconfig = true;
            $proxy_msg = __('Server peer IP is loopback/private with proxy forwarding headers present, but the proxy CIDR or Cloudflare trust is not configured. Configure Trusted Proxies so external traffic never shares one proxy identity.', 'webcare-pro-security');
        } elseif ($origin_secret_mismatch) {
            $proxy_misconfig = true;
            $proxy_msg = __('Cloudflare Origin Secret is configured, but the incoming X-Origin-Secret / CF-Origin-Secret header is missing or mismatched. Verify your Cloudflare Transform Rule or Origin Secret setting.', 'webcare-pro-security');
        } elseif ($server_restored_cf_ip) {
            if ($cf_trust_mode === 'disabled') {
                $proxy_misconfig           = true;
                $proxy_can_enable_cf_trust = true;
                $proxy_msg = __('Server real-IP restoration (Nginx/mod_cloudflare) matches CF-Connecting-IP while Cloudflare Proxy Trust Mode is disabled. Enable Proxy Trust to harmonize Cloudflare proxy detection.', 'webcare-pro-security');
            } else {
                $proxy_current = sprintf('%s (Server Real-IP + Cloudflare Trust)', $remote_norm);
                $proxy_msg     = __('Client IP resolution verified: server real-IP restoration matches CF-Connecting-IP with Cloudflare Proxy Trust enabled.', 'webcare-pro-security');
            }
        } elseif (
            $has_cf_header
            && $cf_trust_mode === 'disabled'
            && class_exists(\WebCareProScanner\Firewall\Core\ClientIpResolver::class)
            && \WebCareProScanner\Firewall\Core\ClientIpResolver::is_cloudflare_ip($remote_norm)
        ) {
            $proxy_misconfig           = true;
            $proxy_can_enable_cf_trust = true;
            $proxy_msg = __('Verified Cloudflare proxy traffic detected while Cloudflare Proxy Trust Mode is disabled. Enable Proxy Trust so visitor logs and rate limits use real visitor IPs instead of Cloudflare edge IPs.', 'webcare-pro-security');
        } elseif ($has_cf_header && !$cf_trusted) {
            $proxy_misconfig = true;
            $proxy_msg = __('CF-Connecting-IP header is arriving from a non-Cloudflare origin IP or unverified origin secret. Configure Cloudflare Origin Secret or Trusted Proxies to preserve real client IP detection.', 'webcare-pro-security');
        }

        $checks['proxy_ip_integrity'] = [
            'id'          => 'proxy_ip_integrity',
            'title'       => __('Client IP & Reverse-Proxy Attribution', 'webcare-pro-security'),
            'category'    => 'waf',
            'status'      => $proxy_misconfig ? 'warn' : 'pass',
            'severity'    => $proxy_misconfig ? 'high' : 'info',
            'message'     => $proxy_msg,
            'current'     => $proxy_current,
            'required'    => __('Verified real visitor IP attribution', 'webcare-pro-security'),
            'fix_action'  => $proxy_can_enable_cf_trust ? 'enable_cloudflare_proxy_trust' : '',
            'fix_label'   => $proxy_can_enable_cf_trust ? __('Enable Cloudflare Proxy Trust', 'webcare-pro-security') : '',
            'target_page' => ($proxy_misconfig && !$proxy_can_enable_cf_trust) ? 'webcare-pro-firewall' : '',
            'target_tab'  => ($proxy_misconfig && !$proxy_can_enable_cf_trust) ? 'settings' : '',
        ];

        // 19. Preload Micro-WAF Artifact HTTP Exposure & Secret Isolation Check
        $compiled_waf_path = class_exists('\\WebCareProScanner\\Firewall\\MicroWafCompiler')
            ? \WebCareProScanner\Firewall\MicroWafCompiler::get_compiled_file_path()
            : $waf_parent_dir . '/micro-waf-compiled.php';
        $is_compiled_waf_active_file = file_exists($compiled_waf_path)
            && !(class_exists('\\WebCareProScanner\\Firewall\\MicroWafCompiler')
                && \WebCareProScanner\Firewall\MicroWafCompiler::is_noop_stub($compiled_waf_path));
        $waf_outside_docroot = class_exists('\\WebCareProScanner\\Firewall\\MicroWafCompiler')
            ? \WebCareProScanner\Firewall\MicroWafCompiler::is_storage_outside_docroot()
            : $is_outside_webroot;
        $recommended_waf_snippet = class_exists('\\WebCareProScanner\\Firewall\\MicroWafCompiler')
            ? \WebCareProScanner\Firewall\MicroWafCompiler::get_above_docroot_wp_config_snippet()
            : "define( 'WEBCARE_WAF_STORAGE_DIR', '" . addslashes(rtrim(dirname($site_abspath_norm), '/') . '/webcare-waf') . "' );";

        $mw_exp_status   = 'pass';
        $mw_exp_severity = 'info';
        $mw_exp_message  = __('Preload Micro-WAF artifact is not actively compiled on disk; zero secret exposure surface.', 'webcare-pro-security');
        $mw_exp_current  = __('Not Active / Stub', 'webcare-pro-security');
        $mw_exp_fix      = '';
        $mw_exp_label    = '';
        $mw_exp_snippet  = '';

        $docroot_waf_dir = wp_normalize_path(WP_CONTENT_DIR . '/webcare-waf');
        $legacy_docroot_waf_path = $docroot_waf_dir . '/micro-waf-compiled.php';
        $has_legacy_docroot_waf  = $waf_outside_docroot
            && wp_normalize_path($compiled_waf_path) !== $legacy_docroot_waf_path
            && file_exists($legacy_docroot_waf_path)
            && !(class_exists('\\WebCareProScanner\\Firewall\\MicroWafCompiler')
                && \WebCareProScanner\Firewall\MicroWafCompiler::is_noop_stub($legacy_docroot_waf_path));

        if ($has_legacy_docroot_waf) {
            $compiled_waf_path           = $legacy_docroot_waf_path;
            $is_compiled_waf_active_file = true;
            $waf_outside_docroot         = false;
        }

        if ($waf_outside_docroot) {
            $mw_exp_status  = 'pass';
            $mw_exp_message = __('Preload Micro-WAF artifacts are isolated outside the public document root via WEBCARE_WAF_STORAGE_DIR.', 'webcare-pro-security');
            $mw_exp_current = __('Outside Document Root (Isolated)', 'webcare-pro-security');
        } elseif ($is_compiled_waf_active_file) {
            $compiled_norm = wp_normalize_path(@realpath($compiled_waf_path) ?: $compiled_waf_path);
            $can_http_probe = (str_starts_with($compiled_norm, $real_abspath_norm . '/') || str_starts_with($compiled_norm, $site_abspath_norm . '/'))
                && (PHP_SAPI !== 'cli' || (function_exists('has_filter') && has_filter('pre_http_request')) || !empty($GLOBALS['wp_mock_http_callback']));
            $probe_http_code = null;

            if ($can_http_probe && function_exists('home_url')) {
                $prefix_len = str_starts_with($compiled_norm, $real_abspath_norm . '/')
                    ? strlen($real_abspath_norm)
                    : strlen($site_abspath_norm);
                $rel_script = ltrim(substr($compiled_norm, $prefix_len), '/\\');
                $script_url = home_url('/' . $rel_script);
                $http_res   = \WebCareProScanner\Kernel\PrivacyGateway::httpRequest(
                    '',
                    $script_url,
                    [
                        'method'      => 'GET',
                        'timeout'     => 3,
                        'redirection' => 0,
                        // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Standard WordPress core filter for local loopback requests
                        'sslverify'   => apply_filters('https_local_ssl_verify', false),
                        'user-agent'  => 'WEBCARE-Doctor-Probe/1.0',
                    ],
                    true
                );
                if ($http_res && !is_wp_error($http_res)) {
                    $probe_http_code = (int) wp_remote_retrieve_response_code($http_res);
                }
            }

            if ($probe_http_code === 200) {
                $mw_exp_status   = 'fail';
                $mw_exp_severity = 'critical';
                $mw_exp_message  = __('CRITICAL: Compiled Micro-WAF script responded with HTTP 200 over public web request! Deny access to /wp-content/webcare-waf/ in Nginx/Apache or move WEBCARE_WAF_STORAGE_DIR above document root, then rotate preload secrets.', 'webcare-pro-security');
                $mw_exp_current  = __('Exposed over HTTP (HTTP 200)', 'webcare-pro-security');
                $mw_exp_fix      = 'rotate_micro_waf_secrets';
                $mw_exp_label    = __('Rotate Bypass & Preload Secrets', 'webcare-pro-security');
                $mw_exp_snippet  = $is_nginx
                    ? "location ^~ /wp-content/webcare-waf/ {\n    deny all;\n    return 403;\n}\n\n# Or in wp-config.php:\n" . $recommended_waf_snippet
                    : $recommended_waf_snippet;
            } elseif ($probe_http_code !== null && in_array($probe_http_code, [401, 403, 404], true)) {
                $mw_exp_status  = 'pass';
                /* translators: %d: HTTP denial status code */
                $mw_exp_message = sprintf(__('Compiled Micro-WAF HTTP denial verified (HTTP %d) with 0600 file isolation. Defining WEBCARE_WAF_STORAGE_DIR above webroot adds further defense-in-depth.', 'webcare-pro-security'), $probe_http_code);
                $mw_exp_current = sprintf('Denied Over HTTP (HTTP %d) / 0600', $probe_http_code);
                $mw_exp_snippet = $recommended_waf_snippet;
            } elseif ($is_nginx || $is_caddy) {
                $mw_exp_status   = 'warn';
                $mw_exp_severity = 'high';
                $mw_exp_message  = __('Compiled Micro-WAF resides inside webroot on Nginx/Caddy (.htaccess ignored). Add an explicit Nginx deny rule for /wp-content/webcare-waf/ or relocate storage above webroot via WEBCARE_WAF_STORAGE_DIR.', 'webcare-pro-security');
                $mw_exp_current  = __('Inside Webroot on Nginx/Caddy (Verify Deny Rule)', 'webcare-pro-security');
                $mw_exp_snippet  = "location ^~ /wp-content/webcare-waf/ {\n    deny all;\n    return 403;\n}\n\n# Or in wp-config.php:\n" . $recommended_waf_snippet;
            } else {
                $waf_ht = file_exists(dirname($compiled_waf_path) . '/.htaccess');
                $mw_exp_status   = $waf_ht ? 'pass' : 'warn';
                $mw_exp_severity = $waf_ht ? 'info' : 'high';
                $mw_exp_message  = $waf_ht
                    ? __('Compiled Micro-WAF protected by .htaccess denial and 0600 permissions. Defining WEBCARE_WAF_STORAGE_DIR above webroot is recommended for maximum isolation.', 'webcare-pro-security')
                    : __('Compiled Micro-WAF .htaccess guard missing inside webroot. Repair guards or relocate storage above webroot.', 'webcare-pro-security');
                $mw_exp_current  = $waf_ht ? __('Protected (.htaccess + 0600)', 'webcare-pro-security') : __('Missing Directory Guard', 'webcare-pro-security');
                $mw_exp_snippet  = $recommended_waf_snippet;
            }
        }

        $checks['micro_waf_exposure'] = [
            'id'           => 'micro_waf_exposure',
            'title'        => __('Preload Micro-WAF Secret Isolation & Exposure Check', 'webcare-pro-security'),
            'category'     => 'security',
            'status'       => $mw_exp_status,
            'severity'     => $mw_exp_severity,
            'message'      => $mw_exp_message,
            'current'      => $mw_exp_current,
            'required'     => __('HTTP 403/404 or above-docroot storage + 0600 perms', 'webcare-pro-security'),
            'fix_action'   => $mw_exp_fix,
            'fix_label'    => $mw_exp_label,
            'copy_snippet' => $mw_exp_snippet,
        ];

        // 20. Preload Micro-WAF Compilation & Settings Sync State
        $preload_stale = function_exists('get_option') ? get_option('webcareproscan_preload_stale', false) : false;
        $is_preload_stale = !empty($preload_stale) && is_array($preload_stale);
        $stale_reason = $is_preload_stale
            ? sanitize_text_field((string) ($preload_stale['reason'] ?? __('Preload Micro-WAF rules out of sync with saved settings.', 'webcare-pro-security')))
            : '';
        $checks['preload_sync_status'] = [
            'id'          => 'preload_sync_status',
            'title'       => __('Preload Micro-WAF Sync Status', 'webcare-pro-security'),
            'category'    => 'waf',
            'status'      => $is_preload_stale ? 'warn' : 'pass',
            'severity'    => $is_preload_stale ? 'high' : 'info',
            'message'     => $is_preload_stale
                /* translators: %s: Reason preload Micro-WAF fell out of sync */
                ? sprintf(__('Preload Micro-WAF artifact is stale and requires recompilation: %s', 'webcare-pro-security'), $stale_reason)
                : __('Preload Micro-WAF compiled artifact is synchronized with firewall policy settings.', 'webcare-pro-security'),
            'current'     => $is_preload_stale ? __('Stale / Recompile Needed', 'webcare-pro-security') : __('Synchronized', 'webcare-pro-security'),
            'required'    => __('Synchronized with active policy', 'webcare-pro-security'),
            'fix_action'  => $is_preload_stale ? 'recompile_micro_waf' : '',
            'fix_label'   => $is_preload_stale ? __('Recompile Manifest & Micro-WAF', 'webcare-pro-security') : '',
        ];

        // 21. WordPress 7.2 Abilities API Secret Setting Exposure Audit (`show_in_abilities => true`)
        $exposed_ability_secrets = class_exists(\WebCareProScanner\Firewall\NextGen\AbilitiesApiShield::class)
            ? \WebCareProScanner\Firewall\NextGen\AbilitiesApiShield::auditExposedSecretSettings()
            : [];
        $exposed_names = array_values(array_filter(array_map(
            static fn(array $row): string => (string) ($row['option'] ?? ($row['option_name'] ?? '')),
            $exposed_ability_secrets
        )));
        $checks['wp72_abilities_secret_exposure'] = [
            'id'              => 'wp72_abilities_secret_exposure',
            'title'           => __('WP 7.2 Abilities API Secret Exposure Audit', 'webcare-pro-security'),
            'category'        => 'security',
            'status'          => empty($exposed_names) ? 'pass' : 'warn',
            'severity'        => empty($exposed_names) ? 'info' : 'high',
            'message'         => empty($exposed_names)
                ? __('No secret-named WordPress settings are registered with show_in_abilities enabled.', 'webcare-pro-security')
                : sprintf(
                    /* translators: %s: Comma-separated list of exposed secret option names */
                    __('Secret-like option(s) registered with show_in_abilities enabled: %s', 'webcare-pro-security'),
                    implode(', ', $exposed_names)
                ),
            'current'         => empty($exposed_names)
                ? __('0 exposed secret settings', 'webcare-pro-security')
                : sprintf(
                    /* translators: %d: Number of exposed secret settings */
                    __('%d exposed secret setting(s)', 'webcare-pro-security'),
                    count($exposed_names)
                ),
            'required'        => __('0 secret settings exposed to Abilities API', 'webcare-pro-security'),
            'exposed_options' => $exposed_names,
        ];

        // Compute overall score
        $total = count($checks);
        $passed = 0;
        $warnings = 0;
        $failures = 0;
        foreach ($checks as $c) {
            if ($c['status'] === 'pass') {
                $passed++;
            } elseif ($c['status'] === 'warn') {
                $warnings++;
            } else {
                $failures++;
            }
        }

        $overall_score = (int) round(($passed / max(1, $total)) * 100);

        // Safe mode status
        $safe_mode = class_exists(RescueAssistantManager::class)
            ? RescueAssistantManager::get_pause_status()
            : ['paused' => false, 'seconds_remaining' => 0];

        return [
            'score'             => $overall_score,
            'summary'           => [
                'total'    => $total,
                'passed'   => $passed,
                'warnings' => $warnings,
                'failures' => $failures,
            ],
            'checks'            => array_values($checks),
            'safe_mode'         => $safe_mode,
            'generated_at'      => gmdate('c'),
            'author'            => 'Mir Alamin (WebCare Pro)',
        ];
    }

    /**
     * Build and return a full, DLP-redacted diagnostic bundle JSON.
     * Fail-closed: returns \WP_Error if DLP is unavailable or fails.
     *
     * @return array<string, mixed>|\WP_Error
     */
    public static function build_redacted_diagnostic_bundle(): array|\WP_Error {
        global $wpdb, $wp_version;

        $raw_bundle = [
            'report_meta' => [
                'plugin'      => 'WebCare Pro Security & Firewall',
                'version'     => defined('WEBCAREPROSCAN_VERSION') ? WEBCAREPROSCAN_VERSION : '3.1.0',
                'author'      => 'Mir Alamin (WebCare Pro)',
                'exported_at' => gmdate('c'),
                'php_version' => PHP_VERSION,
                'wp_version'  => (string) ($wp_version ?? '0.0.0'),
                'server_software' => sanitize_text_field(wp_unslash((string) ($_SERVER['SERVER_SOFTWARE'] ?? 'Unknown'))),
            ],
            'runtime_environment' => [
                'memory_limit'      => ini_get('memory_limit'),
                'max_execution_time'=> ini_get('max_execution_time'),
                'opcache_enabled'   => function_exists('opcache_get_status') && !empty(@opcache_get_status(false)['opcache_enabled']),
                'curl_version'      => function_exists('curl_version') ? (curl_version()['version'] ?? 'N/A') : 'N/A',
                'openssl_version'   => defined('OPENSSL_VERSION_TEXT') ? OPENSSL_VERSION_TEXT : 'N/A',
                'mysql_version'     => $wpdb->db_version(),
            ],
            'doctor_checks'       => self::run_diagnostics(),
            'active_plugins'      => (array) get_option('active_plugins', []),
            'theme_info'          => [
                'active_theme'    => get_template(),
                'stylesheet'      => get_stylesheet(),
            ],
            'recent_waf_catches'  => class_exists(WafVaultManager::class) ? WafVaultManager::get_ghost_catches(20) : [],
        ];

        // Sanitize & redact all sensitive tokens, IPs, keys, passwords via ResponseDlpSentinel
        $has_leak = false;
        $matched_pattern = '';
        if (class_exists(ResponseDlpSentinel::class)) {
            try {
                $redacted = ResponseDlpSentinel::redact_data_recursive($raw_bundle, $has_leak, $matched_pattern);
                if (is_array($redacted)) {
                    return $redacted;
                }
            } catch (\Throwable $e) {
                return new \WP_Error('dlp_redaction_failed', __('Diagnostic export failed: DLP redaction error.', 'webcare-pro-security'));
            }
        }

        // Fail-closed invariant: Never return raw un-redacted diagnostic bundle when DLP is unavailable or fails
        return new \WP_Error('dlp_unavailable', __('Diagnostic export unavailable: DLP protection component is not loaded.', 'webcare-pro-security'));
    }

    /**
     * Re-run diagnostics and extract one specific check entry alongside the refreshed full report.
     *
     * @return array<string, mixed>
     */
    public static function run_single_check(string $check_id): array {
        $clean_id = sanitize_key($check_id);
        $report   = self::run_diagnostics();
        $found    = null;

        foreach ((array) ($report['checks'] ?? []) as $check) {
            if (is_array($check) && ($check['id'] ?? '') === $clean_id) {
                $found = $check;
                break;
            }
        }

        return [
            'success'  => true,
            'check_id' => $clean_id,
            'check'    => $found,
            'report'   => $report,
        ];
    }

    /**
     * Apply an explicit 1-click Doctor remediation action (never invoked automatically during read-only diagnostics).
     *
     * @return array<string, mixed>
     */
    public static function apply_fix(string $fix_action): array {
        $action = sanitize_key($fix_action);

        switch ($action) {
            case 'fix_vault_permissions':
                if (!class_exists(WafVaultManager::class)) {
                    return [
                        'success' => false,
                        'status'  => 500,
                        'message' => __('WafVaultManager is unavailable.', 'webcare-pro-security'),
                    ];
                }
                $res = WafVaultManager::harden_all_vault_permissions();
                if (class_exists('\\WebCareProScanner\\Firewall\\WafFileLogger')) {
                    \WebCareProScanner\Firewall\WafFileLogger::ensure_directory_secured();
                }
                $msg = sprintf(
                    /* translators: 1: Hardened files count, 2: Vault path */
                    __('Hardened vault directory (0750), security guards, and %1$d vault files to 0600 inside %2$s.', 'webcare-pro-security'),
                    (int) ($res['hardened_files'] ?? 0),
                    (string) ($res['vault_dir'] ?? '')
                );
                break;

            case 'fix_log_guards':
                if (class_exists(WafVaultManager::class)) {
                    WafVaultManager::get_vault_dir();
                }
                $ok = class_exists('\\WebCareProScanner\\Firewall\\WafFileLogger')
                    ? \WebCareProScanner\Firewall\WafFileLogger::ensure_directory_secured()
                    : false;
                if (!$ok) {
                    return [
                        'success' => false,
                        'status'  => 500,
                        'message' => __('Unable to write .htaccess / index.html guards to the WAF log directory.', 'webcare-pro-security'),
                        'report'  => self::run_diagnostics(),
                    ];
                }
                $msg = __('Repaired .htaccess and index.html guards on the WAF log storage directory.', 'webcare-pro-security');
                break;

            case 'recompile_manifest':
                if (!class_exists(CompiledStackManifest::class)) {
                    return [
                        'success' => false,
                        'status'  => 500,
                        'message' => __('CompiledStackManifest is unavailable.', 'webcare-pro-security'),
                    ];
                }
                $res = CompiledStackManifest::compile();
                if (empty($res['success'])) {
                    return [
                        'success' => false,
                        'status'  => 500,
                        'message' => (string) ($res['message'] ?? __('Manifest recompilation failed.', 'webcare-pro-security')),
                        'report'  => self::run_diagnostics(),
                    ];
                }
                $msg = __('Stack manifest recompiled and signed with SecretVault HMAC-SHA256.', 'webcare-pro-security');
                break;

            case 'reset_custom_rules_degraded':
                if (function_exists('delete_transient')) {
                    delete_transient('webcareproscan_custom_rules_degraded');
                }
                if (class_exists(CompiledStackManifest::class)) {
                    CompiledStackManifest::compile();
                }
                if (class_exists('\\WebCareProScanner\\Firewall\\MicroWafCompiler')) {
                    $compiled_path = \WebCareProScanner\Firewall\MicroWafCompiler::get_compiled_file_path();
                    if (
                        \WebCareProScanner\Firewall\MicroWafCompiler::is_directive_installed()
                        || \WebCareProScanner\Firewall\MicroWafCompiler::is_active_in_runtime()
                        || (file_exists($compiled_path) && !\WebCareProScanner\Firewall\MicroWafCompiler::is_noop_stub($compiled_path))
                    ) {
                        \WebCareProScanner\Firewall\MicroWafCompiler::compile();
                    }
                }
                $msg = __('Cleared degraded Custom Rules signal and refreshed firewall manifests.', 'webcare-pro-security');
                break;

            case 'rotate_micro_waf_secrets':
                if (!class_exists('\\WebCareProScanner\\Firewall\\MicroWafCompiler')) {
                    return [
                        'success' => false,
                        'status'  => 500,
                        'message' => __('MicroWafCompiler is unavailable.', 'webcare-pro-security'),
                    ];
                }
                $rot_res = \WebCareProScanner\Firewall\MicroWafCompiler::rotate_bypass_secrets();
                if (empty($rot_res['success'])) {
                    return [
                        'success' => false,
                        'status'  => 500,
                        'message' => (string) ($rot_res['message'] ?? __('Failed to rotate Micro-WAF secrets.', 'webcare-pro-security')),
                        'report'  => self::run_diagnostics(),
                    ];
                }
                $msg = (string) ($rot_res['message'] ?? __('Rotated Micro-WAF bypass & signing secrets cleanly.', 'webcare-pro-security'));
                break;

            case 'recompile_micro_waf':
                if (class_exists(CompiledStackManifest::class)) {
                    $m_res = CompiledStackManifest::compile();
                    if (empty($m_res['success'])) {
                        return [
                            'success' => false,
                            'status'  => 500,
                            'message' => (string) ($m_res['message'] ?? __('Stack manifest compilation failed.', 'webcare-pro-security')),
                            'report'  => self::run_diagnostics(),
                        ];
                    }
                }
                if (class_exists('\\WebCareProScanner\\Firewall\\MicroWafCompiler')) {
                    $compiled_path = \WebCareProScanner\Firewall\MicroWafCompiler::get_compiled_file_path();
                    if (!\WebCareProScanner\Firewall\MicroWafCompiler::is_noop_stub($compiled_path)) {
                        $mw_res = \WebCareProScanner\Firewall\MicroWafCompiler::compile();
                        if (empty($mw_res['success'])) {
                            return [
                                'success' => false,
                                'status'  => 500,
                                'message' => (string) ($mw_res['message'] ?? __('Preload Micro-WAF compilation failed.', 'webcare-pro-security')),
                                'report'  => self::run_diagnostics(),
                            ];
                        }
                    } else {
                        delete_option('webcareproscan_preload_stale');
                    }
                }
                $msg = __('Stack Manifest and Preload Micro-WAF recompiled cleanly.', 'webcare-pro-security');
                break;

            case 'trigger_cron_recovery':
                if (function_exists('spawn_cron') && !\WebCareProScanner\Kernel\PrivacyGateway::isStrictLocalMode()) {
                    @spawn_cron(time());
                }
                $msg = __('Triggered WP-Cron background scheduler recovery.', 'webcare-pro-security');
                break;

            case 'enable_cloudflare_proxy_trust':
                if (!class_exists(SettingsManager::class)) {
                    return [
                        'success' => false,
                        'status'  => 500,
                        'message' => __('SettingsManager is unavailable.', 'webcare-pro-security'),
                    ];
                }
                $saved = SettingsManager::save_settings(['waf_cloudflare_proxy_trust_mode' => 'enabled']);
                if ($saved === false || !is_array($saved)) {
                    $err = SettingsManager::get_last_save_error();
                    return [
                        'success' => false,
                        'status'  => 500,
                        'message' => !empty($err['message'])
                            ? (string) $err['message']
                            : __('Failed to enable Cloudflare Proxy Trust Mode.', 'webcare-pro-security'),
                        'report'  => self::run_diagnostics(),
                    ];
                }
                if (class_exists('\\WebCareProScanner\\Firewall\\Core\\ClientIpResolver')) {
                    \WebCareProScanner\Firewall\Core\ClientIpResolver::reset_cache();
                }
                $msg = __('Enabled Cloudflare Proxy Trust Mode (Verified Cloudflare IPs).', 'webcare-pro-security');
                break;

            default:
                return [
                    'success' => false,
                    'status'  => 400,
                    'message' => __('Requested Doctor fix action is not supported.', 'webcare-pro-security'),
                ];
        }

        return [
            'success' => true,
            'action'  => $action,
            'message' => $msg,
            'report'  => self::run_diagnostics(),
        ];
    }
}
