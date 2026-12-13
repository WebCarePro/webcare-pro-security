<?php
declare(strict_types=1);

namespace WebCareProScanner\Cli;

use WebCareProScanner\Core\CompiledStackManifest;
use WebCareProScanner\Firewall\BotReconDefense;
use WebCareProScanner\Firewall\Core\BlocklistRepository;
use WebCareProScanner\Firewall\CustomCrawlerRegistry;
use WebCareProScanner\Firewall\CustomRules\ModularFirewallSynthesizer;
use WebCareProScanner\Firewall\FormSpamProtectionEngine;
use WebCareProScanner\Firewall\MicroWafCompiler;
use WebCareProScanner\Firewall\RescueAssistantManager;
use WebCareProScanner\Firewall\WafFileLogger;
use WebCareProScanner\Security\EmergencyContainmentManager;
use WebCareProScanner\System\SettingsManager;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Modular WP-CLI controller for `wp webcare waf ...` administration commands.
 */
final class WafCliCommand {

    /**
     * Register WP-CLI `webcare waf` management subcommands.
     */
    public static function register(): void {
        if (!defined('WP_CLI') || !WP_CLI || !class_exists('\\WP_CLI')) {
            return;
        }

        \WP_CLI::add_command('webcare waf status', [self::class, 'cmd_status']);
        \WP_CLI::add_command('webcare waf rules', [self::class, 'cmd_rules']);
        \WP_CLI::add_command('webcare waf allowlist', [self::class, 'cmd_allowlist']);
        \WP_CLI::add_command('webcare waf unblock', [self::class, 'cmd_unblock']);
        \WP_CLI::add_command('webcare waf crawlers', [self::class, 'cmd_crawlers']);
        \WP_CLI::add_command('webcare waf quarantine', [self::class, 'cmd_quarantine']);
        \WP_CLI::add_command('webcare privacy audit', [self::class, 'cmd_privacy_audit']);
        \WP_CLI::add_command('webcare privacy strict-mode', [self::class, 'cmd_privacy_strict_mode']);
        \WP_CLI::add_command('webcare advisor graph', [self::class, 'cmd_advisor_graph']);
        \WP_CLI::add_command('webcare policy export', [self::class, 'cmd_policy_export']);
        \WP_CLI::add_command('webcare policy import', [self::class, 'cmd_policy_import']);
        \WP_CLI::add_command('webcare scan', [self::class, 'cmd_scan']);
        \WP_CLI::add_command('webcare baseline create', [self::class, 'cmd_baseline_create']);
        \WP_CLI::add_command('webcare cve status', [self::class, 'cmd_cve_status']);
        \WP_CLI::add_command('webcare cve import-snapshot', [self::class, 'cmd_cve_import_snapshot']);
        \WP_CLI::add_command('webcare cve refresh-snapshot', [self::class, 'cmd_cve_refresh_snapshot']);
    }

    /**
     * Display current firewall, containment, preload, and telemetry summary.
     *
     * @param array<int, string> $args
     * @param array<string, mixed> $assoc_args
     */
    public static function cmd_status(array $args = [], array $assoc_args = []): void {
        $settings     = SettingsManager::get_settings();
        $pause_state  = RescueAssistantManager::get_pause_status();
        $today_stats  = WafFileLogger::get_log_stats('today');
        $manifest     = CompiledStackManifest::load();
        $preload_meta = get_option(MicroWafCompiler::OPTION_STATUS, []);
        $locked_ips   = BlocklistRepository::get_all_locked_ips();
        $custom_rules = ModularFirewallSynthesizer::get_active_rules();

        $summary = [
            'waf_enabled'         => !empty($settings['waf_enabled']),
            'strict_paused'       => !empty($pause_state['paused']),
            'containment_active'  => EmergencyContainmentManager::is_active(),
            'xmlrpc_disabled'     => !empty($settings['waf_disable_xmlrpc']),
            'virtual_patching'    => !empty($settings['waf_auto_enforce_virtual_patches']),
            'preload_active'      => is_array($preload_meta) && !empty($preload_meta['active']),
            'stack_compiled'      => !empty($manifest['routes']),
            'blocked_today'       => (int) ($today_stats['blocked_24h'] ?? 0),
            'locked_ip_count'     => count($locked_ips),
            'custom_rule_count'   => count($custom_rules),
        ];

        if (($assoc_args['format'] ?? '') === 'json') {
            \WP_CLI::line((string) wp_json_encode($summary, JSON_PRETTY_PRINT));
            return;
        }

        foreach ($summary as $key => $value) {
            \WP_CLI::line(sprintf('%-20s : %s', $key, is_bool($value) ? ($value ? 'enabled' : 'disabled') : (string) $value));
        }
    }

    /**
     * List active custom/modular firewall rules or toggle a specific rule ID.
     *
     * ## EXAMPLES
     *   wp webcare waf rules
     *   wp webcare waf rules enable rule_id
     *   wp webcare waf rules disable rule_id
     *
     * @param array<int, string> $args
     * @param array<string, mixed> $assoc_args
     */
    public static function cmd_rules(array $args = [], array $assoc_args = []): void {
        $action  = strtolower((string) ($args[0] ?? 'list'));
        $rule_id = sanitize_key((string) ($args[1] ?? ''));

        if (in_array($action, ['enable', 'disable', 'shadow'], true)) {
            if ($rule_id === '') {
                \WP_CLI::error('Usage: wp webcare waf rules <enable|disable|shadow> <rule_id>');
                return;
            }
            $res = ModularFirewallSynthesizer::toggle_rule($rule_id, $action);
            if (!empty($res['success'])) {
                \WP_CLI::success((string) ($res['message'] ?? sprintf('Rule %s updated to %s.', $rule_id, $action)));
            } else {
                \WP_CLI::error((string) ($res['message'] ?? sprintf('Unable to update rule %s.', $rule_id)));
            }
            return;
        }

        $rules = ModularFirewallSynthesizer::get_active_rules();
        if (($assoc_args['format'] ?? '') === 'json') {
            \WP_CLI::line((string) wp_json_encode($rules, JSON_PRETTY_PRINT));
            return;
        }

        if (empty($rules)) {
            \WP_CLI::line('No custom/modular WAF rules configured.');
            return;
        }

        foreach ($rules as $rule) {
            $id     = (string) ($rule['id'] ?? 'unknown');
            $mode   = (string) ($rule['mode'] ?? (!empty($rule['enabled']) ? 'active' : 'disabled'));
            $action_name = (string) ($rule['action'] ?? 'block');
            $title  = (string) ($rule['name'] ?? $rule['title'] ?? $id);
            \WP_CLI::line(sprintf('[%s] (%s/%s) %s', $id, $mode, $action_name, $title));
        }
    }

    /**
     * Manage the global trusted IP/CIDR allowlist (`list`, `add <ip>`, `remove <ip>`).
     *
     * @param array<int, string> $args
     * @param array<string, mixed> $assoc_args
     */
    public static function cmd_allowlist(array $args = [], array $assoc_args = []): void {
        $sub    = strtolower((string) ($args[0] ?? 'list'));
        $target = trim((string) ($args[1] ?? ''));

        $settings = SettingsManager::get_settings();
        $raw      = (string) ($settings['waf_whitelisted_ips'] ?? '');
        $entries  = array_values(array_filter(array_map('trim', preg_split('/\r\n|\r|\n/', $raw) ?: [])));

        if ($sub === 'add') {
            if ($target === '' || !self::is_valid_ip_or_cidr($target)) {
                \WP_CLI::error('Provide a valid IPv4/IPv6 address or CIDR range to allowlist.');
                return;
            }
            if (!in_array($target, $entries, true)) {
                $entries[] = $target;
                SettingsManager::save_settings(['waf_whitelisted_ips' => implode("\n", $entries)]);
                \WP_CLI::success(sprintf('Added %s to WAF IP allowlist.', $target));
            } else {
                \WP_CLI::line(sprintf('%s is already allowlisted.', $target));
            }
            return;
        }

        if ($sub === 'remove') {
            if ($target === '') {
                \WP_CLI::error('Provide an IP or CIDR entry to remove from the allowlist.');
                return;
            }
            $filtered = array_values(array_filter($entries, static fn(string $item): bool => $item !== $target));
            if (count($filtered) === count($entries)) {
                \WP_CLI::warning(sprintf('%s was not present in the allowlist.', $target));
                return;
            }
            SettingsManager::save_settings(['waf_whitelisted_ips' => implode("\n", $filtered)]);
            \WP_CLI::success(sprintf('Removed %s from WAF IP allowlist.', $target));
            return;
        }

        if (($assoc_args['format'] ?? '') === 'json') {
            \WP_CLI::line((string) wp_json_encode($entries, JSON_PRETTY_PRINT));
            return;
        }

        if (empty($entries)) {
            \WP_CLI::line('WAF IP allowlist is empty.');
            return;
        }

        foreach ($entries as $entry) {
            \WP_CLI::line($entry);
        }
    }

    /**
     * Unblock a single IP/CIDR address or pass `--all` to clear temporary/permanent WAF IP locks.
     *
     * @param array<int, string> $args
     * @param array<string, mixed> $assoc_args
     */
    public static function cmd_unblock(array $args = [], array $assoc_args = []): void {
        if (!empty($assoc_args['all'])) {
            $res = BlocklistRepository::clear_all_blocked_ips();
            \WP_CLI::success(sprintf('Cleared %d blocked IP lock(s).', (int) ($res['cleared_count'] ?? 0)));
            return;
        }

        $ip = trim((string) ($args[0] ?? ''));
        if ($ip === '' || !self::is_valid_ip_or_cidr($ip)) {
            \WP_CLI::error('Usage: wp webcare waf unblock <ip|cidr> or wp webcare waf unblock --all');
            return;
        }

        $removed = BlocklistRepository::remove_blocked_ip($ip);
        if ($removed) {
            \WP_CLI::success(sprintf('Unblocked %s from active WAF locks.', $ip));
        } else {
            \WP_CLI::warning(sprintf('IP %s was not found in active local WAF blocklists.', $ip));
        }
    }

    /**
     * Manage custom search engines (`list`, `add`, `remove <id>`, `sync`, `test <ip> <ua>`).
     *
     * @param array<int, string>   $args
     * @param array<string, mixed> $assoc_args
     */
    public static function cmd_crawlers(array $args = [], array $assoc_args = []): void {
        $sub = strtolower((string) ($args[0] ?? 'list'));

        if ($sub === 'add') {
            $res = CustomCrawlerRegistry::save_crawler([
                'name'            => (string) ($assoc_args['name'] ?? ''),
                'ua_tokens'       => (string) ($assoc_args['ua'] ?? ''),
                'cidrs'           => (string) ($assoc_args['cidr'] ?? ''),
                'fcrdns_suffixes' => (string) ($assoc_args['fcrdns'] ?? ''),
                'feed_url'        => (string) ($assoc_args['feed'] ?? ''),
                'policy'          => (string) ($assoc_args['policy'] ?? 'allow'),
            ]);
            if (!empty($res['success'])) {
                \WP_CLI::success((string) ($res['message'] ?? 'Custom crawler added.'));
            } else {
                \WP_CLI::error((string) ($res['message'] ?? 'Unable to add custom crawler.'));
            }
            return;
        }

        if ($sub === 'remove' || $sub === 'delete') {
            $id = (string) ($args[1] ?? '');
            if ($id !== '' && CustomCrawlerRegistry::delete_crawler($id)) {
                \WP_CLI::success(sprintf('Removed custom crawler %s.', $id));
            } else {
                \WP_CLI::error('Custom crawler not found or managed via webcare-policy.php.');
            }
            return;
        }

        if ($sub === 'sync') {
            $report = CustomCrawlerRegistry::sync_all_custom_feeds_background();
            \WP_CLI::success(sprintf('Synchronized %d custom crawler feed(s).', count($report)));
            return;
        }

        if ($sub === 'test') {
            $ip = (string) ($args[1] ?? '');
            $ua = (string) ($args[2] ?? '');
            if (!filter_var($ip, FILTER_VALIDATE_IP) || $ua === '') {
                \WP_CLI::error('Usage: wp webcare waf crawlers test <ip> <user-agent>');
                return;
            }
            $builtin = BotReconDefense::is_genuine_search_engine($ip, $ua, '/', 'GET');
            $custom  = CustomCrawlerRegistry::inspect_request($ip, $ua, '/', 'GET');
            \WP_CLI::line(sprintf('Built-In Verified: %s | Custom Action: %s | Custom Method: %s', $builtin ? 'yes' : 'no', $custom['action'], $custom['verification_method']));
            return;
        }

        $items = CustomCrawlerRegistry::get_all_crawlers();
        if (($assoc_args['format'] ?? '') === 'json') {
            \WP_CLI::line((string) wp_json_encode($items, JSON_PRETTY_PRINT));
            return;
        }

        if (empty($items)) {
            \WP_CLI::line('No custom search engines configured.');
            return;
        }

        foreach ($items as $entry) {
            \WP_CLI::line(sprintf(
                '[%s] (%s/%s) %s — UA: %s',
                (string) $entry['id'],
                (string) ($entry['policy'] ?? 'allow'),
                (string) ($entry['source'] ?? 'ui'),
                (string) ($entry['name'] ?? ''),
                implode(', ', (array) ($entry['ua_tokens'] ?? []))
            ));
        }
    }

    /**
     * Manage 14-day quarantined form submissions (`wp webcare waf quarantine <list|restore|delete|purge>`).
     *
     * @param array<int, string> $args
     * @param array<string, mixed> $assoc_args
     */
    public static function cmd_quarantine(array $args = [], array $assoc_args = []): void {
        $sub = strtolower((string) ($args[0] ?? 'list'));
        $id  = sanitize_key((string) ($args[1] ?? ''));

        if ($sub === 'restore') {
            if ($id === '') {
                \WP_CLI::error('Usage: wp webcare waf quarantine restore <id>');
                return;
            }
            $res = FormSpamProtectionEngine::restore_quarantined_submission($id);
            if (!empty($res['success'])) {
                \WP_CLI::success(sprintf('Restored quarantined form submission %s.', $id));
            } else {
                \WP_CLI::error('Quarantined entry not found or already expired.');
            }
            return;
        }

        if ($sub === 'delete') {
            if ($id === '') {
                \WP_CLI::error('Usage: wp webcare waf quarantine delete <id>');
                return;
            }
            if (FormSpamProtectionEngine::delete_quarantined_submission($id)) {
                \WP_CLI::success(sprintf('Deleted quarantined entry %s.', $id));
            } else {
                \WP_CLI::error('Quarantined entry not found.');
            }
            return;
        }

        if ($sub === 'purge') {
            $purged = FormSpamProtectionEngine::purge_expired_quarantine();
            \WP_CLI::success(sprintf('Purged %d expired form quarantine entry(s).', $purged));
            return;
        }

        $items = FormSpamProtectionEngine::get_quarantined_submissions(!empty($assoc_args['all']));
        if (($assoc_args['format'] ?? '') === 'json') {
            \WP_CLI::line((string) wp_json_encode($items, JSON_PRETTY_PRINT));
            return;
        }

        if (empty($items)) {
            \WP_CLI::line('Form quarantine is empty.');
            return;
        }

        foreach ($items as $entry) {
            \WP_CLI::line(sprintf(
                '[%s] %s (%s) — %s',
                (string) ($entry['id'] ?? ''),
                (string) ($entry['form_source'] ?? ''),
                (string) ($entry['reason'] ?? ''),
                (string) ($entry['excerpt'] ?? '')
            ));
        }
    }

    /**
     * Display the PrivacyGate outbound channel audit report and recent ledger events.
     *
     * ## EXAMPLES
     *   wp webcare privacy audit
     *   wp webcare privacy audit --format=json
     *
     * @param array<int, string>   $args
     * @param array<string, mixed> $assoc_args
     */
    public static function cmd_privacy_audit(array $args = [], array $assoc_args = []): void {
        $report = \WebCareProScanner\Core\PrivacyGate::get_privacy_audit_report();

        if (($assoc_args['format'] ?? '') === 'json') {
            \WP_CLI::line((string) wp_json_encode($report, JSON_PRETTY_PRINT));
            return;
        }

        \WP_CLI::line(sprintf(
            'Strict Local Mode : %s%s',
            !empty($report['strict_local_mode']) ? 'ON (optional external channels off)' : 'OFF (Per-Channel Opt-In)',
            !empty($report['constant_locked']) ? ' [LOCKED BY WEBCAREPROSCAN_STRICT_LOCAL_ONLY]' : ''
        ));
        \WP_CLI::line(sprintf(
            'Audit Ledger      : %d allowed / %d blocked',
            (int) ($report['summary']['allowed_events'] ?? 0),
            (int) ($report['summary']['blocked_events'] ?? 0)
        ));
        \WP_CLI::line('');

        foreach ((array) ($report['channels'] ?? []) as $ch) {
            if (!is_array($ch)) {
                continue;
            }
            $last = !empty($ch['last_contact_timestamp'])
                ? gmdate('Y-m-d H:i:s', (int) $ch['last_contact_timestamp']) . ' UTC'
                : 'Never';
            $hosts = !empty($ch['hosts']) ? implode(', ', (array) $ch['hosts']) : 'Custom HTTPS';
            \WP_CLI::line(sprintf(
                '%-24s | %-8s | Last: %-23s | %s',
                (string) ($ch['id'] ?? ''),
                !empty($ch['enabled']) ? 'ALLOWED' : 'BLOCKED',
                $last,
                $hosts
            ));
        }
    }

    /**
     * Toggle Strict Local Mode on or off via WP-CLI.
     *
     * ## EXAMPLES
     *   wp webcare privacy strict-mode on
     *   wp webcare privacy strict-mode off
     *
     * @param array<int, string>   $args
     * @param array<string, mixed> $assoc_args
     */
    public static function cmd_privacy_strict_mode(array $args = [], array $assoc_args = []): void {
        $mode = strtolower(trim((string) ($args[0] ?? '')));
        if (!in_array($mode, ['on', 'off'], true)) {
            \WP_CLI::error('Usage: wp webcare privacy strict-mode <on|off>');
            return;
        }

        if ($mode === 'off' && defined('WEBCAREPROSCAN_STRICT_LOCAL_ONLY') && WEBCAREPROSCAN_STRICT_LOCAL_ONLY) {
            \WP_CLI::error('Cannot disable Strict Local Mode while WEBCAREPROSCAN_STRICT_LOCAL_ONLY is defined true in wp-config.php.');
            return;
        }

        $settings = SettingsManager::get_settings();
        $settings['privacy_strict_local_mode'] = ($mode === 'on');
        SettingsManager::save_settings($settings);

        \WP_CLI::success(sprintf(
            'WebCare Pro Strict Local Mode is now %s.',
            $mode === 'on' ? 'ON (zero external connections)' : 'OFF (explicit per-channel opt-in active)'
        ));
    }

    /**
     * Inspect or rebuild the Site Function & Attack-Surface Graph via WP-CLI.
     *
     * ## EXAMPLES
     *   wp webcare advisor graph
     *   wp webcare advisor graph --refresh
     *   wp webcare advisor graph --format=json
     *
     * @param array<int, string>   $args
     * @param array<string, mixed> $assoc_args
     */
    public static function cmd_advisor_graph(array $args = [], array $assoc_args = []): void {
        $refresh = !empty($assoc_args['refresh']);
        $graph   = $refresh
            ? \WebCareProScanner\Advisor\SiteSurfaceGraphBuilder::build(true)
            : (\WebCareProScanner\Advisor\SiteSurfaceGraphBuilder::load_cached() ?? \WebCareProScanner\Advisor\SiteSurfaceGraphBuilder::build(true));

        if (($assoc_args['format'] ?? '') === 'json') {
            \WP_CLI::line((string) wp_json_encode($graph, JSON_PRETTY_PRINT));
            return;
        }

        $archetypes = $graph['archetypes'] ?? [];
        $summary    = $graph['summary'] ?? [];
        \WP_CLI::line('Primary Archetype       : ' . (string) ($archetypes['primary_label'] ?? 'Unknown'));
        \WP_CLI::line('REST Routes             : ' . (int) ($summary['rest_routes_total'] ?? 0) . ' (' . (int) ($summary['public_rest_mutations_count'] ?? 0) . ' public mutations)');
        \WP_CLI::line('AJAX Actions            : ' . (int) ($summary['ajax_actions_total'] ?? 0) . ' (' . (int) ($summary['ajax_nopriv_count'] ?? 0) . ' nopriv)');
        \WP_CLI::line('WP 7.0 Abilities        : ' . (int) ($summary['wp_abilities_count'] ?? 0));
        \WP_CLI::line('Shortcodes / CPTs       : ' . (int) ($summary['shortcodes_count'] ?? 0) . ' / ' . (int) ($summary['custom_post_types_count'] ?? 0));
        \WP_CLI::line('Recommendations         : ' . count((array) ($graph['recommendations'] ?? [])));
    }

    /**
     * Export a portable, secret-stripped JSON policy profile with SHA-256 integrity envelope.
     *
     * ## EXAMPLES
     *   wp webcare policy export
     *   wp webcare policy export --output=/path/to/webcare-policy.json
     *
     * @param array<int, string>   $args
     * @param array<string, mixed> $assoc_args
     */
    public static function cmd_policy_export(array $args = [], array $assoc_args = []): void {
        $bundle  = \WebCareProScanner\Core\PolicyManager::export_portable_policy();
        $encoded = (string) wp_json_encode($bundle, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);

        if (!empty($assoc_args['output']) && is_string($assoc_args['output'])) {
            $out_path = trim($assoc_args['output']);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
            if (@file_put_contents($out_path, $encoded) === false) {
                \WP_CLI::error(sprintf('Unable to write policy export to %s.', $out_path));
                return;
            }
            \WP_CLI::success(sprintf('Exported portable policy profile (%d keys) to %s.', count((array) $bundle['settings']), $out_path));
            return;
        }

        \WP_CLI::line($encoded);
    }

    /**
     * Import and verify a portable JSON policy profile.
     *
     * ## EXAMPLES
     *   wp webcare policy import /path/to/webcare-policy.json
     *
     * @param array<int, string>   $args
     * @param array<string, mixed> $assoc_args
     */
    public static function cmd_policy_import(array $args = [], array $assoc_args = []): void {
        $file = trim((string) ($args[0] ?? ''));
        if ($file === '' || !is_readable($file)) {
            \WP_CLI::error('Usage: wp webcare policy import <path-to-json-file>');
            return;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
        $raw = @file_get_contents($file);
        if (!is_string($raw) || $raw === '' || !json_validate($raw)) {
            \WP_CLI::error('Policy file does not contain valid JSON.');
            return;
        }

        $decoded = json_decode($raw, true);
        if (!is_array($decoded)) {
            \WP_CLI::error('Decoded policy payload is not an object.');
            return;
        }

        $res = \WebCareProScanner\Core\PolicyManager::import_portable_policy($decoded);
        if (!empty($res['success'])) {
            \WP_CLI::success((string) $res['message']);
        } else {
            \WP_CLI::error((string) $res['message']);
        }
    }

    /**
     * Trigger or inspect a local security scan (`wp webcare scan [--target=quick|full] [--format=json]` or `wp webcare scan status`).
     *
     * @param array<int, string>   $args
     * @param array<string, mixed> $assoc_args
     */
    public static function cmd_scan(array $args = [], array $assoc_args = []): void {
        $sub = strtolower((string) ($args[0] ?? 'run'));
        if ($sub === 'status') {
            $latest = \WebCareProScanner\Vault\SqliteVault::getLatestScan();
            if (($assoc_args['format'] ?? '') === 'json') {
                \WP_CLI::line((string) wp_json_encode($latest ?? ['status' => 'none'], JSON_PRETTY_PRINT));
                return;
            }
            if (empty($latest)) {
                \WP_CLI::line('No scans recorded yet.');
                return;
            }
            \WP_CLI::line(sprintf(
                'Scan #%d | Status: %s | Files: %d/%d | Issues: %d',
                (int) ($latest['id'] ?? 0),
                (string) ($latest['status'] ?? 'unknown'),
                (int) ($latest['scanned_files'] ?? 0),
                (int) ($latest['total_files'] ?? 0),
                (int) ($latest['issues_found'] ?? ($latest['issues_count'] ?? 0))
            ));
            return;
        }

        $target = sanitize_key((string) ($assoc_args['target'] ?? 'full'));
        if (!in_array($target, ['quick', 'plugins_themes', 'full', 'custom'], true)) {
            $target = 'full';
        }
        $normalized_target = $target === 'quick' ? 'plugins_themes' : $target;

        $req = new \WP_REST_Request('POST', '/webcare-pro-security/v1/scan/start');
        $req->set_param('target', $normalized_target);
        $resp = \WebCareProScanner\Api\Controllers\ScanController::start_scan($req);
        if (is_wp_error($resp)) {
            \WP_CLI::error($resp->get_error_message());
            return;
        }
        $data = $resp->get_data();
        if (($assoc_args['format'] ?? '') === 'json') {
            \WP_CLI::line((string) wp_json_encode($data, JSON_PRETTY_PRINT));
            return;
        }
        if (!empty($data['success'])) {
            \WP_CLI::success(sprintf('Scan started (ID: %s, target: %s).', (string) ($data['scan_id'] ?? 'n/a'), $normalized_target));
        } else {
            \WP_CLI::error((string) ($data['message'] ?? 'Unable to start scan.'));
        }
    }

    /**
     * Snapshot a local SHA-256 baseline for an installed plugin or theme.
     *
     * ## OPTIONS
     *
     * <slug>
     * : Plugin or theme directory slug.
     *
     * [--type=<type>]
     * : Extension type: plugin or theme. Default: plugin.
     *
     * ## EXAMPLES
     *
     *     wp webcare baseline create woocommerce
     *     wp webcare baseline create my-theme --type=theme
     */
    public static function cmd_baseline_create(array $args, array $assoc_args): void {
        $slug = sanitize_key((string) ($args[0] ?? ''));
        $type = strtolower((string) ($assoc_args['type'] ?? 'plugin'));
        if ($type !== 'theme') {
            $type = 'plugin';
        }
        if ($slug === '') {
            \WP_CLI::error('Please provide a valid plugin or theme slug.');
            return;
        }
        $res = \WebCareProScanner\Findings\WhitelistManager::snapshot_extension_baseline($slug, $type, 'wp-cli');
        if (!empty($res['success'])) {
            \WP_CLI::success(sprintf('Baselined %d files for %s "%s".', (int) ($res['files_hashed'] ?? 0), $type, $slug));
        } else {
            \WP_CLI::error((string) ($res['message'] ?? 'Failed to create baseline.'));
        }
    }

    /**
     * Display local signed advisory snapshot status and freshness.
     *
     * ## EXAMPLES
     *   wp webcare cve status
     *   wp webcare cve status --format=json
     *
     * @param array<int, string> $args
     * @param array<string, mixed> $assoc_args
     */
    public static function cmd_cve_status(array $args = [], array $assoc_args = []): void {
        $status = \WebCareProScanner\Firewall\AdvisorySnapshotStore::get_status();
        if (($assoc_args['format'] ?? '') === 'json') {
            \WP_CLI::line((string) wp_json_encode($status, JSON_PRETTY_PRINT));
            return;
        }
        foreach ($status as $k => $v) {
            $rendered = is_bool($v) ? ($v ? 'yes' : 'no') : (is_array($v) ? implode(', ', $v) : (string) $v);
            \WP_CLI::line(sprintf('%-20s : %s', $k, $rendered));
        }
    }

    /**
     * Import an offline signed compact advisory snapshot JSON file.
     *
     * ## EXAMPLES
     *   wp webcare cve import-snapshot /path/to/advisory-snapshot.json
     *
     * @param array<int, string> $args
     * @param array<string, mixed> $assoc_args
     */
    public static function cmd_cve_import_snapshot(array $args = [], array $assoc_args = []): void {
        $file = (string) ($args[0] ?? '');
        if ($file === '' || !is_file($file) || !is_readable($file)) {
            \WP_CLI::error('Please provide a readable path to an advisory snapshot JSON file.');
            return;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
        $raw = @file_get_contents($file);
        if (!is_string($raw) || $raw === '') {
            \WP_CLI::error('Failed to read advisory snapshot file.');
            return;
        }

        $allow_unsigned = isset($assoc_args['allow-unsigned']);
        $res = \WebCareProScanner\Firewall\AdvisorySnapshotStore::import_snapshot_json($raw, $allow_unsigned);
        if (!empty($res['success'])) {
            $meta = is_array($res['meta'] ?? null) ? $res['meta'] : [];
            \WP_CLI::success(sprintf(
                'Imported advisory snapshot %s (%d entries, key=%s, verified=%s).',
                (string) ($meta['snapshot_version'] ?? 'unknown'),
                (int) ($meta['entry_count'] ?? 0),
                (string) ($meta['key_id'] ?? 'none'),
                !empty($meta['verified_signature']) ? 'yes' : 'no'
            ));
        } else {
            \WP_CLI::error((string) ($res['error'] ?? 'Advisory snapshot import failed.'));
        }
    }

    /** Download and verify the public signed advisory snapshot. */
    public static function cmd_cve_refresh_snapshot(): void {
        $result = \WebCareProScanner\Firewall\AdvisorySnapshotRefresh::refresh();
        if (!$result['success']) {
            \WP_CLI::error($result['error']);
            return;
        }
        \WP_CLI::success(!empty($result['unchanged']) ? 'The local advisory snapshot is current.' : 'Signed advisory snapshot imported.');
    }

    /**
     * Validate an IPv4/IPv6 host or CIDR string strictly.
     */
    private static function is_valid_ip_or_cidr(string $candidate): bool {
        if (filter_var($candidate, FILTER_VALIDATE_IP) !== false) {
            return true;
        }
        if (str_contains($candidate, '/')) {
            $parts = explode('/', $candidate, 2);
            $ip    = $parts[0];
            $mask  = $parts[1];
            if (filter_var($ip, FILTER_VALIDATE_IP) === false || !ctype_digit($mask)) {
                return false;
            }
            $max_bits = str_contains($ip, ':') ? 128 : 32;
            $mask_int = (int) $mask;
            return $mask_int >= 0 && $mask_int <= $max_bits;
        }
        return false;
    }
}
