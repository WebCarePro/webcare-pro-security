<?php
declare(strict_types=1);
namespace WebCareProScanner\WordPress;

use WebCareProScanner\Findings\Finding;
use WebCareProScanner\Scanner\AdvisoryMatcher;

if (!defined('ABSPATH')) {
    exit;
}

class UpdateScanner {

    /**
     * Check for outdated & vulnerable WordPress core, plugins, and themes.
     *
     * @param string $scan_id
     * @return Finding[]
     */
    public function scan($scan_id) {
        $findings = [];

        // 1. Check WordPress Core Updates & Core CVEs
        if (!function_exists('get_core_updates')) {
            require_once ABSPATH . 'wp-admin/includes/update.php';
        }

        $core_updates = get_core_updates();
        global $wp_version;

        $core_is_outdated = false;
        $core_latest = $wp_version;

        if (!empty($core_updates)) {
            $latest = $core_updates[0];
            if (isset($latest->response) && $latest->response === 'upgrade') {
                $core_is_outdated = true;
                $core_latest = $latest->current ?? $wp_version;
            }
        }

        // Query CVEs / Security advisories for installed WordPress core
        $core_cves = self::get_core_cves($wp_version, true);

        if ($core_is_outdated || !empty($core_cves)) {
            $severity = !empty($core_cves) ? 'critical' : 'high';
            $cve_count = count($core_cves);
            $cve_str = $cve_count > 0 ? " [{$cve_count} Known CVE Reference(s) Found]" : '';
            $desc = $core_is_outdated
                ? "WordPress core is outdated (installed: v{$wp_version}, latest: v{$core_latest}).{$cve_str} Outdated core versions are exposed to publicly documented CVE security exploits."
                : "WordPress core v{$wp_version} has {$cve_count} known CVE security advisories.";

            $evidence_payload = [
                'type'           => 'core',
                'name'           => 'WordPress Core',
                'installed'      => $wp_version,
                'latest'         => $core_latest,
                'is_outdated'    => $core_is_outdated,
                'has_cve'        => !empty($core_cves),
                'cves'           => $core_cves,
                'update_url'     => admin_url('update-core.php')
            ];

            $findings[] = new Finding([
                'engine'       => 'wordpress-updates',
                'type'         => !empty($core_cves) ? 'vulnerable_core' : 'outdated_core',
                'severity'     => $severity,
                'confidence'   => 100,
                'file_path'    => ABSPATH . WPINC . '/version.php',
                'description'  => $desc,
                'evidence'     => wp_json_encode($evidence_payload),
                'code_snippet' => !empty($core_cves) ? 'CVE References: ' . implode(', ', array_column($core_cves, 'cve_id')) : "Current: {$wp_version}, Available: {$core_latest}"
            ]);

            if (!empty($core_cves) && class_exists('\\WebCareProScanner\\Notifications\\NotificationDispatcher')) {
                \WebCareProScanner\Notifications\NotificationDispatcher::trigger('vuln_core_cve_detected', [
                    'severity' => 'critical',
                    /* translators: 1: version number, 2: CVE count */
                    'message'  => sprintf(__('Critical CVE Alert: Installed WordPress core (v%1$s) has %2$d known CVE vulnerability advisory(s).', 'webcare-pro-security'), $wp_version, count($core_cves)),
                    'details'  => [
                        'WordPress Version' => $wp_version,
                        'CVE Count'         => count($core_cves),
                        'Advisories'        => implode(', ', array_slice(array_column($core_cves, 'cve_id'), 0, 4)),
                    ],
                ]);
            }
        }

        // 2. Check Plugin Updates & Vulnerable Plugins
        $update_plugins = get_site_transient('update_plugins');

        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        $all_plugins = get_plugins();

        foreach ($all_plugins as $plugin_file => $plugin_data) {
            $plugin_name = $plugin_data['Name'] ?? dirname($plugin_file);
            $cur_version = $plugin_data['Version'] ?? '0.0.0';
            $plugin_slug = self::resolve_plugin_slug($plugin_file, $update_plugins);

            $is_outdated = false;
            $is_abandoned = false;
            $new_version = $cur_version;

            if (!empty($update_plugins->response[$plugin_file])) {
                $update_entry = $update_plugins->response[$plugin_file];
                $is_outdated = true;
                $new_version = $update_entry->new_version ?? 'Latest';
                $is_wp_org_entry = (
                    str_starts_with((string) ($update_entry->id ?? ''), 'w.org/plugins/') ||
                    str_contains((string) ($update_entry->url ?? ''), 'wordpress.org/plugins/')
                );
                if ($is_wp_org_entry && empty($update_entry->package)) {
                    $is_abandoned = true;
                }
            }

            if ($is_abandoned) {
                $findings[] = new Finding([
                    'engine'       => 'wordpress-updates',
                    'type'         => 'abandoned_plugin',
                    'severity'     => 'medium',
                    'confidence'   => 95,
                    'file_path'    => WP_PLUGIN_DIR . '/' . $plugin_file,
                    'description'  => "Plugin '{$plugin_name}' (v{$cur_version}) appears to be closed, removed, or abandoned in the official WordPress.org repository with no download package.",
                    'evidence'     => wp_json_encode([
                        'type'         => 'plugin',
                        'slug'         => $plugin_slug,
                        'file'         => $plugin_file,
                        'name'         => $plugin_name,
                        'installed'    => $cur_version,
                        'is_abandoned' => true,
                    ]),
                    'code_snippet' => "Status: Closed / Abandoned on WordPress.org (v{$cur_version})",
                ]);
            }

            // Check CVEs for this plugin
            $plugin_cves = self::get_plugin_cves($plugin_slug, $cur_version, $plugin_name, true);

            if ($is_outdated || !empty($plugin_cves)) {
                $severity = !empty($plugin_cves) ? self::resolve_cve_severity($plugin_cves) : 'medium';
                $cve_count = count($plugin_cves);
                $cve_str = $cve_count > 0 ? " [{$cve_count} Known CVE Reference(s)]" : '';

                $desc = $is_outdated
                    ? "Plugin '{$plugin_name}' is outdated (installed: v{$cur_version}, available: v{$new_version}).{$cve_str}"
                    : "Plugin '{$plugin_name}' (v{$cur_version}) has {$cve_count} documented security vulnerability advisory(s).";

                $evidence_payload = [
                    'type'         => 'plugin',
                    'slug'         => $plugin_slug,
                    'file'         => $plugin_file,
                    'name'         => $plugin_name,
                    'installed'    => $cur_version,
                    'latest'       => $new_version,
                    'is_outdated'  => $is_outdated,
                    'has_cve'      => !empty($plugin_cves),
                    'cves'         => $plugin_cves,
                    'update_url'   => admin_url('plugins.php')
                ];

                $findings[] = new Finding([
                    'engine'       => 'wordpress-updates',
                    'type'         => !empty($plugin_cves) ? 'vulnerable_plugin' : 'outdated_plugin',
                    'severity'     => $severity,
                    'confidence'   => 100,
                    'file_path'    => WP_PLUGIN_DIR . '/' . $plugin_file,
                    'description'  => $desc,
                    'evidence'     => wp_json_encode($evidence_payload),
                    'code_snippet' => !empty($plugin_cves) ? 'CVE References: ' . implode(', ', array_column($plugin_cves, 'cve_id')) : "Installed: v{$cur_version}, Latest: v{$new_version}"
                ]);

                if (!empty($plugin_cves) && class_exists('\\WebCareProScanner\\Notifications\\NotificationDispatcher')) {
                    \WebCareProScanner\Notifications\NotificationDispatcher::trigger('vuln_plugin_theme_cve', [
                        'severity' => $severity,
                        /* translators: 1: plugin name, 2: version number, 3: CVE count */
                        'message'  => sprintf(__('Vulnerability Alert: Plugin "%1$s" (v%2$s) has %3$d documented CVE security advisory(s).', 'webcare-pro-security'), $plugin_name, $cur_version, count($plugin_cves)),
                        'details'  => [
                            'Component'   => $plugin_name,
                            'Slug'        => $plugin_slug,
                            'Installed'   => $cur_version,
                            'Advisories'  => implode(', ', array_slice(array_column($plugin_cves, 'cve_id'), 0, 4)),
                        ],
                    ]);
                }
            }
        }

        // 3. Check Theme Updates & Vulnerable Themes
        $update_themes = get_site_transient('update_themes');

        if (!function_exists('wp_get_themes')) {
            $findings[] = new Finding([
                'engine'       => 'update-scanner',
                'type'         => 'theme_update_check_incomplete',
                'severity'     => 'info',
                'confidence'   => 100,
                'file_path'    => function_exists('get_theme_root') ? get_theme_root() : 'wp-content/themes',
                'description'  => 'Theme update and vulnerability inspection was incomplete: wp_get_themes() core function is unavailable in the current runtime context.',
                'evidence'     => wp_json_encode([
                    'incomplete' => true,
                    'reason'     => 'wp_get_themes_unavailable',
                ]),
                'code_snippet' => 'Status: Incomplete (wp_get_themes unavailable)',
            ]);
            $all_themes = [];
        } else {
            $all_themes = wp_get_themes();
        }

        foreach ($all_themes as $theme_slug => $theme_obj) {
            $theme_name = $theme_obj->get('Name') ?: $theme_slug;
            $cur_version = $theme_obj->get('Version') ?: '0.0.0';

            $is_outdated = false;
            $new_version = $cur_version;

            if (!empty($update_themes->response[$theme_slug])) {
                $is_outdated = true;
                $new_version = $update_themes->response[$theme_slug]['new_version'] ?? 'Latest';
            }

            // Check CVEs for this theme
            $theme_cves = self::get_theme_cves($theme_slug, $cur_version, $theme_name, true);

            if ($is_outdated || !empty($theme_cves)) {
                $severity = !empty($theme_cves) ? self::resolve_cve_severity($theme_cves) : 'medium';
                $cve_count = count($theme_cves);
                $cve_str = $cve_count > 0 ? " [{$cve_count} Known CVE Reference(s)]" : '';

                $desc = $is_outdated
                    ? "Theme '{$theme_name}' is outdated (installed: v{$cur_version}, available: v{$new_version}).{$cve_str}"
                    : "Theme '{$theme_name}' (v{$cur_version}) has {$cve_count} documented security vulnerability advisory(s).";

                $evidence_payload = [
                    'type'         => 'theme',
                    'slug'         => $theme_slug,
                    'name'         => $theme_name,
                    'installed'    => $cur_version,
                    'latest'       => $new_version,
                    'is_outdated'  => $is_outdated,
                    'has_cve'      => !empty($theme_cves),
                    'cves'         => $theme_cves,
                    'update_url'   => admin_url('themes.php')
                ];

                $findings[] = new Finding([
                    'engine'       => 'wordpress-updates',
                    'type'         => !empty($theme_cves) ? 'vulnerable_theme' : 'outdated_theme',
                    'severity'     => $severity,
                    'confidence'   => 100,
                    'file_path'    => get_theme_root() . "/{$theme_slug}",
                    'description'  => $desc,
                    'evidence'     => wp_json_encode($evidence_payload),
                    'code_snippet' => !empty($theme_cves) ? 'CVE References: ' . implode(', ', array_column($theme_cves, 'cve_id')) : "Installed: v{$cur_version}, Latest: v{$new_version}"
                ]);

                if (!empty($theme_cves) && class_exists('\\WebCareProScanner\\Notifications\\NotificationDispatcher')) {
                    \WebCareProScanner\Notifications\NotificationDispatcher::trigger('vuln_plugin_theme_cve', [
                        'severity' => $severity,
                        /* translators: 1: theme name, 2: version number, 3: CVE count */
                        'message'  => sprintf(__('Vulnerability Alert: Theme "%1$s" (v%2$s) has %3$d documented CVE security advisory(s).', 'webcare-pro-security'), $theme_name, $cur_version, count($theme_cves)),
                        'details'  => [
                            'Component'   => $theme_name,
                            'Slug'        => $theme_slug,
                            'Installed'   => $cur_version,
                            'Advisories'  => implode(', ', array_slice(array_column($theme_cves, 'cve_id'), 0, 4)),
                        ],
                    ]);
                }
            }
        }

        return $findings;
    }

    /** Read the installed inventory and already available local intelligence. No refresh side effects. */
    public static function get_detailed_report(): array {
        global $wp_version;
        if (!function_exists('get_core_updates')) {
            require_once ABSPATH . 'wp-admin/includes/update.php';
        }
        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }

        $core_updates = get_core_updates();
        $core_offer = is_array($core_updates) ? ($core_updates[0] ?? null) : null;
        $plugins = get_site_transient('update_plugins');
        $themes = get_site_transient('update_themes');
        $active_plugins = (array) get_option('active_plugins', []);
        $active_theme = function_exists('get_stylesheet') ? get_stylesheet() : '';
        $parent_theme = function_exists('get_template') ? get_template() : '';
        $theme_api = function_exists('wp_get_themes');
        $core_version = (string) ($wp_version ?? '');
        $core = self::inventory_item('core', 'wordpress', 'WordPress Core', $core_version, true,
            ($core_offer->response ?? '') === 'upgrade' ? (string) ($core_offer->current ?? '') : '');
        $catalog = ['core' => $core, 'plugins' => [], 'themes' => [], 'mu_plugins' => [], 'dropins' => []];
        foreach (get_plugins() as $file => $plugin) {
            $slug = self::resolve_plugin_slug($file, $plugins);
            $catalog['plugins'][] = self::inventory_item('plugin', $slug, (string) ($plugin['Name'] ?? $slug),
                (string) ($plugin['Version'] ?? ''), in_array($file, $active_plugins, true),
                (string) ($plugins->response[$file]->new_version ?? ''), $file);
        }
        foreach ($theme_api ? wp_get_themes() : [] as $slug => $theme) {
            $catalog['themes'][] = self::inventory_item('theme', (string) $slug, (string) ($theme->get('Name') ?: $slug),
                (string) $theme->get('Version'), $slug === $active_theme || $slug === $parent_theme,
                (string) ($themes->response[$slug]['new_version'] ?? ''));
        }
        foreach (function_exists('get_mu_plugins') ? get_mu_plugins() : [] as $file => $plugin) {
            $catalog['mu_plugins'][] = self::inventory_item('mu-plugin', basename($file, '.php'),
                (string) ($plugin['Name'] ?? $file), (string) ($plugin['Version'] ?? ''), true, '', $file);
        }
        foreach (function_exists('get_dropins') ? get_dropins() : [] as $file => $plugin) {
            $catalog['dropins'][] = self::inventory_item('dropin', basename($file, '.php'),
                (string) ($plugin['Name'] ?? $file), (string) ($plugin['Version'] ?? ''), null, '', $file);
        }
        $rows = array_merge([$core], $catalog['plugins'], $catalog['themes'], $catalog['mu_plugins'], $catalog['dropins']);
        $missing = count(array_filter($rows, static fn (array $row): bool => $row['snapshot_verdict'] === 'unknown'));
        return $catalog + [
            'advisory' => AdvisoryMatcher::health(),
            'summary' => [
                'total_components' => count($rows),
                'outdated_count' => count(array_filter(array_column($rows, 'is_outdated'))),
                'vulnerable_count' => count(array_filter(array_column($rows, 'has_cve'))),
                'total_cves' => array_sum(array_column($rows, 'cve_count')),
                'without_data_count' => $missing,
                'with_data_count' => count($rows) - $missing,
                'themes_inspection_incomplete' => !$theme_api,
                'update_checks' => [
                    'core' => (int) (get_site_transient('update_core')->last_checked ?? 0),
                    'plugins' => (int) ($plugins->last_checked ?? 0),
                    'themes' => (int) ($themes->last_checked ?? 0),
                ],
                'timestamp' => time(),
            ],
        ];
    }

    /** File verification is a separate scanner task. Update metadata alone cannot identify a package's origin. */
    private static function inventory_item(
        string $type, string $slug, string $name, string $version, ?bool $active, string $offer, string $file = ''
    ): array {
        if (\WebCareProScanner\Core\MemoryGuard::get_remaining_budget_bytes(0.65) < 4194304) {
            throw new \RuntimeException('Not enough memory to finish the inventory.');
        }
        $version = trim($version);
        $supported = $type !== 'dropin' && $version !== '' && $slug !== '';
        $match_type = $type === 'mu-plugin' ? 'plugin' : $type;
        $verdict = $supported ? AdvisoryMatcher::matchComponent($match_type, $slug, $version)['verdict'] : 'unknown';
        $cves = $supported ? match ($match_type) {
            'core' => self::get_core_cves($version),
            'plugin' => self::get_plugin_cves($slug, $version, $name),
            'theme' => self::get_theme_cves($slug, $version, $name),
            default => [],
        } : [];
        $outdated = $offer !== '' && $version !== '' && version_compare($version, $offer, '<');
        return [
            'type' => $type,
            'slug' => $slug,
            'name' => wp_strip_all_tags($name),
            'file' => $file,
            'installed_version' => $version,
            'latest_version' => $offer,
            'is_active' => $active,
            'is_outdated' => $outdated,
            'snapshot_verdict' => $verdict,
            'has_cve' => $cves !== [],
            'cves' => $cves,
            'cve_count' => count($cves),
            'update_url' => admin_url('update-core.php'),
            'status' => $cves ? 'vulnerable' : ($outdated ? 'outdated' : ($verdict === 'unknown' ? 'unknown' : 'no_match')),
        ];
    }

    /**
     * Retrieve known CVEs for WordPress core.
     *
     * @param string $version
     * @return array
     */
    public static function get_core_cves($version, bool $refresh = false): array {
        $version = (string) $version;

        $cves = [];
        $known_core_db = self::get_known_core_vulnerabilities();

        foreach ($known_core_db as $item) {
            if (self::is_version_affected($version, $item['affected_versions'])) {
                $cves[] = [
                    'cve_id'      => $item['cve_id'],
                    'title'       => $item['title'],
                    'severity'    => $item['severity'],
                    'cvss'        => $item['cvss'],
                    'fixed_in'    => $item['fixed_in'],
                    'source'      => 'curated_db',
                    'reference'   => "https://nvd.nist.gov/vuln/detail/{$item['cve_id']}",
                    'cve_details' => $item['description']
                ];
            }
        }

        self::merge_signed_advisory_matcher_cves($cves, 'core', 'wordpress', (string) $version);
        self::merge_nist_vault_cves($cves, 'core', 'wordpress', (string) $version);
        self::merge_wpvulnerability_cves($cves, 'core', 'wordpress', (string) $version, 'WordPress Core', $refresh);

        return $cves;
    }

    /**
     * Resolve canonical plugin slug using WordPress.org update metadata and known aliases (e.g. hello -> hello-dolly).
     */
    private static function resolve_plugin_slug(string $plugin_file, mixed $update_plugins = null): string {
        $raw = dirname($plugin_file);
        if ($raw === '.' || $raw === '') {
            $raw = sanitize_title(basename($plugin_file, '.php'));
        }
        if (is_object($update_plugins)) {
            if (!empty($update_plugins->response[$plugin_file]->slug)) {
                $raw = (string) $update_plugins->response[$plugin_file]->slug;
            } elseif (!empty($update_plugins->no_update[$plugin_file]->slug)) {
                $raw = (string) $update_plugins->no_update[$plugin_file]->slug;
            }
        }
        if (class_exists('\\WebCareProScanner\\Firewall\\NistCveVaultSync')) {
            return \WebCareProScanner\Firewall\NistCveVaultSync::resolve_canonical_slug($raw);
        }
        if (class_exists('\\WebCareProScanner\\Firewall\\CVEIntelligenceService')) {
            return strtolower(\WebCareProScanner\Firewall\CVEIntelligenceService::resolve_canonical_slug($raw));
        }
        return strtolower($raw);
    }

    /**
     * Retrieve known CVEs for a WordPress plugin.
     *
     * @param string $slug
     * @param string $version
     * @param string $name
     * @return array
     */
    public static function get_plugin_cves($slug, $version, $name = '', bool $refresh = false): array {
        $canon_slug = class_exists('\\WebCareProScanner\\Firewall\\NistCveVaultSync')
            ? \WebCareProScanner\Firewall\NistCveVaultSync::resolve_canonical_slug((string) $slug)
            : strtolower((string) $slug);
        $cves = [];
        $known_plugin_db = self::get_known_plugin_vulnerabilities();
        $db_items = $known_plugin_db[$canon_slug] ?? ($known_plugin_db[$slug] ?? []);

        foreach ($db_items as $item) {
            if (self::is_version_affected($version, $item['affected_versions'])) {
                $cves[] = [
                    'cve_id'      => $item['cve_id'],
                    'title'       => $item['title'],
                    'severity'    => $item['severity'],
                    'cvss'        => $item['cvss'],
                    'fixed_in'    => $item['fixed_in'],
                    'source'      => 'curated_db',
                    'reference'   => "https://nvd.nist.gov/vuln/detail/{$item['cve_id']}",
                    'cve_details' => $item['description']
                ];
            }
        }

        self::merge_signed_advisory_matcher_cves($cves, 'plugin', $canon_slug, (string) $version);
        self::merge_threat_intel_cves($cves, $canon_slug, (string) $version);
        self::merge_nist_vault_cves($cves, 'plugin', $canon_slug, (string) $version);
        self::merge_wpvulnerability_cves($cves, 'plugin', $canon_slug, (string) $version, (string) $name, $refresh);

        $cves = self::filter_addon_cves_for_parent($cves, $canon_slug);
        return $cves;
    }

    /**
     * Exclude third-party add-on CVEs targeting a core parent plugin slug.
     *
     * @param array<int, array<string, mixed>> $cves
     * @return array<int, array<string, mixed>>
     */
    private static function filter_addon_cves_for_parent(array $cves, string $slug): array {
        if (empty($cves) || !class_exists('\\WebCareProScanner\\Firewall\\NistCveVaultSync')) {
            return $cves;
        }
        return array_values(array_filter($cves, static function ($item) use ($slug): bool {
            $title_desc = trim((string) ($item['title'] ?? '') . ' ' . (string) ($item['cve_details'] ?? ($item['description'] ?? '')));
            return !\WebCareProScanner\Firewall\NistCveVaultSync::is_third_party_addon_cve_for_parent($title_desc, $slug);
        }));
    }

    /**
     * Retrieve known CVEs for a WordPress theme.
     *
     * @param string $slug
     * @param string $version
     * @param string $name
     * @return array
     */
    public static function get_theme_cves($slug, $version, $name = '', bool $refresh = false): array {
        $cves = [];
        $known_theme_db = self::get_known_theme_vulnerabilities();

        if (isset($known_theme_db[$slug])) {
            foreach ($known_theme_db[$slug] as $item) {
                if (self::is_version_affected($version, $item['affected_versions'])) {
                    $cves[] = [
                        'cve_id'      => $item['cve_id'],
                        'title'       => $item['title'],
                        'severity'    => $item['severity'],
                        'cvss'        => $item['cvss'],
                        'fixed_in'    => $item['fixed_in'],
                        'source'      => 'curated_db',
                        'reference'   => "https://nvd.nist.gov/vuln/detail/{$item['cve_id']}",
                        'cve_details' => $item['description']
                    ];
                }
            }
        }

        self::merge_signed_advisory_matcher_cves($cves, 'theme', (string) $slug, (string) $version);
        self::merge_threat_intel_cves($cves, (string) $slug, (string) $version);
        self::merge_nist_vault_cves($cves, 'theme', (string) $slug, (string) $version);
        self::merge_wpvulnerability_cves($cves, 'theme', (string) $slug, (string) $version, (string) $name, $refresh);

        return $cves;
    }

    /**
     * Merge offline Ed25519-verified advisories from bundled `intelligence/advisories-seed.json`
     * (and Vault `advisories-live.json`) via AdvisoryMatcher with zero outbound network calls.
     */
    private static function merge_signed_advisory_matcher_cves(array &$cves, string $componentType, string $slug, string $installedVersion): void {
        if ($slug === '' || $installedVersion === '' || !class_exists(\WebCareProScanner\Scanner\AdvisoryMatcher::class)) {
            return;
        }

        $res = \WebCareProScanner\Scanner\AdvisoryMatcher::matchComponent($componentType, $slug, $installedVersion);
        if ($res['verdict'] !== 'affected' || empty($res['matches'])) {
            return;
        }

        $seen = [];
        foreach ($cves as $existing) {
            if (!empty($existing['cve_id'])) {
                $seen[strtoupper((string) $existing['cve_id'])] = true;
            }
        }

        foreach ($res['matches'] as $adv) {
            $id = strtoupper(trim((string) ($adv['cve_id'] ?? ($adv['id'] ?? ''))));
            if ($id === '' || isset($seen[$id])) {
                continue;
            }
            $seen[$id] = true;

            $bounds    = is_array($adv['version_bounds'] ?? null) ? $adv['version_bounds'] : [];
            $fixed     = (string) ($adv['fixed_in'] ?? ($adv['fixed_version'] ?? ($bounds['fixed'] ?? '')));
            $severity  = strtolower((string) ($adv['severity'] ?? 'high'));
            $cvss      = isset($adv['cvss']) && is_numeric($adv['cvss']) ? (float) $adv['cvss'] : ($severity === 'critical' ? 9.1 : ($severity === 'high' ? 7.5 : 5.3));
            $title     = trim((string) ($adv['title'] ?? ''));
            if ($title === '') {
                $title = sprintf('%s (%s)', $id, $slug);
            }
            $reference = trim((string) ($adv['reference'] ?? ''));
            if ($reference === '' && str_starts_with($id, 'CVE-')) {
                $reference = "https://nvd.nist.gov/vuln/detail/{$id}";
            }
            $details = trim((string) ($adv['description'] ?? ($adv['summary'] ?? $title)));

            $cves[] = [
                'cve_id'        => $id,
                'title'         => $title,
                'severity'      => $severity,
                'cvss'          => $cvss,
                'fixed_in'      => $fixed,
                'fixed_version' => $fixed,
                'kev'           => !empty($adv['kev']),
                'source'        => 'signed_local_advisory',
                'reference'     => $reference,
                'cve_details'   => $details,
            ];
        }
    }

    /** Merge cached supplementary advisories. Only the active signed generation can contribute signed matches. */
    private static function merge_nist_vault_cves(array &$cves, string $type, string $slug, string $version): void {
        if ($slug === '' || $version === '') {
            return;
        }

        $seen = [];
        foreach ($cves as $existing) {
            if (!empty($existing['cve_id'])) {
                $seen[strtoupper((string) $existing['cve_id'])] = true;
            }
        }

        if (!class_exists('\\WebCareProScanner\\Firewall\\NistCveVaultSync') || !\WebCareProScanner\Firewall\NistCveVaultSync::is_audit_enabled()) {
            return;
        }
        $nist_cves = \WebCareProScanner\Firewall\NistCveVaultSync::get_component_cves($slug, $version, $type);
        if (empty($nist_cves)) {
            return;
        }
        foreach ($nist_cves as $item) {
            $id = strtoupper((string) ($item['cve_id'] ?? ''));
            $title_desc = trim((string) ($item['title'] ?? '') . ' ' . (string) ($item['cve_details'] ?? ($item['description'] ?? '')));
            if ($type === 'plugin' && \WebCareProScanner\Firewall\NistCveVaultSync::is_third_party_addon_cve_for_parent($title_desc, $slug)) {
                continue;
            }
            if ($id !== '' && !isset($seen[$id])) {
                $seen[$id] = true;
                $cves[] = $item;
            }
        }
    }

    /**
     * Merge slug-authoritative advisories from WPVulnerability.net API.
     */
    private static function merge_wpvulnerability_cves(array &$cves, string $type, string $slug, string $version, string $name, bool $refresh): void {
        if ($slug === '' || $version === '' || !class_exists('\\WebCareProScanner\\Firewall\\NistCveVaultSync')) {
            return;
        }
        if (!\WebCareProScanner\Firewall\NistCveVaultSync::is_wpvulnerability_enabled()) {
            return;
        }
        $cached_today = \WebCareProScanner\Firewall\NistCveVaultSync::get_same_day_vault_cves($slug, $version, $type);
        if ($cached_today !== null) {
            $vulns = $cached_today;
        } elseif ($refresh) {
            $vulns = \WebCareProScanner\Firewall\NistCveVaultSync::fetch_wpvulnerability_for_component($slug, $name !== '' ? $name : $slug, $version, $type);
        } else {
            return;
        }
        if (empty($vulns)) {
            return;
        }

        $seen = [];
        foreach ($cves as $existing) {
            if (!empty($existing['cve_id'])) {
                $seen[strtoupper((string) $existing['cve_id'])] = true;
            }
        }

        foreach ($vulns as $item) {
            $cve_id = strtoupper((string) ($item['cve_id'] ?? ''));
            $title_desc = trim((string) ($item['title'] ?? '') . ' ' . (string) ($item['cve_details'] ?? ($item['description'] ?? '')));
            if ($type === 'plugin' && \WebCareProScanner\Firewall\NistCveVaultSync::is_third_party_addon_cve_for_parent($title_desc, $slug)) {
                continue;
            }
            if ($cve_id !== '' && !isset($seen[$cve_id])) {
                $seen[$cve_id] = true;
                $cves[]        = $item;
            }
        }
    }

    /**
     * Merge matching advisories from the synced NVD CVE 2.0 / CISA KEV ThreatIntelService catalog.
     *
     * @param array  $cves
     * @param string $slug
     * @param string $version
     */
    private static function merge_threat_intel_cves(array &$cves, string $slug, string $version): void {
        if ($slug === '' || $version === '' || !class_exists('\\WebCareProScanner\\Firewall\\ThreatIntelService')) {
            return;
        }

        $catalog = get_option(\WebCareProScanner\Firewall\ThreatIntelService::OPTION_CVES, []);
        if (empty($catalog) || !is_array($catalog)) {
            $catalog = \WebCareProScanner\Firewall\ThreatIntelService::get_seed_cves();
        }
        if (empty($catalog)) {
            return;
        }

        $seen = [];
        foreach ($cves as $existing) {
            if (!empty($existing['cve_id'])) {
                $seen[strtoupper((string) $existing['cve_id'])] = true;
            }
        }

        $norm_slug = strtolower($slug);
        if (class_exists('\\WebCareProScanner\\Firewall\\CVEIntelligenceService')) {
            $norm_slug = strtolower(\WebCareProScanner\Firewall\CVEIntelligenceService::resolve_canonical_slug($norm_slug));
        }

        foreach ($catalog as $entry) {
            if (!is_array($entry)) {
                continue;
            }
            $cve_id = strtoupper(trim((string) ($entry['cve_id'] ?? ($entry['id'] ?? ''))));
            $target = strtolower(trim((string) ($entry['target'] ?? '')));
            if ($cve_id === '' || $target === '' || isset($seen[$cve_id])) {
                continue;
            }

            if ($target !== $norm_slug && $target !== strtolower($slug)) {
                continue;
            }

            $fixed_in = trim((string) ($entry['fixed_in'] ?? ''));
            if ($fixed_in !== '' && $fixed_in !== '0.0.0' && version_compare($version, $fixed_in, '<')) {
                $seen[$cve_id] = true;
                $cves[] = [
                    'cve_id'      => $cve_id,
                    'title'       => (string) ($entry['title'] ?? $cve_id),
                    'severity'    => strtolower((string) ($entry['severity'] ?? 'high')),
                    'cvss'        => (float) ($entry['cvss'] ?? 7.5),
                    'fixed_in'    => $fixed_in,
                    'reference'   => "https://nvd.nist.gov/vuln/detail/{$cve_id}",
                    'cve_details' => (string) ($entry['description'] ?? ''),
                ];
            }
        }
    }

    /**
     * Determine if a version is within an affected semver range.
     *
     * @param string $version
     * @param string $range  e.g. "< 6.5.5", "<= 2.1.0", "< 6.0"
     * @return bool
     */
    public static function is_version_affected($version, $range) {
        if (empty($version) || empty($range)) {
            return false;
        }

        // Clean version strings (e.g. 'v6.4.2' -> '6.4.2', '6.4-beta' -> '6.4')
        $clean_version = ltrim(preg_replace('/[^0-9.]/', '', $version), '.');
        if (empty($clean_version)) {
            return false;
        }

        $parts = explode(' ', trim($range));
        if (count($parts) === 2) {
            $operator = $parts[0];
            $target_ver = $parts[1];
            return version_compare($clean_version, $target_ver, $operator);
        }

        return false;
    }

    /**
     * Curated, high-impact database of known WordPress Core CVE advisories.
     */
    public static function get_known_core_vulnerabilities() {
        return [
            [
                'cve_id'            => 'CVE-2024-4439',
                'title'             => 'WordPress Core - Stored Cross-Site Scripting via Avatar & Comments',
                'severity'          => 'high',
                'cvss'              => 7.2,
                'affected_versions' => '< 6.5.5',
                'fixed_in'          => '6.5.5',
                'description'       => 'Stored XSS vulnerability in WordPress Core via wp-includes avatar handling allowing unauthenticated or low-privilege script execution.'
            ],
            [
                'cve_id'            => 'CVE-2024-4440',
                'title'             => 'WordPress Core - Path Traversal via Template Loader',
                'severity'          => 'high',
                'cvss'              => 7.5,
                'affected_versions' => '< 6.5.5',
                'fixed_in'          => '6.5.5',
                'description'       => 'Path traversal in template resolution allowing unauthorized inclusion and execution of local files.'
            ],
            [
                'cve_id'            => 'CVE-2023-39999',
                'title'             => 'WordPress Core - User Enumeration & Directory Traversal in WP_Query',
                'severity'          => 'medium',
                'cvss'              => 6.5,
                'affected_versions' => '< 6.3.2',
                'fixed_in'          => '6.3.2',
                'description'       => 'Improper input validation in WP_Query parameter parsing enabling unauthenticated user information disclosure.'
            ],
            [
                'cve_id'            => 'CVE-2023-2745',
                'title'             => 'WordPress Core - Directory Traversal via wp_lang Parameter',
                'severity'          => 'high',
                'cvss'              => 7.5,
                'affected_versions' => '< 6.2.1',
                'fixed_in'          => '6.2.1',
                'description'       => 'Directory traversal vulnerability via translation loading mechanism on localized installations.'
            ],
            [
                'cve_id'            => 'CVE-2022-43497',
                'title'             => 'WordPress Core - Object Injection Vulnerability',
                'severity'          => 'critical',
                'cvss'              => 9.8,
                'affected_versions' => '< 6.0.3',
                'fixed_in'          => '6.0.3',
                'description'       => 'Critical PHP object injection vulnerability in core serialized data processing allowing remote code execution.'
            ],
            [
                'cve_id'            => 'CVE-2022-3590',
                'title'             => 'WordPress Core - Unauthenticated Blind SSRF via Pingback',
                'severity'          => 'high',
                'cvss'              => 7.5,
                'affected_versions' => '< 6.1.1',
                'fixed_in'          => '6.1.1',
                'description'       => 'Server-Side Request Forgery vulnerability in XML-RPC pingback mechanism targeting internal network assets.'
            ],
            [
                'cve_id'            => 'CVE-2022-21661',
                'title'             => 'WordPress Core - SQL Injection via WP_Query Tax Query',
                'severity'          => 'high',
                'cvss'              => 8.0,
                'affected_versions' => '< 5.8.3',
                'fixed_in'          => '5.8.3',
                'description'       => 'High severity SQL injection flaw in taxonomy query sanitation affecting plugins utilizing custom query structures.'
            ],
            [
                'cve_id'            => 'CVE-2020-28037',
                'title'             => 'WordPress Core - Verification Bypass in is_blog_installed()',
                'severity'          => 'high',
                'cvss'              => 7.5,
                'affected_versions' => '< 5.5.2',
                'fixed_in'          => '5.5.2',
                'description'       => 'State checking logic flaw permitting partial setup execution and information leakage on misconfigured environments.'
            ]
        ];
    }

    /**
     * Curated, high-impact database of known popular WordPress Plugin CVE advisories.
     */
    public static function get_known_plugin_vulnerabilities() {
        return [
            'elementor' => [
                [
                    'cve_id'            => 'CVE-2023-48777',
                    'title'             => 'Elementor Website Builder - Remote Code Execution via File Upload',
                    'severity'          => 'critical',
                    'cvss'              => 9.8,
                    'affected_versions' => '< 3.18.2',
                    'fixed_in'          => '3.18.2',
                    'description'       => 'Arbitrary file upload flaw in template asset handler allowing unauthenticated attackers to execute arbitrary PHP code.'
                ],
                [
                    'cve_id'            => 'CVE-2022-1329',
                    'title'             => 'Elementor - Broken Access Control to Remote Code Execution',
                    'severity'          => 'critical',
                    'cvss'              => 9.9,
                    'affected_versions' => '< 3.6.3',
                    'fixed_in'          => '3.6.3',
                    'description'       => 'Missing permission validation on AJAX handlers allowing subscriber-level accounts to upload rogue plugin modules.'
                ]
            ],
            'woocommerce-payments' => [
                [
                    'cve_id'            => 'CVE-2023-28121',
                    'title'             => 'WooCommerce Payments - Unauthenticated Privilege Escalation',
                    'severity'          => 'critical',
                    'cvss'              => 9.8,
                    'affected_versions' => '< 5.6.2',
                    'fixed_in'          => '5.6.2',
                    'description'       => 'Authentication bypass in payment request header parsing enabling attackers to impersonate shop administrators.'
                ]
            ],
            'woocommerce' => [
                [
                    'cve_id'            => 'CVE-2021-32640',
                    'title'             => 'WooCommerce - SQL Injection in Order Queries',
                    'severity'          => 'critical',
                    'cvss'              => 9.8,
                    'affected_versions' => '< 5.5.1',
                    'fixed_in'          => '5.5.1',
                    'description'       => 'Unauthenticated SQL injection in internal WooCommerce data store lookup functions.'
                ]
            ],
            'contact-form-7' => [
                [
                    'cve_id'            => 'CVE-2020-35489',
                    'title'             => 'Contact Form 7 - Unrestricted File Upload Remote Code Execution',
                    'severity'          => 'critical',
                    'cvss'              => 9.8,
                    'affected_versions' => '< 5.3.2',
                    'fixed_in'          => '5.3.2',
                    'description'       => 'Double extension and special character sanitization failure in form upload handling allowing PHP upload execution.'
                ]
            ],
            'wpforms-lite' => [
                [
                    'cve_id'            => 'CVE-2022-2615',
                    'title'             => 'WPForms - Stored Cross-Site Scripting via Form Fields',
                    'severity'          => 'medium',
                    'cvss'              => 6.4,
                    'affected_versions' => '< 1.7.5.5',
                    'fixed_in'          => '1.7.5.5',
                    'description'       => 'Insufficient output escaping on submitted form values permitting stored cross-site scripting in administration dashboard.'
                ]
            ],
            'all-in-one-seo-pack' => [
                [
                    'cve_id'            => 'CVE-2021-4367',
                    'title'             => 'All in One SEO - Authenticated SQL Injection & Privilege Escalation',
                    'severity'          => 'critical',
                    'cvss'              => 9.9,
                    'affected_versions' => '< 4.1.5.3',
                    'fixed_in'          => '4.1.5.3',
                    'description'       => 'REST API route parameter validation flaw allowing low-privilege users to execute arbitrary SQL commands.'
                ]
            ],
            'wordfence' => [
                [
                    'cve_id'            => 'CVE-2023-38035',
                    'title'             => 'Wordfence Security - 2FA Bypass Vulnerability',
                    'severity'          => 'high',
                    'cvss'              => 7.5,
                    'affected_versions' => '< 7.10.3',
                    'fixed_in'          => '7.10.3',
                    'description'       => 'Timing attack flaw and token verification race condition in Wordfence two-factor authentication endpoint.'
                ]
            ],
            'updraftplus' => [
                [
                    'cve_id'            => 'CVE-2022-0633',
                    'title'             => 'UpdraftPlus - Unauthenticated Sensitive Backup Download',
                    'severity'          => 'high',
                    'cvss'              => 8.5,
                    'affected_versions' => '< 1.22.3',
                    'fixed_in'          => '1.22.3',
                    'description'       => 'Heartbeat check failure enabling logged-in subscriber accounts to request and download full site and database backups.'
                ]
            ],
            'litespeed-cache' => [
                [
                    'cve_id'            => 'CVE-2024-28000',
                    'title'             => 'LiteSpeed Cache - Unauthenticated Privilege Escalation to Administrator',
                    'severity'          => 'critical',
                    'cvss'              => 9.8,
                    'affected_versions' => '< 6.4',
                    'fixed_in'          => '6.4',
                    'description'       => 'Weak cryptographic security hash generation in REST API role simulation allowing unauthenticated administrative takeover.'
                ],
                [
                    'cve_id'            => 'CVE-2024-44000',
                    'title'             => 'LiteSpeed Cache - Unauthenticated Account Takeover via Debug Log Leak',
                    'severity'          => 'high',
                    'cvss'              => 7.5,
                    'affected_versions' => '< 6.5.0.1',
                    'fixed_in'          => '6.5.0.1',
                    'description'       => 'Sensitive session cookie leakage into public debug logs leading to unauthorized account takeover.'
                ]
            ],
            'wp-file-manager' => [
                [
                    'cve_id'            => 'CVE-2020-25213',
                    'title'             => 'WP File Manager - Unauthenticated Remote Code Execution',
                    'severity'          => 'critical',
                    'cvss'              => 9.8,
                    'affected_versions' => '< 6.9',
                    'fixed_in'          => '6.9',
                    'description'       => 'Bundled elFinder connector accessible without authentication allowing arbitrary PHP file upload and execution.'
                ]
            ],
            'duplicator' => [
                [
                    'cve_id'            => 'CVE-2020-11738',
                    'title'             => 'Duplicator - Unauthenticated Arbitrary File Download',
                    'severity'          => 'high',
                    'cvss'              => 7.5,
                    'affected_versions' => '< 1.3.28',
                    'fixed_in'          => '1.3.28',
                    'description'       => 'Path traversal in duplicator_download AJAX hook allowing unauthenticated download of wp-config.php.'
                ]
            ]
        ];
    }

    /**
     * Curated database of known WordPress Theme CVE advisories.
     */
    public static function get_known_theme_vulnerabilities() {
        return [
            'astra' => [
                [
                    'cve_id'            => 'CVE-2023-38515',
                    'title'             => 'Astra Theme - Reflected Cross-Site Scripting',
                    'severity'          => 'medium',
                    'cvss'              => 6.1,
                    'affected_versions' => '< 4.1.8',
                    'fixed_in'          => '4.1.8',
                    'description'       => 'Reflected XSS in customizer preview styling handlers allowing script injection.'
                ]
            ],
            'oceanwp' => [
                [
                    'cve_id'            => 'CVE-2022-4463',
                    'title'             => 'OceanWP - Authenticated Cross-Site Scripting',
                    'severity'          => 'medium',
                    'cvss'              => 5.4,
                    'affected_versions' => '< 3.4.0',
                    'fixed_in'          => '3.4.0',
                    'description'       => 'Improper sanitization of user-supplied custom typography and layout settings.'
                ]
            ],
            'enfold' => [
                [
                    'cve_id'            => 'CVE-2022-29450',
                    'title'             => 'Enfold Theme - Unauthenticated Stored XSS',
                    'severity'          => 'high',
                    'cvss'              => 7.2,
                    'affected_versions' => '< 5.0',
                    'fixed_in'          => '5.0',
                    'description'       => 'Stored XSS vulnerability via contact form and comment builder handlers.'
                ]
            ],
            'avada' => [
                [
                    'cve_id'            => 'CVE-2021-24430',
                    'title'             => 'Avada Theme - Authenticated Arbitrary File Deletion',
                    'severity'          => 'high',
                    'cvss'              => 7.7,
                    'affected_versions' => '< 7.4.2',
                    'fixed_in'          => '7.4.2',
                    'description'       => 'Path traversal flaw in reset options handler allowing arbitrary file deletion on the web server.'
                ]
            ],
            'divi' => [
                [
                    'cve_id'            => 'CVE-2020-20988',
                    'title'             => 'Divi Theme - Authenticated Remote Code Execution',
                    'severity'          => 'critical',
                    'cvss'              => 9.1,
                    'affected_versions' => '< 4.5.3',
                    'fixed_in'          => '4.5.3',
                    'description'       => 'Divi Builder custom code module deserialization flaw enabling authenticated code execution.'
                ]
            ]
        ];
    }

    /**
     * Resolve the highest severity across a list of CVE advisories using CVSS score
     * first, then advisory text severity, defaulting to 'high'.
     *
     * @param array<int, mixed> $cves Advisory records from the available local sources.
     */
    private static function resolve_cve_severity(array $cves): string {
        $max_cvss = 0.0;
        $has_cvss = false;
        $severity_rank = ['low' => 1, 'medium' => 2, 'high' => 3, 'critical' => 4];
        $highest_text_rank = 0;
        $highest_text = '';

        foreach ($cves as $cve) {
            if (!is_array($cve)) {
                continue;
            }
            if (isset($cve['cvss']) && is_numeric($cve['cvss'])) {
                $score = (float) $cve['cvss'];
                if ($score > 0.0) {
                    $has_cvss = true;
                    if ($score > $max_cvss) {
                        $max_cvss = $score;
                    }
                }
            }
            if (isset($cve['severity']) && is_string($cve['severity'])) {
                $sev = strtolower(trim($cve['severity']));
                if (isset($severity_rank[$sev]) && $severity_rank[$sev] > $highest_text_rank) {
                    $highest_text_rank = $severity_rank[$sev];
                    $highest_text = $sev;
                }
            }
        }

        if ($has_cvss) {
            if ($max_cvss >= 9.0) {
                return 'critical';
            }
            if ($max_cvss >= 7.0) {
                return 'high';
            }
            if ($max_cvss >= 4.0) {
                return 'medium';
            }
            return 'low';
        }

        return $highest_text !== '' ? $highest_text : 'high';
    }
}
