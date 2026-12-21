<?php
declare(strict_types=1);

namespace WebCareProScanner\Admin;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Single-source navigation metadata registry for WebCare Pro Security & Firewall.
 *
 * Provides schema validation, duplicate slug rejection, allowlisted bundle mapping,
 * per-request in-memory caching, fail-safe fallbacks, and canonical URL generation.
 *
 * Strictly scoped to navigation metadata: authorization and capabilities (e.g. manage_options)
 * remain independently enforced by AdminMenu, REST controllers, and admin routes.
 */
final class RouteRegistry {
    /**
     * Explicit allowlist of permissible JS bundle identifiers.
     * Prevents arbitrary script execution or traversal via JSON modification.
     */
    private const ALLOWED_BUNDLES = [
        'index',
        'firewall',
        'waf-logs',
        'scan',
        'auth',
        'vault',
        'settings',
        'wizard',
        'fim',
        'activity-logs',
        'cron-manager',
        'notifications',
        'custom-rules',
    ];

    /**
     * In-memory cached schema data to prevent repeated JSON parses per request.
     *
     * @var array<string, mixed>|null
     */
    private static ?array $cached_schema = null;

    /**
     * In-memory index of pillars by pillar ID.
     *
     * @var array<string, array<string, mixed>>|null
     */
    private static ?array $pillar_index = null;

    /**
     * Load, validate, and return the navigation registry schema.
     *
     * @return array<string, mixed>
     */
    public static function get_schema(): array {
        if (self::$cached_schema !== null) {
            return self::$cached_schema;
        }

        $json_file = __DIR__ . '/routes.json';
        if (!file_exists($json_file)) {
            // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
            error_log('WebCare Pro RouteRegistry: routes.json file not found at ' . $json_file);
            return self::$cached_schema = self::get_fallback_schema();
        }

        $raw_content = @file_get_contents($json_file);
        if ($raw_content === false || !json_validate($raw_content)) {
            // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
            error_log('WebCare Pro RouteRegistry: routes.json is empty or contains invalid JSON.');
            return self::$cached_schema = self::get_fallback_schema();
        }

        $decoded = json_decode($raw_content, true);
        if (!is_array($decoded) || empty($decoded['pillars']) || !is_array($decoded['pillars'])) {
            // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
            error_log('WebCare Pro RouteRegistry: routes.json missing required "pillars" array.');
            return self::$cached_schema = self::get_fallback_schema();
        }

        $validated_pillars = [];
        $pillar_index = [];
        $seen_pillars = [];

        foreach ($decoded['pillars'] as $pillar) {
            if (!is_array($pillar) || empty($pillar['id']) || !is_string($pillar['id'])) {
                continue;
            }

            $pillar_id = sanitize_key($pillar['id']);
            if (isset($seen_pillars[$pillar_id])) {
                // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
                error_log("WebCare Pro RouteRegistry: Duplicate pillar ID rejected: {$pillar_id}");
                continue;
            }
            $seen_pillars[$pillar_id] = true;

            $bundle = isset($pillar['bundle']) && is_string($pillar['bundle']) ? $pillar['bundle'] : 'index';
            if (!in_array($bundle, self::ALLOWED_BUNDLES, true)) {
                // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
                error_log("WebCare Pro RouteRegistry: Disallowed bundle '{$bundle}' for pillar '{$pillar_id}'. Defaulting to 'index'.");
                $bundle = 'index';
            }

            $validated_tabs = [];
            $seen_tabs = [];
            if (!empty($pillar['tabs']) && is_array($pillar['tabs'])) {
                foreach ($pillar['tabs'] as $tab) {
                    if (!is_array($tab) || empty($tab['id']) || !is_string($tab['id'])) {
                        continue;
                    }
                    $tab_id = sanitize_key($tab['id']);
                    if (isset($seen_tabs[$tab_id])) {
                        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
                        error_log("WebCare Pro RouteRegistry: Duplicate tab ID '{$tab_id}' in pillar '{$pillar_id}' rejected.");
                        continue;
                    }
                    $seen_tabs[$tab_id] = true;

                    $validated_sections = [];
                    $seen_sections = [];
                    if (!empty($tab['sections']) && is_array($tab['sections'])) {
                        foreach ($tab['sections'] as $sec) {
                            if (!is_array($sec) || empty($sec['id']) || !is_string($sec['id'])) {
                                continue;
                            }
                            $sec_id = sanitize_key($sec['id']);
                            if (isset($seen_sections[$sec_id])) {
                                continue;
                            }
                            $seen_sections[$sec_id] = true;
                            $validated_sections[] = [
                                'id'    => $sec_id,
                                'label' => sanitize_text_field($sec['label'] ?? $sec_id),
                                'view'  => sanitize_key($sec['view'] ?? ''),
                                'mode'  => ($sec['mode'] ?? 'all') === 'developer' ? 'developer' : 'all',
                            ];
                        }
                    }

                    $validated_tabs[] = [
                        'id'              => $tab_id,
                        'label'           => sanitize_text_field($tab['label'] ?? $tab_id),
                        'mode'            => ($tab['mode'] ?? 'all') === 'developer' ? 'developer' : 'all',
                        'group'           => sanitize_text_field($tab['group'] ?? ''),
                        'description'     => sanitize_text_field($tab['description'] ?? ''),
                        'default_section' => isset($seen_sections[$tab['default_section'] ?? ''])
                            ? $tab['default_section'] : ($validated_sections[0]['id'] ?? ''),
                        'sections'        => $validated_sections,
                    ];
                }
            }

            $default_tab = sanitize_key($pillar['default_tab'] ?? '');
            if (!empty($validated_tabs) && !isset($seen_tabs[$default_tab])) {
                $default_tab = $validated_tabs[0]['id'];
            }

            $aliases = [];
            foreach ((array) ($pillar['aliases'] ?? []) as $alias => $tab_id) {
                if (is_string($alias) && is_string($tab_id) && isset($seen_tabs[$tab_id]) && !isset($seen_tabs[$alias])) {
                    $aliases[sanitize_key($alias)] = $tab_id;
                }
            }
            $clean_pillar = [
                'aliases'     => $aliases,
                'id'          => $pillar_id,
                'title'       => sanitize_text_field($pillar['title'] ?? $pillar_id),
                'menu_title'  => sanitize_text_field($pillar['menu_title'] ?? $pillar_id),
                'page_title'  => sanitize_text_field($pillar['page_title'] ?? $pillar_id),
                'description' => sanitize_text_field($pillar['description'] ?? ''),
                'bundle'      => $bundle,
                'icon'        => sanitize_key($pillar['icon'] ?? 'shield'),
                'default_tab' => $default_tab,
                'mode'        => ($pillar['mode'] ?? 'all') === 'developer' ? 'developer' : 'all',
                'hidden'      => !empty($pillar['hidden']),
                'tabs'        => $validated_tabs,
            ];

            $validated_pillars[] = $clean_pillar;
            $pillar_index[$pillar_id] = $clean_pillar;
        }

        self::$pillar_index = $pillar_index;
        return self::$cached_schema = [
            'version' => sanitize_text_field($decoded['version'] ?? (defined('WEBCAREPROSCAN_VERSION') ? WEBCAREPROSCAN_VERSION : '0.0.1')),
            'pillars' => $validated_pillars,
        ];
    }

    /**
     * Get all registered pillars.
     *
     * @return array<int, array<string, mixed>>
     */
    public static function get_pillars(): array {
        $schema = self::get_schema();
        return $schema['pillars'] ?? [];
    }

    /**
     * Find a pillar by slug/ID.
     *
     * @param string $pillar_id
     * @return array<string, mixed>|null
     */
    public static function get_pillar(string $pillar_id): ?array {
        if (self::$pillar_index === null) {
            self::get_schema();
        }
        return self::$pillar_index[$pillar_id] ?? null;
    }

    /**
     * Validate whether a given pillar, tab, and optional section exist.
     *
     * @param string $pillar_id
     * @param string $tab_id
     * @param string $section_id
     * @return bool
     */
    public static function is_valid_route(string $pillar_id, string $tab_id = '', string $section_id = ''): bool {
        // Strict Schema Rule: Cannot specify a section without a valid tab
        if ($section_id !== '' && $tab_id === '') {
            return false;
        }

        $pillar = self::get_pillar($pillar_id);
        if ($pillar === null) {
            return false;
        }

        if ($tab_id === '') {
            return true;
        }

        $matched_tab = null;
        foreach ($pillar['tabs'] as $tab) {
            if ($tab['id'] === $tab_id) {
                $matched_tab = $tab;
                break;
            }
        }

        if ($matched_tab === null) {
            return false;
        }

        if ($section_id === '') {
            return true;
        }

        foreach ($matched_tab['sections'] as $sec) {
            if ($sec['id'] === $section_id) {
                return true;
            }
        }

        return false;
    }

    /**
     * Resolve the active bundle name for a given page and tab request.
     *
     * @param string $pillar_id
     * @param string $tab_id
     * @return string Allowlisted bundle identifier (e.g. 'firewall', 'scan', 'index')
     */
    public static function resolve_bundle(string $pillar_id, string $tab_id = ''): string {
        if ($pillar_id === 'webcare-pro-wizard') {
            $pillar_id = 'webcare-pro-setup';
        }

        $pillar = self::get_pillar($pillar_id);
        if ($pillar !== null && !empty($pillar['bundle']) && in_array($pillar['bundle'], self::ALLOWED_BUNDLES, true)) {
            return $pillar['bundle'];
        }

        return 'index';
    }

    /**
     * Generate a canonical admin URL using admin_url() and add_query_arg().
     *
     * @param string $pillar_id Pillar slug (e.g. 'webcare-pro-firewall')
     * @param string $tab_id Optional tab slug (e.g. 'cloudflare')
     * @param string $section_id Optional section slug (e.g. 'server-rules')
     * @param array<string, mixed> $extra_args Any extra query parameters (e.g. ['rescue' => 1])
     * @return string Safe canonical admin URL
     */
    public static function url(string $pillar_id, string $tab_id = '', string $section_id = '', array $extra_args = []): string {
        $pillar = self::get_pillar($pillar_id) ?? self::get_pillar('webcare-pro-security');
        $page = $pillar['id'] ?? 'webcare-pro-security';
        $query = ['page' => $page];
        $tab_id = $pillar['aliases'][$tab_id] ?? $tab_id;
        if ($page === 'webcare-pro-firewall' && $tab_id === 'server' && in_array($section_id, ['attack-test', 'threat-feeds'], true)) {
            $tab_id = $section_id === 'attack-test' ? 'drill' : 'intel';
            $section_id = '';
        }
        $tabs = array_column($pillar['tabs'] ?? [], null, 'id');
        if (!isset($tabs[$tab_id])) {
            if ($tab_id !== '') {
                $section_id = '';
            }
            $tab_id = $pillar['default_tab'] ?? '';
        }
        if ($tab_id !== '') {
            $query['tab'] = $tab_id;
            $tab = $tabs[$tab_id] ?? [];
            $child = $tab['default_section'] ?? '';
            foreach ($tab['sections'] ?? [] as $section) {
                if ($section_id !== '' && ($section_id === $section['id'] || $section_id === ($section['view'] ?? ''))) {
                    $child = $section['id'];
                    break;
                }
            }
            if ($child !== '') {
                $query['subtab'] = $child;
            }
        }

        $id_key = match (true) {
            $page === 'webcare-pro-logs' && $tab_id === 'scans' => 'scanresults',
            $page === 'webcare-pro-scanner' && in_array($tab_id, ['malware', 'targeted'], true) => 'scan_id',
            default => '',
        };
        $id = $extra_args[$id_key] ?? null;
        if ($id_key !== '' && (is_int($id) || is_string($id)) && preg_match('/^[1-9][0-9]{0,15}$/D', (string) $id) && (int) $id <= 9007199254740991) {
            $query[$id_key] = (string) $id;
            $finding = $extra_args['finding'] ?? null;
            if ($id_key === 'scan_id' && $tab_id === 'malware' && ($query['subtab'] ?? '') === 'issues'
                && (is_int($finding) || is_string($finding)) && preg_match('/^[1-9][0-9]{0,15}$/D', (string) $finding)
                && (int) $finding <= 9007199254740991) {
                $query['finding'] = (string) $finding;
            }
        }
        $flags = $page === 'webcare-pro-login' && $tab_id === '2fa' ? ['setup', 'forced'] : ($page === 'webcare-pro-security' ? ['rescue'] : []);
        foreach ($flags as $flag) {
            if (in_array($extra_args[$flag] ?? null, [1, '1'], true)) {
                $query[$flag] = '1';
            }
        }
        if ($page === 'webcare-pro-setup' && (isset($extra_args['mode']) || isset($extra_args['step']))) {
            $limits = \WebCareProScanner\System\WizardProgress::LIMITS;
            $mode = $extra_args['mode'] ?? '';
            $query['mode'] = is_string($mode) && isset($limits[$mode]) ? $mode : 'calm';
            $step = $extra_args['step'] ?? null;
            $query['step'] = (is_int($step) || is_string($step)) && preg_match('/^[1-9][0-9]?$/D', (string) $step)
                && (int) $step <= $limits[$query['mode']] ? (string) $step : '1';
        }
        return add_query_arg($query, admin_url('admin.php'));
    }

    /**
     * Fallback minimal schema in case routes.json cannot be read or is corrupted.
     * Guarantees wp-admin never crashes (WSOD prevention).
     *
     * @return array<string, mixed>
     */
    private static function get_fallback_schema(): array {
        return [
            'version' => defined('WEBCAREPROSCAN_VERSION') ? WEBCAREPROSCAN_VERSION : '0.0.1',
            'pillars' => [
                [
                    'id'          => 'webcare-pro-security',
                    'title'       => 'Overview',
                    'menu_title'  => 'Overview',
                    'page_title'  => 'WebCare Pro Security — Overview',
                    'description' => 'Site protection status, recent blocks, and quick actions.',
                    'bundle'      => 'index',
                    'icon'        => 'shield',
                    'default_tab' => '',
                    'mode'        => 'all',
                    'hidden'      => false,
                    'tabs'        => [],
                ],
                [
                    'id'          => 'webcare-pro-firewall',
                    'title'       => 'Firewall',
                    'menu_title'  => 'Firewall',
                    'page_title'  => 'Firewall & Traffic Defense',
                    'description' => 'Block attacks, manage rules, bots, AI crawlers, and Cloudflare.',
                    'bundle'      => 'firewall',
                    'icon'        => 'firewall',
                    'default_tab' => 'protection',
                    'mode'        => 'all',
                    'hidden'      => false,
                    'tabs'        => [],
                ],
                [
                    'id'          => 'webcare-pro-settings',
                    'title'       => 'Settings',
                    'menu_title'  => 'Settings',
                    'page_title'  => 'Settings & Security Governance',
                    'description' => 'Health check, alerts, schedules, hardening, AI, and support.',
                    'bundle'      => 'settings',
                    'icon'        => 'settings',
                    'default_tab' => 'health',
                    'mode'        => 'all',
                    'hidden'      => false,
                    'tabs'        => [],
                ],
            ],
        ];
    }

    /**
     * Clear cached schema (for tests).
     */
    public static function reset_cache(): void {
        self::$cached_schema = null;
        self::$pillar_index = null;
    }
}
