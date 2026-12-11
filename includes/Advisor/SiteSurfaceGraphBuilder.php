<?php
declare(strict_types=1);

namespace WebCareProScanner\Advisor;

use WebCareProScanner\Core\PrivacyGate;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * SiteSurfaceGraphBuilder
 *
 * Runtime + Static WordPress Function & Attack-Surface Graph Builder.
 * Runs ONLY on plugin/theme lifecycle hooks or explicit admin/WP-CLI requests — NEVER on public frontend traffic.
 *
 * Introspects live WordPress registries:
 *   - REST API routes (`rest_get_server()->get_routes()`) & public `__return_true` mutation exposure
 *   - `wp_ajax_*` and `wp_ajax_nopriv_*` handlers (`$wp_filter`) with Reflection backing file/callable attribution
 *   - WordPress 7.0 Abilities (`wp_get_abilities()`) when available
 *   - Registered shortcodes (`$shortcode_tags`), custom post types, scheduled cron hooks, and MU-plugins/drop-ins
 *
 * Persists compiled graph to the isolated WAF vault (`<storage_root>/state/site-surface-graph.json`, 0600 perms)
 * with zero wp_options/$wpdb bloat.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final readonly class SiteSurfaceGraphBuilder {

    private const string GRAPH_FILENAME = 'site-surface-graph.json';
    private const int    MAX_ENTRIES    = 250;

    /**
     * Build the full runtime + static site attack-surface graph and persist it to the vault.
     *
     * @param bool $persist Whether to write the compiled graph to the vault cache file.
     * @return array<string, mixed>
     */
    public static function build(bool $persist = true): array {
        $profile      = SiteCapabilityProfiler::profile();
        $rest_routes  = self::introspect_rest_routes();
        $ajax_actions = self::introspect_ajax_actions();
        $abilities    = self::introspect_wp_abilities();
        $shortcodes   = self::introspect_shortcodes();
        $cpts         = self::introspect_custom_post_types();
        $crons        = self::introspect_cron_hooks();
        $dropins      = self::introspect_mu_and_dropins();

        $public_rest_mutations = array_values(array_filter(
            $rest_routes,
            static fn(array $r): bool => !empty($r['is_public']) && !empty($r['has_mutation_method'])
        ));
        $nopriv_ajax = array_values(array_filter(
            $ajax_actions,
            static fn(array $a): bool => !empty($a['is_nopriv'])
        ));

        $graph = [
            'generated_at'  => gmdate('Y-m-d H:i:s'),
            'archetypes'    => $profile['archetypes'] ?? [],
            'summary'       => [
                'rest_routes_total'           => count($rest_routes),
                'public_rest_mutations_count' => count($public_rest_mutations),
                'ajax_actions_total'          => count($ajax_actions),
                'ajax_nopriv_count'           => count($nopriv_ajax),
                'wp_abilities_count'          => count($abilities),
                'shortcodes_count'            => count($shortcodes),
                'custom_post_types_count'     => count($cpts),
                'cron_hooks_count'            => count($crons),
                'mu_plugins_count'            => count($dropins['mu_plugins']),
                'dropins_count'               => count($dropins['dropins']),
            ],
            'rest_routes'   => array_slice($rest_routes, 0, self::MAX_ENTRIES),
            'ajax_actions'  => array_slice($ajax_actions, 0, self::MAX_ENTRIES),
            'wp_abilities'  => array_slice($abilities, 0, self::MAX_ENTRIES),
            'shortcodes'    => array_slice($shortcodes, 0, self::MAX_ENTRIES),
            'post_types'    => array_slice($cpts, 0, self::MAX_ENTRIES),
            'cron_hooks'    => array_slice($crons, 0, self::MAX_ENTRIES),
            'mu_and_dropins' => $dropins,
        ];

        $graph['recommendations'] = self::synthesize_recommendations($graph, $profile);

        if ($persist) {
            self::save_cached_graph($graph);
        }

        return $graph;
    }

    /**
     * Load the last compiled surface graph from vault cache (O(1) file read, zero runtime introspection).
     *
     * @return array<string, mixed>|null
     */
    public static function load_cached(): ?array {
        $path = self::get_graph_file_path();
        if ($path === '' || !is_readable($path)) {
            return null;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
        $raw = @file_get_contents($path);
        if (!is_string($raw) || $raw === '' || !json_validate($raw)) {
            return null;
        }

        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : null;
    }

    /**
     * Synthesize prioritized, plain-English firewall recommendations tied to exact detected surfaces.
     *
     * @param array<string, mixed> $graph
     * @param array<string, mixed> $profile
     * @return list<array<string, mixed>>
     */
    public static function synthesize_recommendations(array $graph, array $profile): array {
        $recs    = [];
        $caps    = $profile['capabilities'] ?? [];
        $summary = $graph['summary'] ?? [];

        if (!empty($caps['commerce']['detected'])) {
            $recs[] = [
                'id'           => 'rec_commerce_velocity',
                'priority'     => 'high',
                'mode'         => 'shadow_48h',
                'title'        => __('Enable Commerce Velocity Shield & Zero-Ban Shopper PoW', 'webcare-pro-security'),
                'reason'       => __('E-commerce checkout/cart ecosystem detected — protects against carding and coupon abuse without hard-banning real shoppers or CGNAT IPs.', 'webcare-pro-security'),
                'setting_keys' => ['waf_ecommerce_safe_mode'],
            ];
        }

        if (!empty($caps['builder']['detected'])) {
            $recs[] = [
                'id'           => 'rec_builder_safe_pass',
                'priority'     => 'high',
                'mode'         => 'enforce',
                'title'        => __('Scope Page-Builder Save Payloads on admin-ajax.php & REST', 'webcare-pro-security'),
                'reason'       => __('Visual page builder detected — prevents false positives on large authenticated JSON/HTML layout saves while keeping guest traffic fully inspected.', 'webcare-pro-security'),
                'setting_keys' => ['waf_allow_page_builders'],
            ];
        }

        if ((int) ($summary['public_rest_mutations_count'] ?? 0) > 0) {
            $recs[] = [
                'id'           => 'rec_public_rest_mutations',
                'priority'     => 'critical',
                'mode'         => 'shadow_48h',
                'title'        => __('Guard Public Unauthenticated REST Write Endpoints', 'webcare-pro-security'),
                'reason'       => sprintf(
                    /* translators: %d: number of public REST mutation endpoints */
                    __('Detected %d REST route(s) allowing POST/PUT/PATCH/DELETE with __return_true permission_callback. Monitor in 48h Shadow Mode and enforce Runtime Privilege Guard.', 'webcare-pro-security'),
                    (int) $summary['public_rest_mutations_count']
                ),
                'setting_keys' => ['waf_runtime_rasp_privilege_guard'],
            ];
        }

        if ((int) ($summary['ajax_nopriv_count'] ?? 0) > 0) {
            $recs[] = [
                'id'           => 'rec_ajax_nopriv_surface',
                'priority'     => 'high',
                'mode'         => 'shadow_48h',
                'title'        => __('Monitor Unauthenticated wp_ajax_nopriv_* Handlers', 'webcare-pro-security'),
                'reason'       => sprintf(
                    /* translators: %d: number of unauthenticated AJAX handlers */
                    __('Mapped %d public wp_ajax_nopriv_* handler(s). Keep Runtime Privilege Guard enabled to block zero-day Broken Access Control mutations.', 'webcare-pro-security'),
                    (int) $summary['ajax_nopriv_count']
                ),
                'setting_keys' => ['waf_runtime_rasp_privilege_guard'],
            ];
        }

        if ((int) ($summary['wp_abilities_count'] ?? 0) > 0 || !empty($caps['api_mcp_hub']['detected'])) {
            $recs[] = [
                'id'           => 'rec_wp_abilities_shield',
                'priority'     => 'high',
                'mode'         => 'enforce',
                'title'        => __('Harden WordPress 7.0 Abilities & Automation API Surface', 'webcare-pro-security'),
                'reason'       => __('WordPress 7.0 Abilities or automation hub detected — apply rate limits, Prompt Injection Guard, and Response DLP on API endpoints.', 'webcare-pro-security'),
                'setting_keys' => ['waf_block_ai_prompt_injection'],
            ];
        }

        if (!empty($caps['headless']['detected'])) {
            $recs[] = [
                'id'           => 'rec_headless_graphql',
                'priority'     => 'medium',
                'mode'         => 'shadow_48h',
                'title'        => __('Tune Headless / WPGraphQL Introspection & Depth Limits', 'webcare-pro-security'),
                'reason'       => __('Headless / WPGraphQL stack detected — protect GraphQL endpoints from batch/depth DoS while preserving legitimate frontend fetches.', 'webcare-pro-security'),
                'setting_keys' => [],
            ];
        }

        if (!empty($caps['forms']['detected'])) {
            $recs[] = [
                'id'           => 'rec_forms_armor',
                'priority'     => 'medium',
                'mode'         => 'enforce',
                'title'        => __('Enable Smart Form Armor & Shadow-Drop Spam Protection', 'webcare-pro-security'),
                'reason'       => __('Form plugin detected — stops automated spam campaigns without breaking legitimate visitor submissions.', 'webcare-pro-security'),
                'setting_keys' => ['waf_forms_safe_mode', 'form_spam_protection_enabled'],
            ];
        }

        return $recs;
    }

    /**
     * Resolve the isolated vault file path for the cached surface graph.
     */
    public static function get_graph_file_path(): string {
        $root = PrivacyGate::resolve_storage_root();
        if ($root === '') {
            return '';
        }
        return $root . '/state/' . self::GRAPH_FILENAME;
    }

    /**
     * Introspect registered WordPress REST API routes.
     *
     * @return list<array<string, mixed>>
     */
    private static function introspect_rest_routes(): array {
        if (!function_exists('rest_get_server')) {
            return [];
        }

        // Never trigger rest_api_init mid-upgrade while third-party plugin files are being replaced on disk.
        if (function_exists('doing_action') && doing_action('upgrader_process_complete')) {
            return [];
        }

        try {
            $server = rest_get_server();
            if (!is_object($server) || !method_exists($server, 'get_routes')) {
                return [];
            }

            $raw_routes = $server->get_routes();
        } catch (\Throwable $e) {
            return [];
        }

        if (!is_array($raw_routes)) {
            return [];
        }

        $results = [];
        foreach ($raw_routes as $route => $handlers) {
            if (!is_string($route) || !is_array($handlers)) {
                continue;
            }

            $methods             = [];
            $is_public           = false;
            $has_mutation_method = false;

            foreach ($handlers as $handler) {
                if (!is_array($handler)) {
                    continue;
                }
                $h_methods = [];
                if (isset($handler['methods']) && is_array($handler['methods'])) {
                    $h_methods = array_keys(array_filter($handler['methods']));
                } elseif (isset($handler['methods']) && is_string($handler['methods'])) {
                    $h_methods = array_map('trim', explode(',', $handler['methods']));
                }

                foreach ($h_methods as $m) {
                    $mu        = strtoupper((string) $m);
                    $methods[] = $mu;
                    if (in_array($mu, ['POST', 'PUT', 'PATCH', 'DELETE'], true)) {
                        $has_mutation_method = true;
                    }
                }

                $perm = $handler['permission_callback'] ?? null;
                if ($perm === '__return_true') {
                    $is_public = true;
                }
            }

            $results[] = [
                'route'               => $route,
                'methods'             => array_values(array_unique($methods)),
                'is_public'           => $is_public,
                'has_mutation_method' => $has_mutation_method,
            ];
        }

        return $results;
    }

    /**
     * Introspect all registered wp_ajax_* and wp_ajax_nopriv_* hooks from $wp_filter.
     *
     * @return list<array<string, mixed>>
     */
    private static function introspect_ajax_actions(): array {
        global $wp_filter;
        if (!is_array($wp_filter)) {
            return [];
        }

        $actions = [];
        foreach ($wp_filter as $hook_name => $hook_obj) {
            if (!is_string($hook_name)) {
                continue;
            }
            $is_nopriv = str_starts_with($hook_name, 'wp_ajax_nopriv_');
            $is_priv   = !$is_nopriv && str_starts_with($hook_name, 'wp_ajax_');
            if (!$is_nopriv && !$is_priv) {
                continue;
            }

            $action_name = $is_nopriv
                ? substr($hook_name, strlen('wp_ajax_nopriv_'))
                : substr($hook_name, strlen('wp_ajax_'));

            $callbacks = self::extract_hook_callbacks($hook_obj);
            $actions[] = [
                'action'    => $action_name,
                'hook'      => $hook_name,
                'is_nopriv' => $is_nopriv,
                'callbacks' => $callbacks,
            ];
        }

        return $actions;
    }

    /**
     * Introspect WordPress 7.0 Abilities API registrations when available.
     *
     * @return list<array<string, mixed>>
     */
    private static function introspect_wp_abilities(): array {
        if (!did_action('init') || !function_exists('wp_get_abilities')) {
            return [];
        }

        $raw = wp_get_abilities();
        if (!is_array($raw)) {
            return [];
        }

        $abilities = [];
        foreach ($raw as $id => $ability) {
            $ability_id = is_string($id) ? $id : '';
            $label      = '';
            $readonly   = null;

            if (is_object($ability)) {
                if (method_exists($ability, 'get_name')) {
                    $ability_id = (string) $ability->get_name();
                }
                if (method_exists($ability, 'get_label')) {
                    $label = (string) $ability->get_label();
                }
                if (method_exists($ability, 'get_meta')) {
                    $meta     = $ability->get_meta();
                    $readonly = is_array($meta) && isset($meta['annotations']['readonly'])
                        ? (bool) $meta['annotations']['readonly']
                        : null;
                }
            } elseif (is_array($ability)) {
                $ability_id = (string) ($ability['name'] ?? $ability_id);
                $label      = (string) ($ability['label'] ?? '');
                $readonly   = isset($ability['meta']['annotations']['readonly'])
                    ? (bool) $ability['meta']['annotations']['readonly']
                    : null;
            }

            if ($ability_id !== '') {
                $abilities[] = [
                    'id'       => $ability_id,
                    'label'    => $label,
                    'readonly' => $readonly,
                ];
            }
        }

        return $abilities;
    }

    /**
     * @return list<string>
     */
    private static function introspect_shortcodes(): array {
        global $shortcode_tags;
        if (!is_array($shortcode_tags)) {
            return [];
        }
        return array_values(array_map('strval', array_keys($shortcode_tags)));
    }

    /**
     * @return list<string>
     */
    private static function introspect_custom_post_types(): array {
        if (!function_exists('get_post_types')) {
            return [];
        }
        $types = get_post_types(['_builtin' => false], 'names');
        return is_array($types) ? array_values(array_map('strval', $types)) : [];
    }

    /**
     * @return list<string>
     */
    private static function introspect_cron_hooks(): array {
        if (!function_exists('_get_cron_array')) {
            return [];
        }
        $crons = _get_cron_array();
        if (!is_array($crons)) {
            return [];
        }
        $hooks = [];
        foreach ($crons as $events) {
            if (!is_array($events)) {
                continue;
            }
            foreach (array_keys($events) as $hook) {
                $hooks[(string) $hook] = true;
            }
        }
        return array_keys($hooks);
    }

    /**
     * @return array{mu_plugins: list<string>, dropins: list<string>}
     */
    private static function introspect_mu_and_dropins(): array {
        $mu_plugins = [];
        if (defined('WPMU_PLUGIN_DIR') && is_dir(WPMU_PLUGIN_DIR)) {
            $files = @glob(rtrim(WPMU_PLUGIN_DIR, '/\\') . '/*.php');
            if (is_array($files)) {
                foreach ($files as $f) {
                    $mu_plugins[] = basename($f);
                }
            }
        }

        $dropins     = [];
        $content_dir = defined('WP_CONTENT_DIR') ? rtrim(WP_CONTENT_DIR, '/\\') : '';
        if ($content_dir !== '') {
            $known_dropins = [
                'advanced-cache.php',
                'db.php',
                'object-cache.php',
                'maintenance.php',
                'fatal-error-handler.php',
                'sunrise.php',
            ];
            foreach ($known_dropins as $d) {
                if (file_exists($content_dir . '/' . $d)) {
                    $dropins[] = $d;
                }
            }
        }

        return [
            'mu_plugins' => $mu_plugins,
            'dropins'    => $dropins,
        ];
    }

    /**
     * Extract backing callable name & PHP file path for a hook object using Reflection.
     *
     * @param mixed $hook_obj
     * @return list<array{callable: string, file: string}>
     */
    private static function extract_hook_callbacks(mixed $hook_obj): array {
        $raw_callbacks = [];
        if (is_object($hook_obj) && isset($hook_obj->callbacks) && is_array($hook_obj->callbacks)) {
            $raw_callbacks = $hook_obj->callbacks;
        } elseif (is_array($hook_obj)) {
            $raw_callbacks = $hook_obj;
        }

        $out = [];
        foreach ($raw_callbacks as $priority_group) {
            if (!is_array($priority_group)) {
                continue;
            }
            foreach ($priority_group as $cb_entry) {
                $fn = is_array($cb_entry) ? ($cb_entry['function'] ?? null) : null;
                if ($fn === null) {
                    continue;
                }
                $out[] = self::describe_callable($fn);
            }
        }

        return $out;
    }

    /**
     * @return array{callable: string, file: string}
     */
    private static function describe_callable(mixed $fn): array {
        try {
            if (is_string($fn) && function_exists($fn)) {
                $ref = new \ReflectionFunction($fn);
                return ['callable' => $fn, 'file' => self::relative_file((string) $ref->getFileName())];
            }
            if ($fn instanceof \Closure) {
                $ref = new \ReflectionFunction($fn);
                return ['callable' => 'Closure', 'file' => self::relative_file((string) $ref->getFileName())];
            }
            if (is_array($fn) && count($fn) === 2) {
                $cls    = is_object($fn[0]) ? get_class($fn[0]) : (string) $fn[0];
                $method = (string) $fn[1];
                if (class_exists($cls) && method_exists($cls, $method)) {
                    $ref = new \ReflectionMethod($cls, $method);
                    return ['callable' => $cls . '::' . $method, 'file' => self::relative_file((string) $ref->getFileName())];
                }
                return ['callable' => $cls . '::' . $method, 'file' => ''];
            }
        } catch (\Throwable) {
            // Safe fallback on reflection error
        }

        return ['callable' => is_string($fn) ? $fn : 'callable', 'file' => ''];
    }

    private static function relative_file(string $abs_file): string {
        if ($abs_file === '') {
            return '';
        }
        $norm = str_replace('\\', '/', $abs_file);
        if (defined('ABSPATH')) {
            $root = rtrim(str_replace('\\', '/', ABSPATH), '/') . '/';
            if (str_starts_with($norm, $root)) {
                return substr($norm, strlen($root));
            }
        }
        return basename($norm);
    }

    /**
     * Persist compiled graph atomically with 0600 permissions inside the WAF vault.
     *
     * @param array<string, mixed> $graph
     */
    private static function save_cached_graph(array $graph): void {
        $path = self::get_graph_file_path();
        if ($path === '') {
            return;
        }

        $dir = dirname($path);
        if (!is_dir($dir)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir
            @mkdir($dir, 0750, true);
        }

        $encoded = json_encode($graph, JSON_UNESCAPED_SLASHES);
        if (!is_string($encoded)) {
            return;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
        @file_put_contents($path, $encoded, LOCK_EX);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($path, 0600);
    }
}
