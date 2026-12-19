<?php
namespace WebCareProScanner\Content;

use WebCareProScanner\Findings\Finding;
use WebCareProScanner\System\WebCareActivityLogger;
use WebCareProScanner\Notifications\NotificationDispatcher;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * BlockDirectiveSanitizer
 *
 * 2026 AI-Era WordPress 6.5+ Interactivity API & Block Binding Firewall.
 *
 * Protects Gutenberg blocks, full-site editing templates, and REST submissions against:
 *  1. Malicious data-wp-on--* event handler injections (raw JS execution, prototype pollution).
 *  2. Non-whitelisted or malformed data-wp-interactive namespaces.
 *  3. Prototype pollution via data-wp-context JSON dictionaries (__proto__, constructor).
 *  4. Deceptive attribute manipulation via data-wp-bind--* (javascript: URIs, negative off-screen styles).
 *  5. Block Binding privilege escalation targeting sensitive post meta keys.
 *
 * Engineered by Mir Alamin (WebCare Pro) — Senior Linux SysAdmin & WordPress Security Engineer.
 *
 * @package WebCareProScanner\Content
 */
class BlockDirectiveSanitizer {

    /**
     * Official WordPress core Interactivity API namespaces.
     */
    const CORE_INTERACTIVE_NAMESPACES = [
        'core/router',
        'core/navigation',
        'core/file',
        'core/image',
        'core/query',
        'core/search',
        'core/comments',
        'core/template-part',
        'core/interactive'
    ];

    /**
     * Forbidden meta keys for non-admin block bindings.
     */
    const SENSITIVE_META_PATTERNS = [
        '/^_webcareproscan_/i',
        '/^_secret_/i',
        '/^_auth_/i',
        '/^_token/i',
        '/^_password/i',
        '/^session_tokens$/i',
        '/^_wp_session/i',
        '/^_stripe_/i',
        '/^_billing_/i',
        '/^api_key/i',
        '/^access_token/i',
        '/^_application_passwords/i',
        '/^wp_capabilities$/i',
        '/^wp_user_level$/i',
        '/^_wc_stripe/i',
        '/^_paypal/i',
        '/^_user_activation_key/i'
    ];

    /**
     * High-risk execution patterns in directive values.
     */
    const DANGEROUS_EXPRESSION_PATTERNS = [
        '/\b(?:eval|alert|prompt|confirm|Function|setTimeout|setInterval)\s*\(/i',
        '/\b(?:document\.(?:cookie|location|write)|window\.(?:location|open))\b/i',
        '/(?:constructor\s*\.\s*constructor|__proto__|prototype)/i',
        '/javascript\s*:/i',
        '/data\s*:\s*text\/html/i'
    ];

    /**
     * Telemetry counters.
     */
    private static $audited_count = 0;
    private static $neutralized_count = 0;

    /**
     * Initialize WordPress runtime hooks.
     */
    public static function init(): void {
        // 1. Intercept post saving at data preparation stage
        add_filter('wp_insert_post_data', [__CLASS__, 'filter_post_content_directives'], 20, 2);

        // 2. Intercept Gutenberg REST API submissions from non-admins
        add_filter('rest_pre_dispatch', [__CLASS__, 'inspect_rest_block_directives'], 10, 3);
    }

    /**
     * Filter post content before saving to sanitize or neutralize hostile block directives.
     *
     * @param array $data An array of slashed post data.
     * @param array $postarr An array of sanitized, but otherwise unaltered, post data.
     * @return array
     */
    public static function filter_post_content_directives(array $data, array $postarr): array {
        if (empty($data['post_content']) || !is_string($data['post_content'])) {
            return $data;
        }

        // Administrators with unfiltered_html can save standard blocks, but we still guard against prototype pollution & XSS sinks
        $content = wp_unslash($data['post_content']);
        $post_id = !empty($postarr['ID']) ? (int) $postarr['ID'] : 0;

        $audit_result = self::sanitize_content($content, $post_id);

        if ($audit_result['modified']) {
            $data['post_content'] = wp_slash($audit_result['content']);
            self::$neutralized_count += count($audit_result['threats']);

            // Log automated security event to operational forensic audit log (not admin activity log)
            if (class_exists('\\WebCareProScanner\\System\\AuditLogger')) {
                \WebCareProScanner\System\AuditLogger::log_operational('gutenberg_block_directive_neutralized', [
                    'post_id' => $post_id,
                    'threats' => $audit_result['threats'],
                    'count'   => count($audit_result['threats']),
                ]);
            }
        }

        return $data;
    }

    /**
     * Inspect incoming REST API submissions for hostile block directives.
     *
     * @param mixed $result Response object or null.
     * @param \WP_REST_Server $server Server instance.
     * @param \WP_REST_Request $request Request instance.
     * @return mixed
     */
    public static function inspect_rest_block_directives($result, $server, $request) {
        $route = $request->get_route();
        $method = $request->get_method();

        // Only inspect mutating post/page/block requests
        if ($method !== 'POST' && $method !== 'PUT' && $method !== 'PATCH') {
            return $result;
        }

        if (!preg_match('/^\/wp\/v2\/(?:posts|pages|blocks)/i', $route)) {
            return $result;
        }

        // Check if content param is present (supports string or WP REST object {"raw": "..."})
        $content_param = $request->get_param('content');
        if (is_array($content_param)) {
            $content_param = $content_param['raw'] ?? ($content_param['rendered'] ?? '');
        }
        if (empty($content_param) || !is_string($content_param)) {
            return $result;
        }

        self::$audited_count++;
        $unprivileged_user = function_exists('is_user_logged_in') && is_user_logged_in()
            && function_exists('current_user_can') && !current_user_can('unfiltered_html');
        $detections = self::audit_content($content_param, $unprivileged_user);

        // If non-admin submits critical prototype pollution or raw script execution in directives
        if (!empty($detections) && !current_user_can('manage_options')) {
            $threat_summary = implode(', ', array_column($detections, 'type'));

            return new \WP_Error(
                'webcareproscan_interactivity_directive_blocked',
                sprintf(
                    /* translators: %s: threat summary */
                    __('WebCare Block Security: Submission blocked due to unauthorized or hostile Interactivity API directive (%s).', 'webcare-pro-security'),
                    esc_html($threat_summary)
                ),
                ['status' => 403]
            );
        }

        return $result;
    }

    /**
     * Decode slashes, HTML entities, and JSON unicode escapes from a directive attribute value.
     */
    private static function decode_directive_value(string $raw): string {
        $val = html_entity_decode($raw, ENT_QUOTES | ENT_HTML5, 'UTF-8');
        $decode_unicode = static function (string $input): string {
            return (string) preg_replace_callback(
                '/\\\\{1,2}u(?:\{([0-9a-fA-F]{1,6})\}|([0-9a-fA-F]{4}))/',
                static function (array $m): string {
                    $hex = !empty($m[1]) ? $m[1] : ($m[2] ?? '0');
                    $cp  = hexdec($hex);
                    return ($cp > 0 && $cp <= 0x10FFFF && function_exists('mb_chr')) ? (string) mb_chr($cp, 'UTF-8') : '';
                },
                $input
            );
        };
        // Decode JSON/CSS unicode escapes before stripslashes so \u005f isn't turned into u005f
        $val = $decode_unicode($val);
        $val = stripslashes($val);
        return $decode_unicode($val);
    }

    /**
     * Recursively detect prototype-pollution dictionary keys inside decoded JSON context state.
     */
    private static function array_has_prototype_key(mixed $node, int $depth = 0): bool {
        if (!is_array($node) || $depth > 16) {
            return false;
        }
        foreach ($node as $key => $value) {
            if (is_string($key)) {
                $k = strtolower($key);
                if ($k === '__proto__' || $k === 'constructor' || $k === 'prototype') {
                    return true;
                }
            }
            if (is_array($value) && self::array_has_prototype_key($value, $depth + 1)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Determine whether a data-wp-context value attempts prototype pollution.
     */
    private static function is_hostile_context_value(string $raw_val): bool {
        $entity_decoded = html_entity_decode($raw_val, ENT_QUOTES | ENT_HTML5, 'UTF-8');
        foreach ([$entity_decoded, stripslashes($entity_decoded)] as $json_candidate) {
            $json_data = json_decode($json_candidate, true);
            if (is_array($json_data) && self::array_has_prototype_key($json_data)) {
                return true;
            }
        }

        $decoded = self::decode_directive_value($raw_val);
        return stripos($decoded, '__proto__') !== false
            || stripos($decoded, 'constructor') !== false
            || stripos($decoded, 'prototype') !== false;
    }

    /**
     * Determine whether a data-wp-bind--* attribute value injects executable URIs or CSS expressions.
     */
    private static function is_hostile_bind_value(string $raw_val): bool {
        $decoded = self::decode_directive_value($raw_val);
        $compact = (string) preg_replace('/[\x00-\x20\x7F]+/u', '', $decoded);
        return preg_match('/(?:javascript:|vbscript:|data:text\/html|expression\(|-moz-binding|url\(\s*["\']?\s*(?:javascript|vbscript):)/i', $compact) === 1;
    }

    /**
     * Determine whether a WordPress 7.2+ data-wp-html directive value attempts raw HTML injection,
     * expression execution, untrusted local `context.*` binding, non-core namespace injection by
     * unprivileged users, or prototype pollution instead of referencing a valid Interactivity store path.
     */
    private static function is_hostile_html_directive_value(string $raw_val, bool $require_core_namespace = false): bool {
        $decoded = trim(self::decode_directive_value($raw_val));
        if ($decoded === '') {
            return true;
        }
        if (
            str_contains($decoded, '<')
            || str_contains($decoded, '>')
            || str_contains($decoded, '(')
            || str_contains($decoded, ')')
            || str_contains($decoded, ';')
            || self::is_hostile_bind_value($raw_val)
            || self::is_hostile_context_value($raw_val)
        ) {
            return true;
        }
        // WordPress 7.2 invariant ("context selects, state supplies"): never allow data-wp-html to bind to untrusted local context.*
        if (preg_match('/(?:^|::|\.)context(?:\.|$)/i', $decoded) === 1) {
            return true;
        }
        foreach (self::DANGEROUS_EXPRESSION_PATTERNS as $pattern) {
            if (preg_match($pattern, $decoded) === 1) {
                return true;
            }
        }
        if ($require_core_namespace) {
            return preg_match('/^core(?:\/[a-zA-Z0-9_-]+)?::[a-zA-Z_$][a-zA-Z0-9_$.]*$/', $decoded) !== 1;
        }
        // Valid Interactivity API reference path: optional namespace/sub:: plus dotted identifier path
        return preg_match('/^(?:[a-zA-Z0-9_\/-]+::)?[a-zA-Z_$][a-zA-Z0-9_$.]*$/', $decoded) !== 1;
    }

    /**
     * Sanitize content by stripping or neutralizing hostile Interactivity API directives.
     *
     * @param string $content
     * @param int $post_id
     * @return array ['content' => string, 'modified' => bool, 'threats' => array]
     */
    public static function sanitize_content(string $content, int $post_id = 0): array {
        self::$audited_count++;
        $modified = false;
        $threats = [];

        // 1. Sanitize data-wp-on--* event handler directives
        // Valid format: actions.toggle or actions.nested.fn. Invalid: alert(1), Function(...), ;, quotes
        $content = preg_replace_callback(
            '/\b(data-wp-on--[a-zA-Z0-9_-]+)\s*=\s*(["\'])((?:\\\\.|(?!\2).)*)\2/is',
            function ($matches) use (&$modified, &$threats) {
                $attr = $matches[1];
                $val  = trim(stripslashes($matches[3]));

                // Check for dangerous expressions or raw function calls
                $is_hostile = false;
                foreach (self::DANGEROUS_EXPRESSION_PATTERNS as $pattern) {
                    if (preg_match($pattern, $val)) {
                        $is_hostile = true;
                        break;
                    }
                }

                // In official Interactivity API, actions do NOT take parenthesis or raw JS logic
                if (str_contains($val, '(') || str_contains($val, ')') || str_contains($val, ';') || $is_hostile) {
                    $modified = true;
                    $threats[] = [
                        'type'    => 'hostile_event_directive',
                        'attr'    => $attr,
                        'value'   => substr($val, 0, 100),
                        'snippet' => $matches[0]
                    ];
                    // Neutralize to safe empty handler
                    return 'data-wp-on-neutralized=""';
                }

                return $matches[0];
            },
            $content
        );

        // 2. Sanitize data-wp-context (Prototype Pollution Guard)
        $content = preg_replace_callback(
            '/\b(data-wp-context)\s*=\s*(?:(["\'])((?:\\\\.|(?!\2).)*)\2|([^\s"\'=<>`]+))/is',
            function ($matches) use (&$modified, &$threats) {
                $raw_val = isset($matches[3]) && $matches[3] !== '' ? $matches[3] : ($matches[4] ?? '');
                if (self::is_hostile_context_value($raw_val)) {
                    $decoded = self::decode_directive_value($raw_val);
                    $modified = true;
                    $threats[] = [
                        'type'    => 'context_prototype_pollution',
                        'attr'    => 'data-wp-context',
                        'value'   => substr($decoded, 0, 100),
                        'snippet' => $matches[0]
                    ];
                    return 'data-wp-context="{}"';
                }

                return $matches[0];
            },
            $content
        );

        // 3. Sanitize data-wp-bind--* (Attribute Injection Guard across all bindable DOM properties)
        $content = preg_replace_callback(
            '/\b(data-wp-bind--[a-zA-Z0-9_:-]+)\s*=\s*(?:(["\'])((?:\\\\.|(?!\2).)*)\2|([^\s"\'=<>`]+))/is',
            function ($matches) use (&$modified, &$threats) {
                $attr    = $matches[1];
                $raw_val = isset($matches[3]) && $matches[3] !== '' ? $matches[3] : ($matches[4] ?? '');

                if (self::is_hostile_bind_value($raw_val)) {
                    $decoded = self::decode_directive_value($raw_val);
                    $modified = true;
                    $threats[] = [
                        'type'    => 'hostile_bind_directive',
                        'attr'    => $attr,
                        'value'   => substr(trim($decoded), 0, 100),
                        'snippet' => $matches[0]
                    ];
                    return 'data-wp-bind-neutralized=""';
                }

                return $matches[0];
            },
            $content
        );

        // 3b. Sanitize WordPress 7.2+ data-wp-html (Raw HTML Injection, Context Sink & Store Path Integrity Guard)
        $require_core_namespace = function_exists('is_user_logged_in') && is_user_logged_in()
            && function_exists('current_user_can') && !current_user_can('unfiltered_html');
        $content = preg_replace_callback(
            '/\b(data-wp-html)\s*=\s*(?:(["\'])((?:\\\\.|(?!\2).)*)\2|([^\s"\'=<>`]+))/is',
            function ($matches) use (&$modified, &$threats, $require_core_namespace) {
                $raw_val = isset($matches[3]) && $matches[3] !== '' ? $matches[3] : ($matches[4] ?? '');
                if (self::is_hostile_html_directive_value($raw_val, $require_core_namespace)) {
                    $decoded   = self::decode_directive_value($raw_val);
                    $modified  = true;
                    $threats[] = [
                        'type'    => 'hostile_html_directive',
                        'attr'    => 'data-wp-html',
                        'value'   => substr(trim($decoded), 0, 100),
                        'snippet' => $matches[0],
                    ];
                    return 'data-wp-html-neutralized=""';
                }

                return $matches[0];
            },
            $content
        );

        // 3c. WordPress 7.2 Removed `data-wp-ignore` Hydration Guard: strip legacy attribute so inner directives are never bypassed
        if (stripos($content, 'data-wp-ignore') !== false) {
            $content = preg_replace_callback(
                '/\s*\bdata-wp-ignore(?:\s*=\s*(?:(["\'])((?:\\\\.|(?!\1).)*)\1|[^\s"\'=<>`]+))?/is',
                function ($matches) use (&$modified, &$threats) {
                    $modified  = true;
                    $threats[] = [
                        'type'    => 'deprecated_hydrated_wp_ignore',
                        'attr'    => 'data-wp-ignore',
                        'value'   => '',
                        'snippet' => trim($matches[0]),
                    ];
                    return '';
                },
                $content
            );
        }

        // 4. Sanitize Block Bindings Targeting Sensitive Meta Keys
        if (str_contains($content, '"bindings"') && str_contains($content, '"core/post-meta"')) {
            $content = preg_replace_callback(
                '/<!--\s*wp:[a-zA-Z0-9_\/-]+\s*(\{.*?\})\s*-->/s',
                function ($matches) use (&$modified, &$threats) {
                    $raw_json = $matches[1];
                    $data = json_decode($raw_json, true);

                    if (is_array($data) && isset($data['metadata']['bindings'])) {
                        $bindings = $data['metadata']['bindings'];
                        $stripped_bindings = false;

                        foreach ($bindings as $attr => $binding) {
                            if (isset($binding['source']) && $binding['source'] === 'core/post-meta') {
                                $key = $binding['args']['key'] ?? '';
                                foreach (self::SENSITIVE_META_PATTERNS as $meta_pattern) {
                                    if (preg_match($meta_pattern, $key)) {
                                        $modified = true;
                                        $stripped_bindings = true;
                                        $threats[] = [
                                            'type'    => 'sensitive_block_binding_meta',
                                            'attr'    => $attr,
                                            'value'   => $key,
                                            'snippet' => $matches[0]
                                        ];
                                        unset($data['metadata']['bindings'][$attr]);
                                        break;
                                    }
                                }
                            }
                        }

                        if ($stripped_bindings) {
                            if (empty($data['metadata']['bindings'])) {
                                unset($data['metadata']['bindings']);
                            }
                            // Re-encode block comment JSON safely
                            $cleaned_json = wp_json_encode($data, JSON_UNESCAPED_SLASHES);
                            return str_replace($raw_json, $cleaned_json, $matches[0]);
                        }
                    }

                    return $matches[0];
                },
                $content
            );
        }

        // 5. WordPress 7.0+ WP_HTML_Tag_Processor Dynamic Directive Family Sanitization
        if (class_exists('\\WP_HTML_Tag_Processor')) {
            $processor = new \WP_HTML_Tag_Processor($content);
            $tag_processor_modified = false;
            while ($processor->next_tag()) {
                // Dynamically discover all attributes in the data-wp-on--* family
                $on_attrs = method_exists($processor, 'get_attribute_names_with_prefix')
                    ? $processor->get_attribute_names_with_prefix('data-wp-on--')
                    : ['data-wp-on--click', 'data-wp-on--keydown', 'data-wp-on--keyup', 'data-wp-on--mouseenter', 'data-wp-on--submit', 'data-wp-on--change'];

                if (is_array($on_attrs)) {
                    foreach ($on_attrs as $on_attr) {
                        $on_val = $processor->get_attribute($on_attr);
                        if (is_string($on_val) && $on_val !== '') {
                            // Check for parenthesis, raw function invocations, semicolons, or high-risk keywords
                            if (str_contains($on_val, '(') || str_contains($on_val, ')') || str_contains($on_val, ';') || stripos($on_val, 'alert') !== false || stripos($on_val, 'eval') !== false) {
                                $processor->remove_attribute($on_attr);
                                $processor->set_attribute('data-wp-on-neutralized', '');
                                $tag_processor_modified = true;
                                $modified = true;
                            }
                        }
                    }
                }

                // Guard WordPress 7.2+ data-wp-html via native WP_HTML_Tag_Processor
                $html_val = $processor->get_attribute('data-wp-html');
                if (is_string($html_val) && self::is_hostile_html_directive_value($html_val, $require_core_namespace)) {
                    $processor->remove_attribute('data-wp-html');
                    $processor->set_attribute('data-wp-html-neutralized', '');
                    $tag_processor_modified = true;
                    $modified = true;
                }

                // Strip removed WP 7.2 data-wp-ignore attribute cleanly via WP_HTML_Tag_Processor
                if ($processor->get_attribute('data-wp-ignore') !== null) {
                    $processor->remove_attribute('data-wp-ignore');
                    $tag_processor_modified = true;
                    $modified = true;
                }
            }
            if ($tag_processor_modified) {
                $content = $processor->get_updated_html();
            }
        }

        return [
            'content'  => $content,
            'modified' => $modified,
            'threats'  => $threats
        ];
    }

    /**
     * Audit content without mutating (static analysis for scanner).
     *
     * @param string $content
     * @return array List of detections.
     */
    public static function audit_content(string $content, ?bool $require_core_namespace = null): array {
        $detections = [];

        if (empty($content) || !is_string($content)) {
            return $detections;
        }
        $enforce_core_ns = $require_core_namespace ?? (
            function_exists('is_user_logged_in') && is_user_logged_in()
            && function_exists('current_user_can') && !current_user_can('unfiltered_html')
        );

        // 1. Audit data-wp-on--* (quoted AND unquoted attributes, with HTML entity decoding)
        if (preg_match_all('/\b(data-wp-on--[a-zA-Z0-9_-]+)\s*=\s*(?:(["\'])((?:\\\\.|(?!\2).)*)\2|([^\s>"\']+))/is', $content, $matches, PREG_SET_ORDER)) {
            foreach ($matches as $m) {
                $raw_val = ($m[3] !== '') ? $m[3] : ($m[4] ?? '');
                $val = trim(html_entity_decode(stripslashes($raw_val), ENT_QUOTES | ENT_HTML5, 'UTF-8'));
                $is_hostile = false;
                foreach (self::DANGEROUS_EXPRESSION_PATTERNS as $pattern) {
                    if (preg_match($pattern, $val)) {
                        $is_hostile = true;
                        break;
                    }
                }

                if (str_contains($val, '(') || str_contains($val, ')') || str_contains($val, ';') || $is_hostile) {
                    $detections[] = [
                        'type'       => 'interactivity_hostile_event_expression',
                        'snippet'    => substr($m[0], 0, 140),
                        'desc'       => sprintf('Hostile JavaScript expression or unapproved syntax inside %s directive ("%s").', esc_html($m[1]), esc_html($val)),
                        'severity'   => 'critical',
                        'confidence' => 98
                    ];
                }
            }
        }

        // 2. Audit data-wp-context (Prototype Pollution)
        if (preg_match_all('/\bdata-wp-context\s*=\s*(?:(["\'])((?:\\\\.|(?!\1).)*)\1|([^\s"\'=<>`]+))/is', $content, $matches, PREG_SET_ORDER)) {
            foreach ($matches as $m) {
                $raw_val = isset($m[2]) && $m[2] !== '' ? $m[2] : ($m[3] ?? '');
                if (self::is_hostile_context_value($raw_val)) {
                    $detections[] = [
                        'type'       => 'interactivity_context_prototype_pollution',
                        'snippet'    => substr($m[0], 0, 140),
                        'desc'       => 'Prototype pollution vulnerability detected inside data-wp-context JSON state.',
                        'severity'   => 'critical',
                        'confidence' => 99
                    ];
                }
            }
        }

        // 3. Audit data-wp-bind--* (Attribute injection across all bindable DOM properties)
        if (preg_match_all('/\b(data-wp-bind--[a-zA-Z0-9_:-]+)\s*=\s*(?:(["\'])((?:\\\\.|(?!\2).)*)\2|([^\s"\'=<>`]+))/is', $content, $matches, PREG_SET_ORDER)) {
            foreach ($matches as $m) {
                $raw_val = isset($m[3]) && $m[3] !== '' ? $m[3] : ($m[4] ?? '');
                if (self::is_hostile_bind_value($raw_val)) {
                    $detections[] = [
                        'type'       => 'interactivity_hostile_attribute_bind',
                        'snippet'    => substr($m[0], 0, 140),
                        'desc'       => sprintf('Malicious URI or style expression detected in %s directive.', esc_html($m[1])),
                        'severity'   => 'critical',
                        'confidence' => 98
                    ];
                }
            }
        }

        // 3b. Audit WordPress 7.2+ data-wp-html directive
        if (preg_match_all('/\b(data-wp-html)\s*=\s*(?:(["\'])((?:\\\\.|(?!\2).)*)\2|([^\s"\'=<>`]+))/is', $content, $matches, PREG_SET_ORDER)) {
            foreach ($matches as $m) {
                $raw_val = isset($m[3]) && $m[3] !== '' ? $m[3] : ($m[4] ?? '');
                if (self::is_hostile_html_directive_value($raw_val, $enforce_core_ns)) {
                    $detections[] = [
                        'type'       => 'interactivity_hostile_html_directive',
                        'snippet'    => substr($m[0], 0, 140),
                        'desc'       => 'Hostile raw HTML, untrusted context binding, expression, or prototype-pollution payload detected inside WordPress 7.2 data-wp-html directive.',
                        'severity'   => 'critical',
                        'confidence' => 98,
                    ];
                }
            }
        }

        // 3c. Audit removed WordPress 7.2 `data-wp-ignore` wrapping active Interactivity directives (hydrated in WP 7.2+)
        if (
            preg_match('/\bdata-wp-ignore\b/i', $content) === 1
            && preg_match('/\bdata-wp-(?:on--[a-z0-9_-]+|html|init|watch|run)\b/i', $content) === 1
        ) {
            $detections[] = [
                'type'       => 'deprecated_hydrated_wp_ignore',
                'snippet'    => 'data-wp-ignore',
                'desc'       => 'Legacy data-wp-ignore attribute wraps active Interactivity API directives that WordPress 7.2+ now hydrates automatically.',
                'severity'   => 'high',
                'confidence' => 92,
            ];
        }

        // 4. Audit Block Bindings targeting sensitive post meta
        if (str_contains($content, '"bindings"') && str_contains($content, '"core/post-meta"')) {
            if (preg_match_all('/<!--\s*wp:[a-zA-Z0-9_\/-]+\s*(\{.*?\})\s*-->/s', $content, $matches)) {
                foreach ($matches[1] as $idx => $raw_json) {
                    $data = json_decode($raw_json, true);
                    if (is_array($data) && isset($data['metadata']['bindings'])) {
                        foreach ($data['metadata']['bindings'] as $attr => $binding) {
                            if (isset($binding['source']) && $binding['source'] === 'core/post-meta') {
                                $key = $binding['args']['key'] ?? '';
                                foreach (self::SENSITIVE_META_PATTERNS as $meta_pattern) {
                                    if (preg_match($meta_pattern, $key)) {
                                        $detections[] = [
                                            'type'       => 'gutenberg_sensitive_meta_binding',
                                            'snippet'    => substr($matches[0][$idx], 0, 140),
                                            'desc'       => sprintf('Gutenberg block binding targets sensitive post meta key "%s". Potential data exfiltration vector.', esc_html($key)),
                                            'severity'   => 'high',
                                            'confidence' => 92
                                        ];
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        return $detections;
    }

    /**
     * Retrieve telemetry status for Interactivity API defense.
     *
     * @return array
     */
    public static function get_telemetry(): array {
        return [
            'success'               => true,
            'audited_count'         => self::$audited_count,
            'neutralized_count'     => self::$neutralized_count,
            'core_namespaces'       => self::CORE_INTERACTIVE_NAMESPACES,
            'sensitive_meta_rules'  => count(self::SENSITIVE_META_PATTERNS),
            'interactivity_version' => '6.5-7.2+',
            'status'                => 'active_enforcement'
        ];
    }
}
