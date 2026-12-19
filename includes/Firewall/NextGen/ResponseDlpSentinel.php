<?php
namespace WebCareProScanner\Firewall\NextGen;

use WebCareProScanner\Contracts\SecurityModuleInterface;
use WebCareProScanner\Firewall\FirewallEngine;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * ResponseDlpSentinel
 *
 * Outbound Data-Loss Prevention (DLP) & Secret Leak Redactor.
 * Inspects unauthenticated HTTP/REST responses for credential dumps, private keys,
 * wp-config secrets, or /etc/passwd exfiltration before leaving the origin.
 */
class ResponseDlpSentinel implements SecurityModuleInterface {

    const OPTION_EVENTS = 'webcareproscan_dlp_events';

    /**
     * Optional testing flag to simulate DLP exception.
     *
     * @var bool
     */
    public static bool $throw_mock_exception = false;

    public function get_id(): string {
        return 'response-dlp-sentinel';
    }

    public function get_enable_key(): string {
        return 'waf_nextgen_response_dlp_enabled';
    }

    public function get_manifest(): array {
        return [
            'title'       => did_action('init') ? __('Outbound Response DLP & Secret Redactor', 'webcare-pro-security') : 'Outbound Response DLP & Secret Redactor',
            'description' => did_action('init') ? __('Scans unauthenticated HTTP and REST responses to block leaked wp-config credentials, AWS keys, PEM private keys, and /etc/passwd before egress.', 'webcare-pro-security') : 'Scans unauthenticated HTTP and REST responses to block leaked wp-config credentials, AWS keys, PEM private keys, and /etc/passwd before egress.',
            'category'    => 'nextgen',
            'version'     => defined('WEBCAREPROSCAN_VERSION') ? WEBCAREPROSCAN_VERSION : '0.0.1',
            'author'      => 'Mir Alamin (WebCare Pro)',
            'enable_key'  => 'waf_nextgen_response_dlp_enabled',
            'deep_link'   => 'admin.php?page=webcare-pro-firewall&tab=waf-rules',
            'badge'       => 'Next-Gen DLP',
        ];
    }

    public function is_applicable(): bool {
        return true;
    }

    public function boot(): void {
        add_filter('rest_post_dispatch', [__CLASS__, 'filter_rest_response'], 999, 3);
        add_filter('wp_template_enhancement_output_buffer', [__CLASS__, 'filter_template_output_buffer'], 999);
    }

    public function get_settings_defaults(): array {
        return [
            'waf_nextgen_response_dlp_enabled'   => true,
            'waf_nextgen_dlp_auto_ban'           => false,
            'waf_nextgen_dlp_strict_truncation'  => false,
        ];
    }

    public function get_settings_schema(): array {
        return [
            'waf_nextgen_response_dlp_enabled' => [
                'default' => true,
                'type'    => 'bool',
                'label'   => did_action('init') ? __('Outbound Response DLP & Secret Redactor', 'webcare-pro-security') : 'Outbound Response DLP & Secret Redactor',
            ],
            'waf_nextgen_dlp_auto_ban' => [
                'default' => false,
                'type'    => 'bool',
                'label'   => did_action('init') ? __('Auto-Ban Offenders Triggering Response DLP', 'webcare-pro-security') : 'Auto-Ban Offenders Triggering Response DLP',
            ],
            'waf_nextgen_dlp_strict_truncation' => [
                'default' => false,
                'type'    => 'bool',
                'label'   => did_action('init') ? __('Strict DLP Fail-Closed Truncation Over 1 MB', 'webcare-pro-security') : 'Strict DLP Fail-Closed Truncation Over 1 MB',
            ],
        ];
    }

    public function get_rest_routes(): array {
        return [
            [
                'route'    => '/nextgen/dlp-events',
                'methods'  => 'GET',
                'callback' => static function () {
                    $events = get_option(self::OPTION_EVENTS, []);
                    return new \WP_REST_Response([
                        'success' => true,
                        'events'  => is_array($events) ? $events : [],
                    ], 200);
                },
            ],
        ];
    }

    public function get_cron_tasks(): array {
        return [];
    }

    public function get_mcp_tools(): array {
        return [
            [
                'name'        => 'webcareproscan_get_dlp_leak_events',
                'description' => 'Retrieve blocked outbound credential/secret exfiltration attempts caught by ResponseDlpSentinel.',
                'category'    => 'read',
                'isMutating'  => false,
                'inputSchema' => ['type' => 'object', 'properties' => new \stdClass()],
                'handler'     => static function () {
                    $events = get_option(self::OPTION_EVENTS, []);
                    return [
                        'isError' => false,
                        'content' => [[
                            'type' => 'text',
                            'text' => (string) wp_json_encode(['events' => is_array($events) ? $events : []]),
                        ]],
                    ];
                },
            ],
        ];
    }

    /**
     * Explicit response inspection state constants for observability and memory-safety auditing.
     */
    public const STATE_INSPECTED_FULL             = 'inspected_full';
    public const STATE_INSPECTED_PREFIX_TRUNCATED = 'inspected_prefix_truncated';
    public const STATE_EXCLUDED_BINARY_STREAM     = 'excluded_binary_stream';
    public const STATE_LIMIT_EXCEEDED_POLICY      = 'limit_exceeded_policy';

    public const TRUNCATION_POLICY_AUDIT    = 'audit_and_stream';
    public const TRUNCATION_POLICY_TRUNCATE = 'truncate_uninspected_tail';

    /**
     * Maximum per-chunk window (256 KB), bounded guest total text inspection ceiling (1 MB),
     * live PHP output handler flush chunk size (64 KB), and cross-chunk secret overlap (4 KB)
     * to guarantee bounded O(chunk) RAM without missing secrets split across flush boundaries.
     */
    const MAX_INSPECT_BYTES         = 262144;
    const MAX_TOTAL_SCAN_BYTES      = 1048576;
    public const STREAM_CHUNK_BYTES   = 65536;
    public const STREAM_OVERLAP_BYTES = 4096;
    public const HEADER_PROBE_BYTES   = 16;
    public const MAX_PEM_BLOCK_BYTES  = 262144;

    private const PEM_BEGIN_REGEX           = '/-----BEGIN ((?:RSA |OPENSSH |EC |PGP |ENCRYPTED )?PRIVATE KEY)-----/';
    private const PEM_END_MARKER_TAIL_BYTES = 64;

    /**
     * Most recent inspection state classification for diagnostics and verification.
     */
    public static string $last_inspection_state = self::STATE_INSPECTED_FULL;

    /**
     * Incremental guest output buffer streaming state.
     */
    private static string $stream_overlap_tail = '';
    private static int $stream_bytes_seen = 0;
    private static bool $stream_excluded_binary = false;
    private static bool $stream_prefix_truncated = false;
    private static bool $stream_truncation_logged = false;
    private static bool $stream_tail_withheld_emitted = false;
    private static string $stream_header_probe = '';
    private static bool $stream_header_resolved = false;
    private static bool $stream_inside_pem = false;
    private static bool $stream_pem_discard_until_end = false;
    private static string $stream_pem_label = '';
    private static int $stream_pem_bytes = 0;
    private static string $stream_pem_marker_tail = '';

    /**
     * Reset streaming overlap/accounting state without altering $last_inspection_state.
     */
    public static function reset_stream_state(): void {
        self::$stream_overlap_tail          = '';
        self::$stream_bytes_seen            = 0;
        self::$stream_excluded_binary       = false;
        self::$stream_prefix_truncated      = false;
        self::$stream_truncation_logged     = false;
        self::$stream_tail_withheld_emitted = false;
        self::$stream_header_probe          = '';
        self::$stream_header_resolved       = false;
        self::$stream_inside_pem            = false;
        self::$stream_pem_discard_until_end = false;
        self::$stream_pem_label             = '';
        self::$stream_pem_bytes             = 0;
        self::$stream_pem_marker_tail       = '';
    }

    /**
     * Identify known binary media, archive, and compressed magic-byte file headers.
     */
    public static function is_binary_magic_header(string $head): bool {
        $head = substr($head, 0, self::HEADER_PROBE_BYTES);
        if (strlen($head) < 2) {
            return false;
        }
        return str_starts_with($head, "\x89PNG")
            || str_starts_with($head, "\xFF\xD8")
            || str_starts_with($head, '%PDF-')
            || (strlen($head) >= 12 && str_starts_with($head, 'RIFF') && str_contains(substr($head, 8, 4), 'WEBP'))
            || str_starts_with($head, "PK\x03\x04")
            || str_starts_with($head, "PK\x05\x06")
            || str_starts_with($head, "PK\x07\x08")
            || str_starts_with($head, "\x1F\x8B")
            || str_starts_with($head, "\x00asm")
            || (strlen($head) >= 8 && substr($head, 4, 4) === 'ftyp');
    }

    /**
     * Pure detector analyzing outbound response text for high-confidence credential/system leaks.
     * Performs incremental chunked scanning with explicit state tracking (avoiding unnecessary string clones).
     *
     * @param string $body
     * @param bool   $is_guest
     * @return array{leaked: bool, pattern: string, safe_body: string, inspection_state: string}
     */
    public static function inspect_and_redact(string $body, bool $is_guest = true): array {
        if (!$is_guest || strlen($body) < 16) {
            self::$last_inspection_state = self::STATE_INSPECTED_FULL;
            return ['leaked' => false, 'pattern' => '', 'safe_body' => $body, 'inspection_state' => self::STATE_INSPECTED_FULL];
        }

        // Fast magic-byte binary media/archive stream exemption:
        // PNG, JPEG, PDF, WebP (RIFF....WEBP), ZIP (PK..), GZIP (\x1f\x8b), MP4 (ftyp)
        if (self::is_binary_magic_header($body)) {
            self::$last_inspection_state = self::STATE_EXCLUDED_BINARY_STREAM;
            return ['leaked' => false, 'pattern' => '', 'safe_body' => $body, 'inspection_state' => self::STATE_EXCLUDED_BINARY_STREAM];
        }

        // Sliding-window chunked inspection (256 KB chunks with 4 KB overlap)
        $chunk_size = self::MAX_INSPECT_BYTES;
        $overlap = 4096;
        $body_len = strlen($body);

        $redactions = [
            'WP_CONFIG_SECRET_DEFINE' => [
                'pattern'     => '/(define\s*\(\s*[\'"](?:DB_PASSWORD|DB_USER|AUTH_KEY|SECURE_AUTH_KEY|LOGGED_IN_KEY|NONCE_KEY|AUTH_SALT|SECURE_AUTH_SALT|LOGGED_IN_SALT|NONCE_SALT)[\'"]\s*,\s*[\'"])(?:[^\'"]*)([\'"]\s*\))/i',
                'replacement' => '$1[REDACTED_BY_WEBCARE_DLP]$2',
            ],
            'WEBCARE_VAULT_CIPHER' => [
                'pattern'     => '/\bwebcare_(?:gcm|cbc):[A-Za-z0-9+\/=:-]{12,}/',
                'replacement' => '[REDACTED_WEBCARE_VAULT_SECRET]',
            ],
            'WEBCARE_MCP_TOKEN' => [
                'pattern'     => '/\bwebcareproscan_mcp_[a-f0-9]{16,64}\b/i',
                'replacement' => '[REDACTED_WEBCARE_MCP_TOKEN]',
            ],
            'AI_PROVIDER_API_KEY' => [
                'pattern'     => '/\b(?:sk-proj-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:or-v1-)?[A-Za-z0-9_-]{24,}|AIza[0-9A-Za-z_-]{32,})\b/',
                'replacement' => '[REDACTED_AI_API_KEY]',
            ],
            'CLOUDFLARE_API_TOKEN' => [
                'pattern'     => '/\bcf(?:ut|at)_[A-Za-z0-9_-]{20,}\b/',
                'replacement' => '[REDACTED_CLOUDFLARE_TOKEN]',
            ],
            'WEBHOOK_SECRET_URL' => [
                'pattern'     => '/https:\/\/(?:hooks\.slack\.com\/services|discord(?:app)?\.com\/api\/webhooks|hooks\.zapier\.com\/hooks\/catch|hook\.[a-z0-9.-]+\.make\.com)\/[A-Za-z0-9\/_-]{8,}/i',
                'replacement' => '[REDACTED_WEBHOOK_URL]',
            ],
            'LINUX_PASSWD_FILE_DUMP' => [
                'pattern'     => '/root:[x*]:0:0:[^:\r\n]*:[^:\r\n]*:[^\r\n]*/',
                'replacement' => 'root:x:0:0:[REDACTED_BY_WEBCARE_DLP]',
            ],
            'AWS_IAM_ACCESS_KEY' => [
                'pattern'     => '/\bAKIA[0-9A-Z]{16}\b/',
                'replacement' => '[REDACTED_AWS_KEY]',
            ],
            'PRIVATE_CRYPTO_PEM_KEY' => [
                'pattern'     => '/-----BEGIN ((?:RSA |DSA |OPENSSH |EC |PGP |ENCRYPTED )?PRIVATE KEY)-----(?:(?!-----BEGIN )[\s\S])*?(?:-----END \1-----|$)/',
                'replacement' => '[REDACTED_PRIVATE_KEY_BY_WEBCARE_DLP]',
            ],
            'RAW_DB_AUTH_ERROR_DUMP' => [
                'pattern'     => '/Access denied for user\s+\'[^\']+\'@\'[^\']+\'|SQLSTATE\[HY000\](?:\s*\[\d+\])?(?::\s*[^\r\n<]+)?/i',
                'replacement' => '[DATABASE_ERROR_REDACTED_BY_WEBCARE_DLP]',
            ],
        ];

        $leaked          = false;
        $matched_pattern = '';
        $redacted_body   = null; // Lazily allocated only if a leak actually matches
        $scan_limit      = min($body_len, self::MAX_TOTAL_SCAN_BYTES);
        $truncated       = ($body_len > self::MAX_TOTAL_SCAN_BYTES);

        // Iterate incrementally across overlapping windows up to bounded prefix ceiling
        $offset = 0;
        while ($offset < $scan_limit) {
            $chunk_len = min($chunk_size, $scan_limit - $offset);
            $chunk = substr($body, $offset, $chunk_len);
            foreach ($redactions as $name => $cfg) {
                if (preg_match($cfg['pattern'], $chunk) === 1) {
                    $leaked = true;
                    if (empty($matched_pattern)) {
                        $matched_pattern = $name;
                    }
                    if ($redacted_body === null) {
                        $redacted_body = $body;
                    }
                    $redacted_body = (string) preg_replace($cfg['pattern'], $cfg['replacement'], $redacted_body);
                }
            }
            if ($offset + $chunk_size >= $scan_limit) {
                break;
            }
            $offset += ($chunk_size - $overlap);
        }

        $state = $truncated ? self::STATE_INSPECTED_PREFIX_TRUNCATED : self::STATE_INSPECTED_FULL;
        self::$last_inspection_state = $state;

        return [
            'leaked'           => $leaked,
            'pattern'          => $matched_pattern,
            'safe_body'        => $redacted_body ?? $body,
            'inspection_state' => $state,
        ];
    }

    /**
     * Maximum depth and node limits for safe recursive DLP inspection.
     * Discovery/schema responses (/wp-json/, namespace indexes, OPTIONS schemas) use a higher
     * bounded traversal ceiling while still inspecting and redacting every string node.
     */
    public const MAX_RECURSION_DEPTH           = 25;
    public const MAX_RECURSION_NODES           = 25000;
    public const MAX_DISCOVERY_RECURSION_DEPTH = 40;
    public const MAX_DISCOVERY_RECURSION_NODES = 250000;

    /**
     * Recursively inspect and redact strings inside nested arrays or objects (for REST responses).
     *
     * @param mixed              $data
     * @param bool               $has_leak
     * @param string             $matched_pattern
     * @param int                $depth
     * @param int                $nodes
     * @param array<int, bool>   $visited
     * @param int                $max_depth_seen
     * @param int                $max_depth
     * @param int                $max_nodes
     * @return mixed Normalized array/primitive with secrets redacted.
     * @throws \RuntimeException If recursion depth, node budget, or circular reference detected.
     */
    public static function redact_data_recursive(
        $data,
        bool &$has_leak,
        string &$matched_pattern,
        int $depth = 0,
        int &$nodes = 0,
        array &$visited = [],
        int &$max_depth_seen = 0,
        int $max_depth = self::MAX_RECURSION_DEPTH,
        int $max_nodes = self::MAX_RECURSION_NODES
    ) {
        if (self::$throw_mock_exception) {
            throw new \RuntimeException('Mock DLP exception for fail-closed testing.');
        }

        $nodes++;
        if ($depth > $max_depth_seen) {
            $max_depth_seen = $depth;
        }

        if ($depth > $max_depth) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped
            throw new \RuntimeException(
                // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped
                sprintf('DLP recursion limit exceeded (depth %d > %d); failing closed.', $depth, $max_depth),
                1001
            );
        }

        if ($nodes > $max_nodes) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped
            throw new \RuntimeException(
                // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped
                sprintf('DLP node budget exceeded (nodes %d > %d); failing closed.', $nodes, $max_nodes),
                1002
            );
        }

        if (is_string($data)) {
            $check = self::inspect_and_redact($data, true);
            if (!empty($check['leaked'])) {
                $has_leak = true;
                if (empty($matched_pattern)) {
                    $matched_pattern = $check['pattern'];
                }
                return $check['safe_body'];
            }
            return $data;
        }

        if (is_array($data)) {
            $cleaned = [];
            foreach ($data as $key => $val) {
                $cleaned[$key] = self::redact_data_recursive($val, $has_leak, $matched_pattern, $depth + 1, $nodes, $visited, $max_depth_seen, $max_depth, $max_nodes);
            }
            return $cleaned;
        }

        if (is_object($data)) {
            $oid = spl_object_id($data);
            if (isset($visited[$oid])) {
                throw new \RuntimeException('Circular reference detected during DLP inspection; failing closed.', 1003);
            }
            $visited[$oid] = true;

            $vars = get_object_vars($data);
            $cleaned_obj = [];
            foreach ($vars as $prop => $val) {
                $cleaned_obj[$prop] = self::redact_data_recursive($val, $has_leak, $matched_pattern, $depth + 1, $nodes, $visited, $max_depth_seen, $max_depth, $max_nodes);
            }
            unset($visited[$oid]);
            return $cleaned_obj;
        }

        return $data;
    }

    /**
     * Check whether global WAF protection or Response DLP is disabled.
     */
    private static function is_dlp_disabled(): bool {
        if (!class_exists('\\WebCareProScanner\\System\\SettingsManager')) {
            return false;
        }
        $settings = \WebCareProScanner\System\SettingsManager::get_settings();
        if (isset($settings['waf_enabled']) && !$settings['waf_enabled']) {
            return true;
        }
        if (strtolower(trim((string) ($settings['waf_mode'] ?? 'enabled'))) === 'disabled') {
            return true;
        }
        if (isset($settings['waf_nextgen_response_dlp_enabled']) && !$settings['waf_nextgen_response_dlp_enabled']) {
            return true;
        }
        return false;
    }

    /**
     * Determine whether the current public frontend request is eligible for outbound DLP inspection.
     */
    private static function should_inspect_public_response(bool $check_headers_sent = true): bool {
        if (self::is_dlp_disabled()) {
            return false;
        }

        if (
            (defined('WP_CLI') && WP_CLI)
            || (function_exists('wp_doing_cron') && wp_doing_cron())
            || (function_exists('wp_doing_ajax') && wp_doing_ajax())
            || (function_exists('is_admin') && is_admin())
            || (function_exists('is_user_logged_in') && is_user_logged_in())
        ) {
            return false;
        }

        // Exempt WordPress / Elementor heartbeat AJAX calls from HTML output inspection
        if (
            (class_exists(\WebCareProScanner\Kernel\RouteClassifier::class) && \WebCareProScanner\Kernel\RouteClassifier::isHeartbeatRequest())
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Route-level heartbeat exemption before output inspection
            || (isset($_REQUEST['action']) && is_string($_REQUEST['action']) && strtolower(trim(sanitize_key(wp_unslash($_REQUEST['action'])))) === 'heartbeat')
        ) {
            return false;
        }

        // Never buffer or alter file download endpoints (WooCommerce, EDD, attachments)
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        if (!empty($_GET['download_file']) || !empty($_GET['eddfile']) || !empty($_GET['wc-api'])) {
            return false;
        }

        if (($check_headers_sent && headers_sent()) || self::has_excluded_response_headers()) {
            return false;
        }

        return true;
    }

    /**
     * Legacy entrypoint kept side-effect free (registers standardized template buffer filter without opening an output buffer).
     */
    public static function start_guest_output_buffer(): void {
        if (!self::should_inspect_public_response(true)) {
            return;
        }

        if (function_exists('add_filter') && !has_filter('wp_template_enhancement_output_buffer', [__CLASS__, 'filter_template_output_buffer'])) {
            add_filter('wp_template_enhancement_output_buffer', [__CLASS__, 'filter_template_output_buffer'], 999);
        }
    }

    /**
     * Inspect public template output via WordPress core's standardized template enhancement buffer filter.
     */
    public static function filter_template_output_buffer(string $buffer): string {
        if ($buffer === '' || !self::should_inspect_public_response(false)) {
            return $buffer;
        }

        self::reset_stream_state();
        return self::filter_guest_output_buffer($buffer, PHP_OUTPUT_HANDLER_START | PHP_OUTPUT_HANDLER_FINAL);
    }

    /**
     * Optional mock/custom headers list used in testing environments.
     *
     * @var array<string>|null
     */
    public static ?array $custom_headers_list = null;

    /**
     * Determine whether active HTTP response headers mark this stream as binary,
     * attachment download, SSE, or compressed content that must not be buffered/parsed.
     */
    private static function has_excluded_response_headers(): bool {
        $active_headers = self::$custom_headers_list ?? (function_exists('headers_list') ? headers_list() : []);
        foreach ($active_headers as $header_line) {
            $hl = strtolower((string) $header_line);
            if (
                (str_contains($hl, 'content-disposition:') && str_contains($hl, 'attachment'))
                || str_contains($hl, 'content-type: text/event-stream')
                || str_contains($hl, 'content-type: application/octet-stream')
                || str_contains($hl, 'content-type: application/pdf')
                || str_contains($hl, 'content-type: application/zip')
                || str_contains($hl, 'content-type: video/')
                || str_contains($hl, 'content-type: audio/')
                || str_contains($hl, 'content-type: image/')
                || str_contains($hl, 'content-type: font/')
                || (str_contains($hl, 'content-encoding:') && (
                    str_contains($hl, 'gzip')
                    || str_contains($hl, 'br')
                    || str_contains($hl, 'deflate')
                    || str_contains($hl, 'zstd')
                ))
            ) {
                return true;
            }
        }
        return false;
    }

    /**
     * Resolve explicit policy for guest responses exceeding MAX_TOTAL_SCAN_BYTES.
     */
    private static function resolve_truncation_policy(): string {
        $strict   = false;
        $settings = class_exists('\\WebCareProScanner\\System\\SettingsManager')
            ? \WebCareProScanner\System\SettingsManager::get_settings()
            : [];
        if (is_array($settings) && !empty($settings['waf_nextgen_dlp_strict_truncation'])) {
            $strict = true;
        }

        $policy = $strict ? self::TRUNCATION_POLICY_TRUNCATE : self::TRUNCATION_POLICY_AUDIT;
        if (function_exists('apply_filters')) {
            $filtered = apply_filters('webcareproscan_dlp_truncation_policy', $policy, self::$stream_bytes_seen, self::MAX_TOTAL_SCAN_BYTES);
            if ($filtered === self::TRUNCATION_POLICY_TRUNCATE || $filtered === self::TRUNCATION_POLICY_AUDIT) {
                $policy = $filtered;
            }
        }

        return $policy;
    }

    /**
     * Record a throttled operational notice when guest response DLP inspection reaches the bounded 1 MB cap.
     */
    private static function record_truncation_notice(int $total_bytes, string $policy): void {
        if (self::$stream_truncation_logged) {
            return;
        }
        self::$stream_truncation_logged = true;

        $uri = (isset($_SERVER['REQUEST_URI']) && is_string($_SERVER['REQUEST_URI']))
            ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI']))
            : '/';
        // Use a single bounded transient key per policy so attacker-supplied query strings cannot spam wp_options rows.
        $uri_key = 'webcareproscan_dlp_trunc_' . md5($policy);

        // Throttle persistent disk logs per URI+policy while always invoking active unit test hooks immediately.
        $hook_active = class_exists('\\WebCareProScanner\\System\\AuditLogger')
            && \WebCareProScanner\System\AuditLogger::$operational_log_hook !== null;
        if (!$hook_active && function_exists('get_transient') && get_transient($uri_key)) {
            return;
        }
        if (!$hook_active && function_exists('set_transient')) {
            set_transient($uri_key, 1, 300);
        }

        if (class_exists('\\WebCareProScanner\\System\\AuditLogger')) {
            $event = $policy === self::TRUNCATION_POLICY_TRUNCATE
                ? 'dlp_stream_limit_exceeded'
                : 'dlp_stream_prefix_truncated';
            \WebCareProScanner\System\AuditLogger::log_operational($event, [
                'uri'            => substr($uri, 0, 180),
                'bytes_seen'     => $total_bytes,
                'scan_cap_bytes' => self::MAX_INSPECT_BYTES,
                'policy'         => $policy,
            ]);
        }
    }

    /**
     * Stateful multi-chunk PEM private-key redactor.
     * Enters PEM suppression on BEGIN ... PRIVATE KEY and suppresses arbitrary body bytes across
     * subsequent 64 KB output-buffer callbacks until matching END ... PRIVATE KEY arrives
     * (handling split END markers via 64-byte tail preservation and bounding unclosed blocks at 256 KB).
     */
    private static function redact_streaming_pem_stateful(string $text, bool $is_final, bool &$found_pem_leak): string {
        $found_pem_leak = false;
        $out            = '';
        $cursor         = 0;
        $len            = strlen($text);

        while ($cursor < $len) {
            if (!self::$stream_inside_pem) {
                if (preg_match(self::PEM_BEGIN_REGEX, $text, $match, PREG_OFFSET_CAPTURE, $cursor) !== 1) {
                    $out .= substr($text, $cursor);
                    break;
                }

                $begin_marker                       = $match[0][0];
                $begin_pos                          = (int) $match[0][1];
                $begin_len                          = strlen($begin_marker);
                $out                               .= substr($text, $cursor, $begin_pos - $cursor);
                $out                               .= '[REDACTED_PRIVATE_KEY_BY_WEBCARE_DLP]';
                $found_pem_leak                     = true;
                self::$stream_inside_pem            = true;
                self::$stream_pem_discard_until_end = false;
                self::$stream_pem_label             = $match[1][0];
                self::$stream_pem_bytes             = $begin_len;
                self::$stream_pem_marker_tail       = '';
                $cursor                             = $begin_pos + $begin_len;
                continue;
            }

            // Inside active PEM block: require the exact paired END label (e.g. BEGIN RSA -> END RSA)
            $expected_end = '-----END ' . self::$stream_pem_label . '-----';
            $end_pos      = strpos($text, $expected_end, $cursor);
            if ($end_pos !== false) {
                $end_len                            = strlen($expected_end);
                self::$stream_inside_pem            = false;
                self::$stream_pem_discard_until_end = false;
                self::$stream_pem_label             = '';
                self::$stream_pem_bytes             = 0;
                self::$stream_pem_marker_tail       = '';
                $found_pem_leak                     = true;
                $cursor                             = $end_pos + $end_len;
                continue;
            }

            if (!self::$stream_pem_discard_until_end) {
                self::$stream_pem_bytes += $len - $cursor;
            }
            $found_pem_leak = true;

            if ($is_final) {
                self::$stream_inside_pem            = false;
                self::$stream_pem_discard_until_end = false;
                self::$stream_pem_label             = '';
                self::$stream_pem_bytes             = 0;
                self::$stream_pem_marker_tail       = '';
                break;
            }

            // Bounded max PEM block guard: enter terminal discard-until-END suppression,
            // emit truncation marker once, and NEVER resume unredacted output while END is missing.
            if (!self::$stream_pem_discard_until_end && self::$stream_pem_bytes > self::MAX_PEM_BLOCK_BYTES) {
                self::$stream_pem_discard_until_end = true;
                $out .= '[REDACTED_UNCLOSED_PEM_TRUNCATED_BY_WEBCARE_DLP]';
            }

            // Retain only a bounded 64-byte tail to detect END markers split across chunk boundaries
            $tail_start = max($cursor, $len - self::PEM_END_MARKER_TAIL_BYTES);
            self::$stream_pem_marker_tail = substr($text, $tail_start);
            break;
        }

        return $out;
    }

    /**
     * Emit safe output prefix while withholding at most STREAM_OVERLAP_BYTES (or empty if inside PEM)
     * across non-final callbacks so secrets spanning chunk boundaries match reliably.
     */
    private static function split_or_flush_overlap(string $safe_body, bool $is_final): string {
        if ($is_final) {
            self::reset_stream_state();
            return $safe_body;
        }

        if (strlen($safe_body) > self::STREAM_OVERLAP_BYTES) {
            $emit = substr($safe_body, 0, strlen($safe_body) - self::STREAM_OVERLAP_BYTES);
            self::$stream_overlap_tail = substr($safe_body, -self::STREAM_OVERLAP_BYTES);
            return $emit;
        }

        self::$stream_overlap_tail = $safe_body;
        return '';
    }

    /**
     * Bounded streaming output buffer callback inspecting HTML/text guest responses in 64 KB chunks
     * with a 16-byte fragmented binary probe, stateful multi-chunk PEM suppression, 4 KB overlap,
     * a 256 KB inspection boundary, and explicit truncation policies.
     */
    public static function filter_guest_output_buffer(string $buffer, int $phase = PHP_OUTPUT_HANDLER_FINAL): string {
        $is_start = ($phase & PHP_OUTPUT_HANDLER_START) !== 0;
        $is_clean = ($phase & PHP_OUTPUT_HANDLER_CLEAN) !== 0;
        $is_final = ($phase & PHP_OUTPUT_HANDLER_FINAL) !== 0;

        if ($is_start && (self::$stream_bytes_seen > 0 || self::$stream_header_probe !== '')) {
            self::reset_stream_state();
        }

        // Handle ob_clean() / buffer discard cleanly without flushing stale overlap or probe fragments
        if ($is_clean && !$is_final) {
            self::reset_stream_state();
            return '';
        }

        // Fast-path passthrough once stream header has resolved as binary/compressed/attachment
        if (self::$stream_header_resolved && self::$stream_excluded_binary) {
            self::$last_inspection_state = self::STATE_EXCLUDED_BINARY_STREAM;
            if ($is_final) {
                self::reset_stream_state();
            }
            return $buffer;
        }

        // Resolve initial stream headers and up to 16-byte fragmented magic signature probe
        $working_chunk = $buffer;
        if (!self::$stream_header_resolved) {
            if (self::has_excluded_response_headers()) {
                self::$stream_header_resolved = true;
                self::$stream_excluded_binary = true;
                $working_chunk                = self::$stream_header_probe . $buffer;
                self::$stream_header_probe    = '';
                self::$last_inspection_state  = self::STATE_EXCLUDED_BINARY_STREAM;
                if ($is_final) {
                    self::reset_stream_state();
                }
                return $working_chunk;
            }

            $probe_candidate = self::$stream_header_probe . $buffer;
            if (strlen($probe_candidate) < self::HEADER_PROBE_BYTES && !$is_final) {
                self::$stream_header_probe = $probe_candidate;
                return '';
            }

            self::$stream_header_resolved = true;
            self::$stream_header_probe    = '';
            $working_chunk                = $probe_candidate;

            if (self::is_binary_magic_header($working_chunk)) {
                self::$stream_excluded_binary = true;
                self::$last_inspection_state  = self::STATE_EXCLUDED_BINARY_STREAM;
                if ($is_final) {
                    self::reset_stream_state();
                }
                return $working_chunk;
            }
        }

        $prev_bytes              = self::$stream_bytes_seen;
        self::$stream_bytes_seen += strlen($working_chunk);

        // Past the 256 KB deep-scan boundary under strict truncation: withhold uninspected tail immediately
        if ((self::$stream_prefix_truncated || $prev_bytes >= self::MAX_INSPECT_BYTES)
            && self::resolve_truncation_policy() === self::TRUNCATION_POLICY_TRUNCATE
        ) {
            self::$stream_prefix_truncated = true;
            self::record_truncation_notice(self::$stream_bytes_seen, self::TRUNCATION_POLICY_TRUNCATE);
            $emit                               = self::$stream_overlap_tail;
            self::$stream_overlap_tail          = '';
            self::$stream_inside_pem            = false;
            self::$stream_pem_discard_until_end = false;
            self::$stream_pem_label             = '';
            self::$stream_pem_marker_tail       = '';
            self::$last_inspection_state  = self::STATE_LIMIT_EXCEEDED_POLICY;
            if (!self::$stream_tail_withheld_emitted) {
                self::$stream_tail_withheld_emitted = true;
                $emit .= "\n<!-- [WebCare Pro WAF DLP: Response exceeded bounded 256 KB inspection ceiling; uninspected tail withheld] -->";
            }
            if ($is_final) {
                self::reset_stream_state();
            }
            return $emit;
        }

        $remaining = max(0, self::MAX_INSPECT_BYTES - $prev_bytes);
        $uninspected_tail = strlen($working_chunk) > $remaining ? substr($working_chunk, $remaining) : '';
        $working_chunk = substr($working_chunk, 0, $remaining);
        $final_bounded_chunk = $is_final && $uninspected_tail === '';

        // Stateful multi-chunk PEM private-key processing BEFORE bounded chunk regex scanning
        $pem_leaked = false;
        if (self::$stream_inside_pem) {
            $clean_prefix                 = self::$stream_overlap_tail;
            self::$stream_overlap_tail    = '';
            $raw_pem_input                = self::$stream_pem_marker_tail . $working_chunk;
            self::$stream_pem_marker_tail = '';
            $pem_remainder                = self::redact_streaming_pem_stateful($raw_pem_input, $final_bounded_chunk, $pem_leaked);
            if ($pem_leaked) {
                self::handle_dlp_breach('PRIVATE_CRYPTO_PEM_KEY');
            }
            // Prepend already-redacted pre-PEM suffix and proceed to normal inspection on any remainder after END
            $window = $clean_prefix . $pem_remainder;
        } else {
            $raw_window = self::$stream_overlap_tail . $working_chunk;
            self::$stream_overlap_tail = '';
            $window = self::redact_streaming_pem_stateful($raw_window, $final_bounded_chunk, $pem_leaked);
            if ($pem_leaked) {
                self::handle_dlp_breach('PRIVATE_CRYPTO_PEM_KEY');
            }
        }

        if ($prev_bytes >= self::MAX_INSPECT_BYTES) {
            self::$stream_prefix_truncated = true;
            self::record_truncation_notice(self::$stream_bytes_seen, self::TRUNCATION_POLICY_AUDIT);
            self::$last_inspection_state = self::STATE_INSPECTED_PREFIX_TRUNCATED;
            $suffix = self::$stream_inside_pem || self::$stream_pem_discard_until_end ? '' : $uninspected_tail;
            if ($is_final) {
                self::reset_stream_state();
            }
            return $window . $suffix;
        }

        if ($window === '' && $uninspected_tail === '') {
            self::$last_inspection_state = self::STATE_INSPECTED_FULL;
            if ($is_final) {
                self::reset_stream_state();
            }
            return '';
        }

        $result    = self::inspect_and_redact($window, true);
        $safe_body = $result['safe_body'];
        if (!empty($result['leaked'])) {
            self::handle_dlp_breach($result['pattern']);
        }

        $crossed_cap = (self::$stream_bytes_seen > self::MAX_INSPECT_BYTES)
            || ($result['inspection_state'] === self::STATE_INSPECTED_PREFIX_TRUNCATED);

        if ($crossed_cap) {
            self::$stream_prefix_truncated = true;
            $policy = self::resolve_truncation_policy();
            self::record_truncation_notice(self::$stream_bytes_seen, $policy);

            if ($policy === self::TRUNCATION_POLICY_TRUNCATE) {
                self::$last_inspection_state        = self::STATE_LIMIT_EXCEEDED_POLICY;
                self::$stream_tail_withheld_emitted = true;
                self::$stream_inside_pem            = false;
                self::$stream_pem_discard_until_end = false;
                self::$stream_pem_label             = '';
                self::$stream_pem_marker_tail       = '';
                $bounded_prefix = substr($safe_body, 0, min(strlen($safe_body), self::MAX_INSPECT_BYTES));
                $marker         = "\n<!-- [WebCare Pro WAF DLP: Response exceeded bounded 256 KB inspection ceiling; uninspected tail withheld] -->";
                if ($is_final) {
                    self::reset_stream_state();
                }
                return $bounded_prefix . $marker;
            }

            self::$last_inspection_state = self::STATE_INSPECTED_PREFIX_TRUNCATED;
            $suffix = self::$stream_inside_pem || self::$stream_pem_discard_until_end ? '' : $uninspected_tail;
            if ($is_final) {
                self::reset_stream_state();
            }
            return $safe_body . $suffix;
        } else {
            self::$last_inspection_state = $result['inspection_state'];
        }

        return self::split_or_flush_overlap($safe_body, $is_final);
    }

    /**
     * Identify WordPress REST discovery and route JSON Schema requests (/wp-json/,
     * registered namespace indexes, and OPTIONS schema probes) that legitimately contain
     * large schema trees on multi-plugin sites while still requiring full DLP redaction.
     */
    private static function is_rest_discovery_schema_request(mixed $request, mixed $server, mixed $data): bool {
        $method = (is_object($request) && method_exists($request, 'get_method'))
            ? strtoupper((string) $request->get_method())
            : 'GET';
        $route = (is_object($request) && method_exists($request, 'get_route'))
            ? (string) $request->get_route()
            : '';

        if ($method === 'OPTIONS') {
            return true;
        }

        if ($method !== 'GET' && $method !== 'HEAD') {
            return false;
        }

        if ($route === '/') {
            return true;
        }

        $trimmed = trim($route, '/');
        if ($trimmed === '') {
            return false;
        }

        if (is_object($server) && method_exists($server, 'get_namespaces')) {
            if (in_array($trimmed, (array) $server->get_namespaces(), true)) {
                return true;
            }
        }

        if (
            is_array($data)
            && isset($data['namespace'], $data['routes'])
            && is_string($data['namespace'])
            && trim($data['namespace'], '/') === $trimmed
            && is_array($data['routes'])
            && array_diff(array_keys($data), ['namespace', 'routes', '_links']) === []
        ) {
            return true;
        }

        return false;
    }

    /**
     * Filter REST API responses for unauthenticated callers.
     * Scans and redacts object properties recursively while preserving JSON response format.
     *
     * @param mixed            $result
     * @param \WP_REST_Server  $server
     * @param \WP_REST_Request $request
     * @return mixed
     */
    public static function filter_rest_response($result, $server, $request) {
        if (self::is_dlp_disabled() || is_user_logged_in() || (defined('WP_CLI') && WP_CLI)) {
            return $result;
        }
        if ($result instanceof \WP_REST_Response) {
            $route = method_exists($request, 'get_route') ? (string) $request->get_route() : '';
            if (strpos($route, '/webcare-pro-security/') === 0) {
                return $result;
            }
            $data            = $result->get_data();
            $is_discovery    = self::is_rest_discovery_schema_request($request, $server, $data);
            $max_depth       = $is_discovery ? self::MAX_DISCOVERY_RECURSION_DEPTH : self::MAX_RECURSION_DEPTH;
            $max_nodes       = $is_discovery ? self::MAX_DISCOVERY_RECURSION_NODES : self::MAX_RECURSION_NODES;
            $has_leak        = false;
            $matched_pattern = '';
            $nodes           = 0;
            $visited         = [];
            $max_depth_seen  = 0;

            try {
                $clean_data = self::redact_data_recursive(
                    $data,
                    $has_leak,
                    $matched_pattern,
                    0,
                    $nodes,
                    $visited,
                    $max_depth_seen,
                    $max_depth,
                    $max_nodes
                );
                if ($has_leak) {
                    self::handle_dlp_breach($matched_pattern);
                    $result->set_data($clean_data);
                }
            } catch (\Throwable $e) {
                self::$last_inspection_state = self::STATE_LIMIT_EXCEEDED_POLICY;
                $code = $e->getCode();
                $failure_type = match ($code) {
                    1001    => 'depth_limit',
                    1002    => 'node_budget',
                    1003    => 'circular_reference',
                    default => 'unexpected_error',
                };

                // Fallback string matching if exception code wasn't set or custom throw
                if ($failure_type === 'unexpected_error') {
                    $msg = $e->getMessage();
                    if (str_contains($msg, 'depth')) {
                        $failure_type = 'depth_limit';
                    } elseif (str_contains($msg, 'nodes') || str_contains($msg, 'node budget')) {
                        $failure_type = 'node_budget';
                    } elseif (str_contains($msg, 'Circular reference')) {
                        $failure_type = 'circular_reference';
                    }
                }

                $sanitized_route = sanitize_text_field(substr($route, 0, 160));

                if (class_exists('\\WebCareProScanner\\System\\AuditLogger')) {
                    try {
                        \WebCareProScanner\System\AuditLogger::log_operational('dlp_inspection_limit_exceeded', [
                            'failure_type'   => $failure_type,
                            'route'          => $sanitized_route,
                            'nodes_visited'  => $nodes,
                            'max_depth_seen' => $max_depth_seen,
                        ]);
                    } catch (\Throwable $logging_error) {
                        // Never allow diagnostic logging failure to abort the fail-closed 503 response.
                    }
                }

                return new \WP_REST_Response([
                    'code'    => 'webcare_dlp_inspection_unavailable',
                    'message' => 'The response could not be safely inspected.',
                ], 503);
            }
        }
        return $result;
    }

    /**
     * Log redacted DLP incident without viewer IP auto-banning.
     */
    private static function handle_dlp_breach(string $pattern): void {
        $ip     = class_exists(FirewallEngine::class) ? FirewallEngine::get_client_ip() : '127.0.0.1';
        $uri    = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '';
        $reason = sprintf('Outbound DLP neutralized secret exfiltration (%s) on response [INLINE REDACTED].', $pattern);

        $events = get_option(self::OPTION_EVENTS, []);
        if (!is_array($events)) {
            $events = [];
        }
        array_unshift($events, [
            'timestamp' => time(),
            'ip'        => sanitize_text_field($ip),
            'pattern'   => sanitize_key($pattern),
            'uri'       => sanitize_text_field(substr($uri, 0, 160)),
        ]);
        if (count($events) > 50) {
            $events = array_slice($events, 0, 50);
        }
        RuntimeSqlRaspEngine::update_internal_option(self::OPTION_EVENTS, $events, false);

        if (class_exists(FirewallEngine::class)) {
            FirewallEngine::log_incident([
                'id'          => 'WAF-DLP-EXFILTRATION-BLOCKED',
                'name'        => 'Outbound Response DLP Sentinel',
                'category'    => 'Next-Gen Response DLP',
                'description' => $reason,
                'match_type'  => $pattern,
                'match_value' => $pattern,
                'payload'     => 'URI: ' . $uri . ' | Token neutralized via inline redaction.',
            ], 'detected');
        }
    }
}
