<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall;

use WebCareProScanner\Firewall\Core\ClientIpResolver;
use WebCareProScanner\Security\SecretVault;
use WebCareProScanner\System\AuditLogger;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Universal Smart Form Armor & Anti-Spam Defense Engine.
 *
 * Provides enterprise-grade, zero-friction protection against automated browsers,
 * headless scraping bots, and high-velocity spam floods across all form ecosystems:
 * - Elementor Pro Forms
 * - Contact Form 7 (CF7)
 * - WPForms (Lite & Pro)
 * - Fluent Forms
 * - Gravity Forms
 * - Formidable Forms
 * - Ninja Forms
 * - WooCommerce Customer Reviews & Account Registration
 * - WordPress Native Comments
 */
class FormSpamProtectionEngine {

    const OPTION_STATS              = 'webcareproscan_form_spam_stats';
    const OPTION_QUARANTINE         = 'webcareproscan_form_quarantine';
    const TRANSIENT_IP_FLOOD        = 'webcareproscan_form_flood_';
    const TRANSIENT_CAMPAIGN_PREFIX = 'webcareproscan_fcamp_';
    const HONEYPOT_SESSION_SALT     = 'webcareproscan_hp_salt';
    const QUARANTINE_TTL_SECONDS    = 1209600; // 14 days recoverable quarantine retention
    const QUARANTINE_MAX_ENTRIES    = 200;
    const CAMPAIGN_WINDOW_SECONDS          = 3600;
    const CAMPAIGN_DISTINCT_NETS           = 3;
    const SSR_TOKEN_NETWORK_WINDOW_SECONDS = 900;
    const SSR_TOKEN_NETWORK_BURST_LIMIT    = 20;

    /** @var array<string, mixed>|null Last shadow-drop disposition observed in current PHP request */
    public static ?array $last_shadow_drop_disposition = null;

    /**
     * Common high-confidence spam dictionary patterns.
     */
    const SPAM_PATTERNS = [
        '/\b(crypto(currency)?\s+trading|bitcoin\s+(investment|profit|doubler)|binance\s+signals)\b/i',
        '/\b(whatsapp\s+trading\s+group|telegram\s+signals\s+channel|forex\s+guaranteed)\b/i',
        '/\b(seo\s+backlinks\s+package|first\s+page\s+of\s+google|guest\s+post\s+service)\b/i',
        '/\b(viagra|cialis|levitra|phentermine|tramadol|casino\s+online|slot\s+gacor)\b/i',
        '/\b(hack(ing)?\s+service|darkweb|ddos\s+service)\b/i',
        '/\[url=[^\]]+\]/i', // BBCode spam syntax
        '/<a\s+[^>]*href=[\'"][^\'"]*[\'"][^>]*>/i', // Raw HTML anchors disguised in plain message boxes
    ];

    /**
     * Initialize form anti-spam hooks across all WordPress form providers.
     */
    public static function init(): void {
        if (class_exists('\\WebCareProScanner\\System\\SettingsManager')) {
            $global_waf = \WebCareProScanner\System\SettingsManager::get_settings();
            if (
                (isset($global_waf['waf_enabled']) && !$global_waf['waf_enabled'])
                || strtolower(trim((string) ($global_waf['waf_mode'] ?? 'enabled'))) === 'disabled'
            ) {
                return;
            }
        }

        $settings = self::get_settings();
        if (empty($settings['form_spam_protection_enabled'])) {
            return;
        }

        // 1. Frontend Asset Enqueue & Lazy Cache-Safe Token Minting Endpoints + No-JS SSR Hidden Field Rendering
        add_action('wp_enqueue_scripts', [__CLASS__, 'enqueue_frontend_armor']);
        add_action('login_enqueue_scripts', [__CLASS__, 'enqueue_frontend_armor']);
        add_action('rest_api_init', [__CLASS__, 'register_rest_routes']);
        add_action('wp_ajax_webcare_form_token', [__CLASS__, 'ajax_mint_form_token']);
        add_action('wp_ajax_nopriv_webcare_form_token', [__CLASS__, 'ajax_mint_form_token']);

        // No-JS accessible SSR form token hooks across supported form plugins & WordPress native surfaces
        add_filter('wpcf7_form_hidden_fields', [__CLASS__, 'filter_cf7_hidden_fields'], 10, 1);
        add_action('wpforms_frontend_output', [__CLASS__, 'render_form_hidden_fields'], 20, 0);
        add_action('fluentform/rendering_form', [__CLASS__, 'render_form_hidden_fields'], 20, 0);
        add_filter('gform_form_tag', [__CLASS__, 'inject_token_into_form_tag'], 10, 1);
        add_action('frm_entry_form', [__CLASS__, 'render_form_hidden_fields'], 20, 0);
        add_action('elementor_pro/forms/render/form', [__CLASS__, 'render_form_hidden_fields'], 20, 0);
        add_action('comment_form_top', [__CLASS__, 'render_form_hidden_fields'], 20, 0);
        add_action('register_form', [__CLASS__, 'render_form_hidden_fields'], 20, 0);
        add_action('woocommerce_register_form_end', [__CLASS__, 'render_form_hidden_fields'], 20, 0);

        // 2. Elementor Pro Forms Interception
        add_action('elementor_pro/forms/validation', [__CLASS__, 'validate_elementor_form'], 10, 2);

        // 3. Contact Form 7 Interception (wpcf7_spam receives bool + WPCF7_Submission)
        add_filter('wpcf7_spam', [__CLASS__, 'validate_cf7_form'], 10, 2);

        // 4. WPForms Interception
        add_filter('wpforms_process_before_filter', [__CLASS__, 'validate_wpforms_form'], 10, 2);

        // 5. Fluent Forms Interception
        add_filter('fluentform/before_insert_submission', [__CLASS__, 'validate_fluent_form'], 10, 3);

        // 6. Gravity Forms Interception
        add_filter('gform_validation', [__CLASS__, 'validate_gravity_form'], 10, 1);

        // 7. Formidable Forms Interception
        add_filter('frm_validate_entry', [__CLASS__, 'validate_formidable_form'], 10, 2);

        // 8. Ninja Forms Interception
        add_filter('ninja_forms_submit_data', [__CLASS__, 'validate_ninja_form'], 10, 1);

        // 9. WordPress Native Comments & WooCommerce Reviews
        add_filter('preprocess_comment', [__CLASS__, 'validate_comment_submission'], 1, 1);

        // 10. WordPress Native & WooCommerce Registration Errors
        add_filter('registration_errors', [__CLASS__, 'validate_wp_registration'], 10, 3);
        add_filter('woocommerce_process_registration_errors', [__CLASS__, 'validate_woo_registration'], 10, 4);
    }

    /**
     * Get Form Spam Protection configuration settings.
     *
     * @return array
     */
    public static function get_settings(): array {
        if (class_exists('\\WebCareProScanner\\System\\SettingsManager')) {
            $main_settings = \WebCareProScanner\System\SettingsManager::get_settings();
        } else {
            $main_settings = [];
        }

        return [
            'form_spam_protection_enabled'         => !empty($main_settings['form_spam_protection_enabled']),
            'form_block_headless_browsers'         => !empty($main_settings['form_block_headless_browsers'] ?? true),
            'form_honeypot_enabled'                => !empty($main_settings['form_honeypot_enabled'] ?? true),
            'form_speed_gate_enabled'              => !empty($main_settings['form_speed_gate_enabled'] ?? true),
            'form_min_interaction_seconds'         => (int) ($main_settings['form_min_interaction_seconds'] ?? 1),
            'form_flood_limit_enabled'             => !empty($main_settings['form_flood_limit_enabled'] ?? true),
            'form_max_submits_per_window'          => (int) ($main_settings['form_max_submits_per_window'] ?? 15),
            'form_flood_window_minutes'            => (int) ($main_settings['form_flood_window_minutes'] ?? 10),
            'form_content_filtering'               => !empty($main_settings['form_content_filtering'] ?? true),
            'form_max_urls_allowed'                => (int) ($main_settings['form_max_urls_allowed'] ?? 2),
            'form_campaign_fingerprinting_enabled' => !empty($main_settings['form_campaign_fingerprinting_enabled'] ?? true),
            'form_quarantine_enabled'              => !empty($main_settings['form_quarantine_enabled'] ?? true),
            'form_shadow_drop_campaigns'           => !empty($main_settings['form_shadow_drop_campaigns']),
        ];
    }

    /**
     * Get dynamic polymorphic honeypot field name for a UTC day offset.
     * Generates a stable key without revealing predictable names.
     *
     * @param int $offset_seconds Offset from current time (e.g. -86400 for yesterday UTC).
     * @return string
     */
    public static function get_honeypot_field_name(int $offset_seconds = 0): string {
        $salt = get_option(self::HONEYPOT_SESSION_SALT);
        if (!$salt || strlen($salt) < 16) {
            $salt = wp_generate_password(24, false);
            NextGen\RuntimeSqlRaspEngine::update_internal_option(self::HONEYPOT_SESSION_SALT, $salt, false);
        }
        $day_key = gmdate('Ymd', time() + $offset_seconds);
        return 'webcare_hp_' . substr(hash_hmac('sha256', $day_key . '|' . $salt, 'webcare_form_salt'), 0, 8);
    }

    /**
     * Get today's and yesterday's UTC honeypot field names so full-page caches
     * spanning UTC midnight stay protected without false positives.
     *
     * @return list<string>
     */
    public static function get_honeypot_field_names(): array {
        return array_values(array_unique([
            self::get_honeypot_field_name(0),
            self::get_honeypot_field_name(-86400),
        ]));
    }

    /**
     * Derive a domain-separated HMAC-SHA256 signing key for public form time-gate tokens.
     * Never exposes raw SecretVault ciphertext prefixes in public HTML responses.
     */
    private static function get_time_gate_hmac_key(): string {
        $master = '';
        if (class_exists(SecretVault::class)) {
            $master = SecretVault::get_key();
        }
        if ($master === '' && function_exists('wp_salt')) {
            $master = (string) wp_salt('nonce');
        }
        if ($master === '' && defined('AUTH_KEY')) {
            $master = (string) AUTH_KEY;
        }
        return hash_hmac('sha256', 'webcare_form_time_gate_v1', $master !== '' ? $master : 'webcare_form_gate_key');
    }

    /**
     * Generate an authenticated, cache-safe cryptographic time-gate token.
     * Uses domain-separated HMAC-SHA256 (`wctg1.<b64url>.<sig>`) without embedding
     * visitor IP addresses or Vault ciphertext prefixes into public HTML pages.
     *
     * @param bool $lazy True when minted via on-demand REST/AJAX endpoint (1h TTL).
     * @return string
     */
    public static function generate_time_gate_token(bool $lazy = false): string {
        $payload = time() . '|' . bin2hex(random_bytes(8));
        if ($lazy) {
            $payload .= '|lazy';
        }
        $b64     = rtrim(strtr(base64_encode($payload), '+/', '-_'), '=');
        $sig     = hash_hmac('sha256', $payload, self::get_time_gate_hmac_key());
        return 'wctg1.' . $b64 . '.' . $sig;
    }

    /**
     * Verify a cryptographic time-gate token and return its decoded `timestamp|nonce` payload.
     * Supports both `wctg1.` HMAC tokens and legacy `SecretVault` encrypted tokens on cached pages.
     *
     * @param string $raw_token
     * @return string|false
     */
    public static function verify_time_gate_token(string $raw_token): string|false {
        if (str_starts_with($raw_token, 'wctg1.')) {
            $parts = explode('.', $raw_token, 3);
            if (count($parts) !== 3 || $parts[1] === '' || !preg_match('/^[a-f0-9]{64}$/', $parts[2])) {
                return false;
            }
            $padded  = strtr($parts[1], '-_', '+/');
            $rem     = strlen($padded) % 4;
            if ($rem > 0) {
                $padded .= str_repeat('=', 4 - $rem);
            }
            $decoded = base64_decode($padded, true);
            if (!is_string($decoded) || !str_contains($decoded, '|')) {
                return false;
            }
            $expected_sig = hash_hmac('sha256', $decoded, self::get_time_gate_hmac_key());
            if (!hash_equals($expected_sig, $parts[2])) {
                return false;
            }
            return $decoded;
        }

        if (class_exists(SecretVault::class) && SecretVault::is_encrypted($raw_token)) {
            $decrypted = SecretVault::decrypt($raw_token);
            return (is_string($decrypted) && str_contains($decrypted, '|')) ? $decrypted : false;
        }

        return false;
    }

    /**
     * Register public lazy form-token REST route for cached pages.
     */
    public static function register_rest_routes(): void {
        if (!function_exists('register_rest_route')) {
            return;
        }
        register_rest_route('webcare-pro-security/v1', '/form-token', [
            'methods'             => ['GET', 'POST'],
            'callback'            => [__CLASS__, 'rest_mint_form_token'],
            'permission_callback' => '__return_true',
        ]);
    }

    /**
     * Generate an on-demand single-use lazy form token payload with atomic velocity capping.
     *
     * @return array<string, int|string>|\WP_Error
     */
    public static function mint_lazy_token_payload(): array|\WP_Error {
        $client_ip = self::get_client_ip();
        if (class_exists(AdaptiveRateLimiter::class) && method_exists(AdaptiveRateLimiter::class, 'check_bucket_velocity')) {
            $vel = AdaptiveRateLimiter::check_bucket_velocity('form_token_mint', $client_ip, 60, 60);
            if (empty($vel['allowed'])) {
                return new \WP_Error(
                    'webcare_form_token_rate_limited',
                    __('Too many security token requests. Please wait a moment and try again.', 'webcare-pro-security'),
                    ['status' => 429]
                );
            }
        }

        return [
            'token'  => self::generate_time_gate_token(true),
            'hpName' => self::get_honeypot_field_name(),
            'ttl'    => 3600,
        ];
    }

    /**
     * REST callback returning an uncached single-use lazy form token.
     */
    public static function rest_mint_form_token($request = null) {
        $payload = self::mint_lazy_token_payload();
        if (is_wp_error($payload)) {
            return $payload;
        }
        if (class_exists('\WP_REST_Response')) {
            $response = new \WP_REST_Response($payload, 200);
            if (method_exists($response, 'header')) {
                $response->header('Cache-Control', 'no-store, no-cache, must-revalidate, private');
                $response->header('Pragma', 'no-cache');
            }
            return $response;
        }
        return function_exists('rest_ensure_response') ? rest_ensure_response($payload) : $payload;
    }

    /**
     * Admin-AJAX fallback for sites where REST routes are restricted or disabled.
     */
    public static function ajax_mint_form_token(): void {
        if (function_exists('nocache_headers')) {
            nocache_headers();
        }
        if (!headers_sent()) {
            header('Cache-Control: no-store, no-cache, must-revalidate, private');
        }
        $payload = self::mint_lazy_token_payload();
        if (is_wp_error($payload)) {
            wp_send_json_error(['message' => $payload->get_error_message()], 429);
        }
        wp_send_json_success($payload);
    }

    /**
     * Enqueue the lightweight frontend Form Armor micro-script.
     */
    public static function enqueue_frontend_armor(): void {
        $settings = self::get_settings();
        if (empty($settings['form_spam_protection_enabled'])) {
            return;
        }

        $hp_name = self::get_honeypot_field_name();
        $token   = self::generate_time_gate_token(false);

        $config = [
            'hpName'  => $hp_name,
            'token'   => $token,
            'gate'    => $settings['form_speed_gate_enabled'],
            'restUrl' => function_exists('rest_url') ? esc_url_raw(rest_url('webcare-pro-security/v1/form-token')) : '',
            'ajaxUrl' => function_exists('admin_url') ? esc_url_raw(admin_url('admin-ajax.php?action=webcare_form_token')) : '',
        ];

        // Inline script to avoid an extra render-blocking HTTP request
        $js = self::get_inline_armor_script($config);
        wp_register_script('webcare-form-armor', false, [], WEBCAREPROSCAN_VERSION, true);
        wp_enqueue_script('webcare-form-armor');
        wp_add_inline_script('webcare-form-armor', $js);
    }

    /**
     * Output server-rendered SSR time-gate and honeypot hidden inputs so visitors with JavaScript
     * disabled or blocked lazy-token fetches can still submit legitimate forms.
     */
    public static function render_form_hidden_fields(): void {
        $settings = self::get_settings();
        if (empty($settings['form_spam_protection_enabled'])) {
            return;
        }
        static $cached_ssr_token = null;
        if ($cached_ssr_token === null) {
            $cached_ssr_token = self::generate_time_gate_token(false);
        }
        $hp_name = self::get_honeypot_field_name();

        echo '<span class="webcare-ssr-armor" style="position:absolute!important;left:-9999px!important;top:-9999px!important;height:0!important;width:0!important;overflow:hidden!important;opacity:0!important;" aria-hidden="true">';
        echo '<input type="hidden" name="webcare_time_gate" value="' . esc_attr($cached_ssr_token) . '" />';
        echo '<input type="text" name="' . esc_attr($hp_name) . '" value="" tabindex="-1" autocomplete="new-password" data-webcare-hp="1" />';
        echo '</span>';
    }

    /**
     * Add server-rendered time-gate token into Contact Form 7 hidden fields for no-JS support.
     *
     * @param mixed $fields
     * @return array<string, mixed>
     */
    public static function filter_cf7_hidden_fields(mixed $fields): array {
        $arr = is_array($fields) ? $fields : [];
        $settings = self::get_settings();
        if (!empty($settings['form_spam_protection_enabled'])) {
            $arr['webcare_time_gate'] = self::generate_time_gate_token(false);
        }
        return $arr;
    }

    /**
     * Inject server-rendered time-gate input right after Gravity Forms `<form>` tag for no-JS support.
     */
    public static function inject_token_into_form_tag(string $form_tag): string {
        $settings = self::get_settings();
        if (empty($settings['form_spam_protection_enabled'])) {
            return $form_tag;
        }
        $token = self::generate_time_gate_token(false);
        return $form_tag . '<input type="hidden" name="webcare_time_gate" value="' . esc_attr($token) . '" />';
    }

    /**
     * Generates the zero-dependency client-side human telemetry and injection script.
     *
     * @param array $config
     * @return string
     */
    private static function get_inline_armor_script(array $config): string {
        $json = wp_json_encode($config);
        $lines = [
            '(function(){',
            '  if (window.__webcareFormArmorActive) return;',
            '  window.__webcareFormArmorActive = true;',
            '  var cfg = ' . $json . ';',
            '  var startTime = Date.now();',
            '  var entropy = 0;',
            '  var lazyPending = false;',
            '  var lazyFetched = false;',
            '  var lazyFetchedAt = 0;',
            '  function countEntropy() {',
            '    entropy++;',
            '    if (!lazyFetched && !lazyPending && document.querySelector("form[data-webcare-armored=\'1\']")) {',
            '      refreshLazyToken(false);',
            '    }',
            '  }',
            '  ["mousemove","touchstart","keydown","scroll","focus","input","change","pointerdown"].forEach(function(evt){',
            '    window.addEventListener(evt, countEntropy, {passive: true, capture: true});',
            '  });',
            '  function applyTokenPayload(data) {',
            '    if (!data || typeof data.token !== "string" || !data.token) return;',
            '    cfg.token = data.token;',
            '    if (typeof data.hpName === "string" && data.hpName) cfg.hpName = data.hpName;',
            '    lazyFetched = true;',
            '    lazyFetchedAt = Date.now();',
            '    var forms = document.querySelectorAll("form[data-webcare-armored=\'1\']");',
            '    for (var i = 0; i < forms.length; i++) {',
            '      var tok = forms[i].querySelector("input[name=\'webcare_time_gate\']");',
            '      if (tok) tok.value = cfg.token;',
            '      var hp = forms[i].querySelector("input[data-webcare-hp=\'1\']");',
            '      if (hp && cfg.hpName) hp.name = cfg.hpName;',
            '    }',
            '  }',
            '  function fetchFromUrl(url, onOk, onErr) {',
            '    if (!url || typeof window.fetch !== "function") { onErr(); return; }',
            '    window.fetch(url, { method: "POST", credentials: "same-origin", headers: { "Accept": "application/json" } })',
            '      .then(function(r){ if (!r.ok) throw new Error("http"); return r.json(); })',
            '      .then(function(j){',
            '        var payload = (j && j.success && j.data) ? j.data : j;',
            '        if (payload && payload.token) { onOk(payload); } else { onErr(); }',
            '      })',
            '      .catch(function(){ onErr(); });',
            '  }',
            '  function refreshLazyToken(force) {',
            '    if (!cfg.gate) return;',
            '    if (!force && lazyFetched && (Date.now() - lazyFetchedAt) < 3000000) return;',
            '    if (lazyPending) return;',
            '    lazyPending = true;',
            '    var done = function() { lazyPending = false; };',
            '    fetchFromUrl(cfg.restUrl, function(p){ applyTokenPayload(p); done(); }, function(){',
            '      fetchFromUrl(cfg.ajaxUrl, function(p){ applyTokenPayload(p); done(); }, done);',
            '    });',
            '  }',
            '  function injectArmor(form) {',
            '    if (form.getAttribute("data-webcare-armored")) return;',
            '    var method = (form.getAttribute("method") || "GET").toUpperCase();',
            '    if (method !== "POST") return;',
            '    if (form.getAttribute("role") === "search") return;',
            '    if (form.classList && (',
            '      form.classList.contains("woocommerce-checkout") ||',
            '      form.classList.contains("checkout") ||',
            '      form.classList.contains("woocommerce-cart-form") ||',
            '      form.classList.contains("woocommerce-ordering") ||',
            '      form.classList.contains("wc-block-checkout__form") ||',
            '      form.classList.contains("wc-block-components-form")',
            '    )) return;',
            '    if (form.closest && form.closest(".wp-block-woocommerce-checkout, .wp-block-woocommerce-cart, .wc-block-checkout, .widget_product_search, .woocommerce-widget-layered-nav")) return;',
            '    form.setAttribute("data-webcare-armored", "1");',
            '    var existingHp = form.querySelector("input[data-webcare-hp=\'1\']");',
            '    if (!existingHp) {',
            '      var hpWrap = document.createElement("div");',
            '      hpWrap.style.cssText = "position:absolute!important;left:-9999px!important;top:-9999px!important;opacity:0!important;height:0!important;width:0!important;overflow:hidden!important;pointer-events:none!important;";',
            '      hpWrap.setAttribute("aria-hidden", "true");',
            '      hpWrap.setAttribute("tabindex", "-1");',
            '      var hpInput = document.createElement("input");',
            '      hpInput.type = "text";',
            '      hpInput.name = cfg.hpName;',
            '      hpInput.value = "";',
            '      hpInput.autocomplete = "new-password";',
            '      hpInput.setAttribute("data-webcare-hp", "1");',
            '      hpInput.setAttribute("data-1p-ignore", "true");',
            '      hpInput.setAttribute("data-lpignore", "true");',
            '      hpInput.setAttribute("data-bwignore", "true");',
            '      hpInput.setAttribute("data-form-type", "other");',
            '      hpInput.tabIndex = -1;',
            '      hpWrap.appendChild(hpInput);',
            '      form.appendChild(hpWrap);',
            '    }',
            '    var tokenInput = form.querySelector("input[name=\'webcare_time_gate\']");',
            '    if (!tokenInput) {',
            '      tokenInput = document.createElement("input");',
            '      tokenInput.type = "hidden";',
            '      tokenInput.name = "webcare_time_gate";',
            '      form.appendChild(tokenInput);',
            '    }',
            '    if (!tokenInput.value || lazyFetched) {',
            '      tokenInput.value = cfg.token;',
            '    }',
            '    var entropyInput = document.createElement("input");',
            '    entropyInput.type = "hidden";',
            '    entropyInput.name = "webcare_human_telemetry";',
            '    form.appendChild(entropyInput);',
            '    form.addEventListener("focusin", function(){ refreshLazyToken(false); }, {passive: true});',
            '    form.addEventListener("pointerdown", function(){ refreshLazyToken(false); }, {passive: true});',
            '    form.addEventListener("input", function(){ refreshLazyToken(false); }, {passive: true});',
            '    form.addEventListener("submit", function() {',
            '      var isWebDriver = navigator.webdriver === true || !!window.callPhantom || !!window._phantom || !!window.__nightmare;',
            '      var clientTimeDelta = Math.floor((Date.now() - startTime) / 1000);',
            '      var payload = {',
            '        webdriver: isWebDriver,',
            '        entropy: entropy,',
            '        delta: clientTimeDelta,',
            '        screen: [window.screen.width, window.screen.height].join("x")',
            '      };',
            '      try {',
            '        entropyInput.value = btoa(JSON.stringify(payload));',
            '      } catch(e) {',
            '        entropyInput.value = "fallback";',
            '      }',
            '      setTimeout(function(){ lazyFetched = false; refreshLazyToken(true); }, 1200);',
            '    });',
            '  }',
            '  ["wpcf7mailsent","wpcf7invalid","wpcf7spam","wpformsAjaxSubmitSuccess"].forEach(function(evt){',
            '    document.addEventListener(evt, function(){ lazyFetched = false; refreshLazyToken(true); }, {passive: true});',
            '  });',
            '  function scanForms() {',
            '    var forms = document.querySelectorAll("form");',
            '    var found = false;',
            '    for (var i = 0; i < forms.length; i++) {',
            '      injectArmor(forms[i]);',
            '      if (forms[i].getAttribute("data-webcare-armored") === "1") found = true;',
            '    }',
            '    if (found && !lazyFetched && !lazyPending) {',
            '      refreshLazyToken(false);',
            '    }',
            '  }',
            '  if (document.readyState === "loading") {',
            '    document.addEventListener("DOMContentLoaded", scanForms);',
            '  } else {',
            '    scanForms();',
            '  }',
            '  setInterval(scanForms, 2500);',
            '})();'
        ];
        return implode("\n", $lines);
    }

    /**
     * Inspect incoming submission data against all active defense tiers.
     *
     * @param array  $request_data Combined $_POST / request parameters
     * @param string $form_source  Name of the submitting engine (e.g. 'Elementor', 'CF7')
     * @return true|\WP_Error
     */
    public static function evaluate_submission(array $request_data, string $form_source = 'General') {
        $settings = self::get_settings();
        if (empty($settings['form_spam_protection_enabled'])) {
            return true;
        }

        $client_ip = self::get_client_ip();
        $has_pow_clearance = self::has_pow_clearance($client_ip);
        $is_customer_registration = $form_source === 'WooCommerce Registration';

        // Tier 0: Authenticated Administrators are immune from anti-spam friction
        if (function_exists('current_user_can') && current_user_can('manage_options')) {
            return true;
        }

        // Tier 0.5: IP Whitelist Check
        // Whitelisted IPs bypass Honeypot form field rejection, but their incident telemetry is strictly recorded in WAF logs
        $is_whitelisted = false;
        if (class_exists('\\WebCareProScanner\\Firewall\\FirewallEngine')) {
            $waf_settings = \WebCareProScanner\System\SettingsManager::get_settings();
            $is_whitelisted = \WebCareProScanner\Firewall\FirewallEngine::is_ip_whitelisted($client_ip, $waf_settings['waf_whitelisted_ips'] ?? '');
        }

        // Tier 1: Dynamic Polymorphic Honeypot Verification (today + yesterday UTC for midnight cache safety)
        if (!empty($settings['form_honeypot_enabled'])) {
            foreach (self::get_honeypot_field_names() as $hp_name) {
                $decoy_value = $request_data[$hp_name] ?? '';
                if (is_scalar($decoy_value) && trim((string) $decoy_value) !== '') {
                    if ($is_customer_registration) {
                        // A single filled decoy may come from browser autofill.
                        break;
                    }

                    if ($is_whitelisted) {
                        self::record_spam_drop('honeypot_tripped_bypassed', $form_source, $client_ip);

                        if (class_exists('\\WebCareProScanner\\Firewall\\FirewallEngine')) {
                            \WebCareProScanner\Firewall\FirewallEngine::log_incident([
                                'id'          => 'WAF-FORM-HONEYPOT-BYPASS',
                                'name'        => 'Form Honeypot Decoy Tripped (Whitelist Bypass)',
                                'category'    => 'Form Spam Shield',
                                'description' => sprintf('Whitelisted IP submitted value into hidden honeypot decoy on %s form [Bypassed via IP Whitelist].', esc_html($form_source)),
                                'match_type'  => 'Honeypot Decoy',
                                'match_value' => $hp_name,
                                'payload'     => "Decoy field filled on {$form_source}",
                            ], 'bypassed');
                        }
                    } else {
                        self::record_spam_drop('honeypot_tripped', $form_source, $client_ip);

                        if (class_exists('\\WebCareProScanner\\Firewall\\FirewallEngine')) {
                            \WebCareProScanner\Firewall\FirewallEngine::log_incident([
                                'id'          => 'WAF-FORM-HONEYPOT-BLOCKED',
                                'name'        => 'Form Honeypot Decoy Tripped',
                                'category'    => 'Form Spam Shield',
                                'description' => sprintf('Automated submission rejected. Hidden honeypot decoy filled on %s form.', esc_html($form_source)),
                                'match_type'  => 'Honeypot Decoy',
                                'match_value' => $hp_name,
                                'payload'     => "Decoy field filled on {$form_source}",
                            ], 'blocked');
                        }

                        return new \WP_Error('webcare_spam_honeypot', __('Spam submission rejected. Automated bot decoy triggered.', 'webcare-pro-security'));
                    }
                    break;
                }
            }
        }

        // Tier 2: Headless Browser & Automated Tool Fingerprinting
        $decoded_telemetry = null;
        if (isset($request_data['webcare_human_telemetry']) && is_string($request_data['webcare_human_telemetry']) && strlen($request_data['webcare_human_telemetry']) <= 2048) {
            $raw_telemetry = sanitize_text_field(wp_unslash($request_data['webcare_human_telemetry']));
            if ($raw_telemetry !== '') {
                $maybe_decoded = base64_decode($raw_telemetry, true);
                if (is_string($maybe_decoded)) {
                    $parsed_telemetry = json_decode($maybe_decoded, true);
                    if (is_array($parsed_telemetry)) {
                        $decoded_telemetry = $parsed_telemetry;
                    }
                }
            }
        }

        if (!empty($settings['form_block_headless_browsers']) && is_array($decoded_telemetry)) {
            if (!empty($decoded_telemetry['webdriver'])) {
                self::record_spam_drop('headless_webdriver_detected', $form_source, $client_ip);
                return new \WP_Error('webcare_spam_webdriver', __('Automated browser software detected. Submission denied.', 'webcare-pro-security'));
            }
            if (
                !$has_pow_clearance
                && isset($decoded_telemetry['entropy'])
                && (int) $decoded_telemetry['entropy'] === 0
                && isset($decoded_telemetry['delta'])
                && (int) $decoded_telemetry['delta'] < 2
            ) {
                self::record_spam_drop('zero_entropy_automation', $form_source, $client_ip);
                return new \WP_Error('webcare_spam_zero_entropy', __('Automated form interaction detected.', 'webcare-pro-security'));
            }
        }

        // Tier 3: Cryptographic Single-Use Speed-Gate & Timing Verification (all hooked form providers)
        $is_unverified_cf = class_exists(ClientIpResolver::class) && ClientIpResolver::is_unverified_cloudflare_peer($client_ip);
        $shopper_scope    = ($is_unverified_cf && class_exists(\WebCareProScanner\Firewall\Core\CommerceSessionGuard::class))
            ? \WebCareProScanner\Firewall\Core\CommerceSessionGuard::get_verified_shopper_identity_key()
            : '';
        $pow_scope        = $has_pow_clearance ? self::get_pow_clearance_scope($client_ip) : '';

        $token_elapsed = null;
        if (!empty($settings['form_speed_gate_enabled']) && !$is_customer_registration) {
            $raw_token = isset($request_data['webcare_time_gate'])
                ? trim(sanitize_text_field(wp_unslash((string) $request_data['webcare_time_gate'])))
                : '';

            if ($raw_token === '') {
                if (!$has_pow_clearance) {
                    self::record_spam_drop('missing_time_gate', $form_source, $client_ip);
                    return new \WP_Error('webcare_spam_missing_gate', __('Security token missing from form submission. Please refresh and try again.', 'webcare-pro-security'));
                }
            } else {
                $decrypted = self::verify_time_gate_token($raw_token);

                if ($decrypted === false || !str_contains($decrypted, '|')) {
                    self::record_spam_drop('invalid_time_gate', $form_source, $client_ip);
                    return new \WP_Error('webcare_spam_invalid_gate', __('Security token validation failed. Please refresh the page and try again.', 'webcare-pro-security'));
                }

                $token_parts = explode('|', $decrypted, 3);
                $rendered_at = (int) ($token_parts[0] ?? 0);
                $token_mode  = (string) ($token_parts[2] ?? 'ssr');
                $elapsed     = time() - $rendered_at;
                $min_seconds = max(1, (int) $settings['form_min_interaction_seconds']);

                if ($rendered_at <= 0 || $elapsed < -5) {
                    self::record_spam_drop('invalid_time_gate', $form_source, $client_ip);
                    return new \WP_Error('webcare_spam_invalid_gate', __('Security token validation failed. Please refresh the page and try again.', 'webcare-pro-security'));
                }

                if ($elapsed < $min_seconds) {
                    self::record_spam_drop('speed_gate_too_fast', $form_source, $client_ip);
                    return new \WP_Error('webcare_spam_speed_gate', __('Submission was completed too quickly for a human visitor. Please take a moment and try again.', 'webcare-pro-security'));
                }

                // Bounded expiry: lazy REST/AJAX tokens expire after 1h; cached SSR fallbacks after 48h (never 7 days)
                $max_ttl = ($token_mode === 'lazy') ? 3600 : 172800;
                if ($elapsed > $max_ttl) {
                    self::record_spam_drop('stale_replay_token', $form_source, $client_ip);
                    return new \WP_Error('webcare_spam_stale_token', __('Form session has expired. Please refresh the page and resubmit.', 'webcare-pro-security'));
                }

                if (class_exists(AdaptiveRateLimiter::class) && method_exists(AdaptiveRateLimiter::class, 'claim_single_use_key_atomic')) {
                    if ($token_mode === 'lazy') {
                        // On-demand lazy tokens are per-visitor uncached credentials: strictly single-use globally, failing closed on storage error.
                        $claim = AdaptiveRateLimiter::claim_single_use_key_atomic('form_gate', hash('sha256', $raw_token), $max_ttl);
                        $claim_reason = (string) ($claim['reason'] ?? '');
                        if (empty($claim['claimed'])) {
                            if ($claim_reason === 'already_claimed' || $claim_reason === 'capacity_exhausted') {
                                self::record_spam_drop('replayed_time_gate', $form_source, $client_ip);
                                return new \WP_Error('webcare_spam_replay_token', __('This form security token has already been used. Please refresh the page and resubmit.', 'webcare-pro-security'));
                            }
                            if (!$has_pow_clearance) {
                                self::record_spam_drop('token_claim_storage_unavailable', $form_source, $client_ip);
                                return new \WP_Error('webcare_spam_token_storage_unavailable', __('Unable to verify security token at the moment. Please try submitting again.', 'webcare-pro-security'));
                            }
                        }
                    } else {
                        // Cached SSR / No-JS fallback tokens:
                        // - Never use a Cloudflare POP address as a shared visitor counter and never impose a site-wide global cap.
                        // - Anonymous unverified-Cloudflare visitors without a lazy token, verified session, or PoW clearance must
                        //   present verifiable Proof-of-Work before submitting a public cached SSR token so bots cannot replay
                        //   scraped HTML tokens at zero cost while unrelated POP visitors remain unaffected.
                        if ($is_unverified_cf && $shopper_scope === '' && $pow_scope === '') {
                            self::record_spam_drop('unverified_cf_ssr_pow_required', $form_source, $client_ip);
                            $pow_meta = [
                                'pow_required' => true,
                                'difficulty'   => class_exists(BotReconDefense::class) ? BotReconDefense::POW_DIFFICULTY : 4,
                            ];
                            if (class_exists(BotReconDefense::class) && method_exists(BotReconDefense::class, 'generate_challenge')) {
                                $pow_meta['pow_challenge'] = BotReconDefense::generate_challenge($client_ip, self::get_user_agent());
                            }
                            return new \WP_Error(
                                'webcare_spam_pow_required',
                                __('Additional browser verification (Proof-of-Work) is required before submitting this cached form.', 'webcare-pro-security'),
                                $pow_meta
                            );
                        }

                        // Enforce a true rolling 15-minute atomic sliding window per verified network, verified shopper, or PoW clearance.
                        $burst_window = self::SSR_TOKEN_NETWORK_WINDOW_SECONDS;
                        $burst_limit  = self::SSR_TOKEN_NETWORK_BURST_LIMIT;
                        if (function_exists('apply_filters')) {
                            $burst_limit = max(2, (int) apply_filters('webcareproscan_ssr_token_network_limit', self::SSR_TOKEN_NETWORK_BURST_LIMIT));
                        }

                        if (!$is_unverified_cf) {
                            $scope_id = (str_contains($client_ip, ':') && class_exists(ClientIpResolver::class))
                                ? (ClientIpResolver::get_bucket_ip($client_ip) ?: $client_ip)
                                : $client_ip;
                        } elseif ($shopper_scope !== '') {
                            $scope_id = 'cf_unv:' . $shopper_scope;
                        } else {
                            $scope_id = $pow_scope;
                        }

                        // Key the rolling 15-minute SSR budget by stable visitor scope (never by $raw_token)
                        // so rotating freshly rendered SSR tokens cannot reset the visitor's rate budget.
                        $window_hits = AdaptiveRateLimiter::record_sliding_window_event_atomic(
                            'form_gate_ssr_net',
                            hash_hmac('sha256', 'ssr_budget:' . $scope_id, self::get_time_gate_hmac_key()),
                            $burst_window,
                            max(64, $burst_limit + 10)
                        );
                        if ($window_hits === null) {
                            if (!$has_pow_clearance || $is_unverified_cf) {
                                self::record_spam_drop('token_claim_storage_unavailable', $form_source, $client_ip);
                                return new \WP_Error('webcare_spam_token_storage_unavailable', __('Unable to verify security token at the moment. Please try submitting again.', 'webcare-pro-security'));
                            }
                        } elseif ($window_hits > $burst_limit) {
                            self::record_spam_drop('replayed_time_gate', $form_source, $client_ip);
                            return new \WP_Error('webcare_spam_replay_token', __('Too many form submissions from your connection within a short rolling window. Please wait a few minutes and try again.', 'webcare-pro-security'));
                        }
                    }
                } elseif (!$has_pow_clearance) {
                    self::record_spam_drop('token_claim_storage_unavailable', $form_source, $client_ip);
                    return new \WP_Error('webcare_spam_token_storage_unavailable', __('Unable to verify security token at the moment. Please try submitting again.', 'webcare-pro-security'));
                }

                $token_elapsed = $elapsed;
            }
        }

        // Tier 4: Atomic High-Velocity Form Flooding Limiter (with isolated CF shopper/PoW scope and IPv6 /64 ceiling)
        if (!empty($settings['form_flood_limit_enabled']) && !$is_customer_registration) {
            $max_submits = max(2, (int) $settings['form_max_submits_per_window']);
            $window_secs = max(60, (int) $settings['form_flood_window_minutes'] * 60);
            $flood_identity = $is_unverified_cf
                ? ($shopper_scope !== '' ? $shopper_scope : $pow_scope)
                : '';

            if (class_exists(AdaptiveRateLimiter::class) && method_exists(AdaptiveRateLimiter::class, 'check_bucket_velocity')) {
                $flood = AdaptiveRateLimiter::check_bucket_velocity('form_flood', $client_ip, $max_submits, $window_secs, $flood_identity);
                if (empty($flood['allowed'])) {
                    self::record_spam_drop('ip_flood_exceeded', $form_source, $client_ip);
                    return new \WP_Error('webcare_spam_flood_limited', __('Too many submissions from your connection. Please wait several minutes before trying again.', 'webcare-pro-security'));
                }

                if (!$is_unverified_cf && str_contains($client_ip, ':') && class_exists(ClientIpResolver::class)) {
                    $v6_bucket = ClientIpResolver::get_bucket_ip($client_ip);
                    if ($v6_bucket !== '' && $v6_bucket !== $client_ip) {
                        $v6_limit = max($max_submits * 3, 20);
                        $v6_flood = AdaptiveRateLimiter::check_bucket_velocity('form_flood', $v6_bucket, $v6_limit, $window_secs);
                        if (empty($v6_flood['allowed'])) {
                            self::record_spam_drop('ip_flood_exceeded', $form_source, $client_ip);
                            return new \WP_Error('webcare_spam_flood_limited', __('Too many submissions from your connection. Please wait several minutes before trying again.', 'webcare-pro-security'));
                        }
                    }
                }
            }
        }

        // Tier 5: Multi-Signal Content & Keyword Heuristics (quarantines spam, never bans CGNAT IPs)
        $url_count    = 0;
        $pattern_hits = 0;
        $campaign_fp  = (!empty($settings['form_content_filtering']) || !empty($settings['form_campaign_fingerprinting_enabled']))
            ? self::compute_campaign_fingerprint($request_data)
            : ['campaign_hash' => '', 'simhash_band_hashes' => [], 'domain_hashes' => [], 'domains' => []];

        if (!empty($settings['form_content_filtering'])) {
            $content_text = self::extract_plain_text($request_data);

            $url_count = (int) preg_match_all('/https?:\/\/[^\s]+/i', $content_text);
            $max_urls  = max(1, (int) $settings['form_max_urls_allowed']);
            if ($url_count > $max_urls) {
                return self::reject_and_quarantine(
                    'webcare_spam_excessive_links',
                    'excessive_links_detected',
                    __('Your message contains too many links. Please remove excessive URLs before sending.', 'webcare-pro-security'),
                    $request_data,
                    $form_source,
                    $client_ip,
                    $settings,
                    ['domains' => $campaign_fp['domains']]
                );
            }

            $pattern_hits = 0;
            foreach (self::SPAM_PATTERNS as $pattern) {
                if (preg_match($pattern, $content_text)) {
                    $pattern_hits++;
                }
            }

            if ($pattern_hits >= 2) {
                return self::reject_and_quarantine(
                    'webcare_spam_keyword',
                    'spam_keyword_matched',
                    __('Submission contained disallowed promotional or prohibited keywords.', 'webcare-pro-security'),
                    $request_data,
                    $form_source,
                    $client_ip,
                    $settings,
                    ['domains' => $campaign_fp['domains']]
                );
            }

            if ($pattern_hits === 1) {
                $weak_signals = 0;
                if ($url_count >= 1) {
                    $weak_signals++;
                }
                if ($decoded_telemetry === null || (int) ($decoded_telemetry['entropy'] ?? 1) === 0) {
                    $weak_signals++;
                }
                if ($token_elapsed !== null && $token_elapsed <= 2) {
                    $weak_signals++;
                }
                if ($weak_signals >= 1) {
                    return self::reject_and_quarantine(
                        'webcare_spam_keyword',
                        'spam_keyword_matched',
                        __('Submission contained disallowed promotional or prohibited keywords.', 'webcare-pro-security'),
                        $request_data,
                        $form_source,
                        $client_ip,
                        $settings,
                        ['domains' => $campaign_fp['domains']]
                    );
                }
            }
        }

        // Tier 5.5: Privacy-Preserving Cross-IP Spam Campaign Fingerprinting (Release Group 4)
        if (!empty($settings['form_campaign_fingerprinting_enabled']) && self::is_quarantine_eligible_source($form_source)) {
            $corroboration = [
                'url_count'         => $url_count,
                'pattern_hits'      => $pattern_hits,
                'has_pow_clearance' => $has_pow_clearance,
                'low_entropy'       => ($decoded_telemetry !== null && (int) ($decoded_telemetry['entropy'] ?? 1) === 0),
                'fast_submission'   => ($token_elapsed !== null && $token_elapsed <= 3),
            ];
            $camp_check = self::record_and_check_campaign($campaign_fp, $client_ip, self::CAMPAIGN_DISTINCT_NETS, $corroboration);
            if (!empty($camp_check['campaign_hit'])) {
                return self::reject_and_quarantine(
                    'webcare_spam_campaign',
                    'campaign_spam_detected',
                    __('Submission matches an active cross-IP spam campaign and was placed in review quarantine.', 'webcare-pro-security'),
                    $request_data,
                    $form_source,
                    $client_ip,
                    $settings,
                    [
                        'shadow_drop'  => !empty($settings['form_shadow_drop_campaigns']),
                        'distinct_ips' => (int) ($camp_check['distinct_ips'] ?? 0),
                        'campaign_key' => (string) ($camp_check['campaign_key'] ?? ''),
                        'domains'      => $campaign_fp['domains'],
                    ]
                );
            }
        }

        return true;
    }

    /**
     * Intercept Elementor Pro Form submissions.
     *
     * @param \ElementorPro\Modules\Forms\Classes\Form_Record $record
     * @param \ElementorPro\Modules\Forms\Classes\Ajax_Handler $ajax_handler
     */
    public static function validate_elementor_form($record, $ajax_handler): void {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Early WAF validation
        $data = !empty($_POST) ? wp_unslash($_POST) : [];
        $check = self::evaluate_submission($data, 'Elementor Pro Forms');

        if (is_wp_error($check)) {
            $ajax_handler->add_error_message($check->get_error_message());
        }
    }

    /**
     * Intercept Contact Form 7 submissions via the `wpcf7_spam` filter.
     *
     * @param mixed $spam Existing spam boolean state
     * @param mixed $submission Optional WPCF7_Submission instance
     * @return bool
     */
    public static function validate_cf7_form(mixed $spam, mixed $submission = null): bool {
        self::$last_shadow_drop_disposition = null;
        if ((bool) $spam) {
            return true;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $raw_post = !empty($_POST) ? wp_unslash($_POST) : [];
        $sub_data = (is_object($submission) && method_exists($submission, 'get_posted_data'))
            ? (array) $submission->get_posted_data()
            : [];
        $data = array_merge($sub_data, $raw_post);

        $check = self::evaluate_submission($data, 'Contact Form 7');
        if (is_wp_error($check)) {
            $err_data = is_array($check->get_error_data()) ? $check->get_error_data() : [];
            if (!empty($err_data['shadow_drop'])) {
                self::$last_shadow_drop_disposition = [
                    'shadow_dropped' => true,
                    'form_source'    => 'Contact Form 7',
                    'status_code'    => 200,
                    'quarantine_id'  => $err_data['quarantine_id'] ?? null,
                    'skip_mail'      => true,
                ];
                if (function_exists('add_filter')) {
                    add_filter('wpcf7_skip_mail', '__return_true', 999);
                }
                if (is_object($submission) && method_exists($submission, 'add_spam_log')) {
                    $submission->add_spam_log([
                        'agent'  => 'webcare_pro_security_shadow_drop',
                        'reason' => 'Quarantined via silent HTTP 200 campaign shadow-drop.',
                    ]);
                }
                return false;
            }
            if (is_object($submission) && method_exists($submission, 'add_spam_log')) {
                $submission->add_spam_log([
                    'agent'  => 'webcare_pro_security',
                    'reason' => $check->get_error_message(),
                ]);
            }
            return true;
        }

        return false;
    }

    /**
     * Intercept WPForms submissions.
     *
     * @param array $entry
     * @param array $form_data
     * @return array
     */
    public static function validate_wpforms_form($entry, $form_data) {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $data = !empty($_POST) ? wp_unslash($_POST) : [];
        $check = self::evaluate_submission($data, 'WPForms');

        if (is_wp_error($check)) {
            wpforms()->process->errors[$form_data['id']]['header'] = $check->get_error_message();
        }
        return $entry;
    }

    /**
     * Intercept Fluent Forms submissions.
     *
     * @param array $insert_data
     * @param array $custom_data
     * @param object $form
     * @return array
     */
    public static function validate_fluent_form($insert_data, $custom_data, $form) {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $data = !empty($_POST) ? wp_unslash($_POST) : [];
        $check = self::evaluate_submission($data, 'Fluent Forms');

        if (is_wp_error($check)) {
            wp_send_json_error([
                'errors' => [$check->get_error_message()]
            ], 400);
        }
        return $insert_data;
    }

    /**
     * Intercept Gravity Forms submissions.
     *
     * @param array $validation_result
     * @return array
     */
    public static function validate_gravity_form($validation_result) {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $data = !empty($_POST) ? wp_unslash($_POST) : [];
        $check = self::evaluate_submission($data, 'Gravity Forms');

        if (is_wp_error($check)) {
            $validation_result['is_valid'] = false;
            $form = $validation_result['form'] ?? [];
            if (!empty($form['fields'])) {
                $form['fields'][0]->failed_validation = true;
                $form['fields'][0]->validation_message = $check->get_error_message();
                $validation_result['form'] = $form;
            }
        }
        return $validation_result;
    }

    /**
     * Intercept Formidable Forms submissions.
     *
     * @param array $errors
     * @param array $values
     * @return array
     */
    public static function validate_formidable_form($errors, $values) {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $data = !empty($_POST) ? wp_unslash($_POST) : [];
        $check = self::evaluate_submission($data, 'Formidable Forms');

        if (is_wp_error($check)) {
            $errors['webcare_form_spam'] = $check->get_error_message();
        }
        return $errors;
    }

    /**
     * Intercept Ninja Forms submissions.
     *
     * @param array $form_data
     * @return array
     */
    public static function validate_ninja_form($form_data) {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $data = !empty($_POST) ? wp_unslash($_POST) : [];
        $check = self::evaluate_submission($data, 'Ninja Forms');

        if (is_wp_error($check)) {
            $form_data['errors']['form']['webcare_spam'] = $check->get_error_message();
        }
        return $form_data;
    }

    /**
     * Intercept WordPress comments and WooCommerce reviews.
     *
     * @param array $commentdata
     * @return array
     */
    public static function validate_comment_submission($commentdata) {
        self::$last_shadow_drop_disposition = null;
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $data = !empty($_POST) ? wp_unslash($_POST) : [];
        if (is_array($commentdata) && empty($data['comment']) && !empty($commentdata['comment_content'])) {
            $data = array_merge($commentdata, $data);
        }
        $check = self::evaluate_submission($data, 'WordPress Comments / Reviews');

        if (is_wp_error($check)) {
            $err_data = is_array($check->get_error_data()) ? $check->get_error_data() : [];
            if (!empty($err_data['shadow_drop'])) {
                self::$last_shadow_drop_disposition = [
                    'shadow_dropped' => true,
                    'form_source'    => 'WordPress Comments / Reviews',
                    'status_code'    => 200,
                    'quarantine_id'  => $err_data['quarantine_id'] ?? null,
                    'db_skipped'     => true,
                ];
                if (!defined('WEBCAREPROSCAN_TESTING') || !WEBCAREPROSCAN_TESTING) {
                    if (function_exists('wp_is_json_request') && wp_is_json_request()) {
                        wp_send_json_success(['status' => 'accepted'], 200);
                    }
                    $post_id  = is_array($commentdata) ? (int) ($commentdata['comment_post_ID'] ?? 0) : 0;
                    $redirect = $post_id > 0 && function_exists('get_permalink') ? (string) get_permalink($post_id) : '';
                    if ($redirect === '' && function_exists('home_url')) {
                        $redirect = (string) home_url('/');
                    }
                    if (function_exists('wp_safe_redirect')) {
                        wp_safe_redirect($redirect !== '' ? $redirect : '/');
                        exit;
                    }
                }
                if (is_array($commentdata)) {
                    $commentdata['comment_approved']      = 'trash';
                    $commentdata['webcare_shadow_dropped'] = true;
                }
                return $commentdata;
            }
            wp_die(
                esc_html($check->get_error_message()),
                esc_html__('Comment Submission Blocked', 'webcare-pro-security'),
                ['response' => 403, 'back_link' => true]
            );
        }
        return $commentdata;
    }

    /**
     * Intercept WordPress native user registrations on wp-login.php?action=register.
     *
     * @param \WP_Error $errors
     * @param string    $sanitized_user_login
     * @param string    $user_email
     * @return \WP_Error
     */
    public static function validate_wp_registration($errors, string $sanitized_user_login = '', string $user_email = '') {
        $uri = isset($_SERVER['REQUEST_URI']) && is_string($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '';
        $path = (string) (wp_parse_url($uri, PHP_URL_PATH) ?? '');
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Match the native form that renders this anti-spam token.
        $action = isset($_REQUEST['action']) && is_string($_REQUEST['action']) ? sanitize_key(wp_unslash($_REQUEST['action'])) : '';
        if (($action !== 'register' || !str_ends_with($path, '/wp-login.php')) || (is_wp_error($errors) && $errors->get_error_codes() !== [])) {
            return $errors;
        }
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $data = !empty($_POST) ? wp_unslash($_POST) : [];
        $check = self::evaluate_submission($data, 'WordPress Registration');

        if (is_wp_error($check)) {
            if ($errors instanceof \WP_Error && method_exists($errors, 'add')) {
                $errors->add('webcare_spam_reg', $check->get_error_message());
            } else {
                return new \WP_Error('webcare_spam_reg', $check->get_error_message());
            }
        }
        return $errors;
    }

    /**
     * Intercept WooCommerce customer registration attempts.
     *
     * @param \WP_Error $errors
     * @param string $username
     * @param string $password
     * @param string $email
     * @return \WP_Error
     */
    public static function validate_woo_registration($errors, $username, $password, $email) {
        if (is_wp_error($errors) && $errors->get_error_codes() !== []) {
            return $errors;
        }
        // Exempt customer account creation during an active WooCommerce Checkout order submission
        // (Checkout is already protected by payment gateway validation, Rule #38 Carding Shield, and Rule #40 Disposable Email/Velocity Shield)
        $req_uri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '';
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing
        $wc_ajax = isset($_GET['wc-ajax']) ? sanitize_key(wp_unslash($_GET['wc-ajax'])) : '';
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $is_checkout_post = !empty($_POST['woocommerce-process-checkout-nonce']) || $wc_ajax === 'checkout';
        $is_store_api_checkout = (defined('REST_REQUEST') && REST_REQUEST && strpos($req_uri, '/wc/store/') !== false);

        if (
            $is_checkout_post
            || $is_store_api_checkout
            || (function_exists('is_checkout') && is_checkout())
            || did_action('woocommerce_checkout_process') > 0
        ) {
            return $errors;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $data = !empty($_POST) ? wp_unslash($_POST) : [];
        $check = self::evaluate_submission($data, 'WooCommerce Registration');

        if (is_wp_error($check)) {
            $errors->add('webcare_spam_reg', $check->get_error_message());
        }
        return $errors;
    }

    /**
     * Records a neutralized spam attempt in persistent statistics.
     *
     * @param string $reason
     * @param string $engine
     * @param string $ip
     */
    private static function record_spam_drop(string $reason, string $engine, string $ip): void {
        $stats = get_option(self::OPTION_STATS, [
            'total_blocked' => 0,
            'breakdown'     => [],
            'recent'        => []
        ]);

        if (!is_array($stats)) {
            $stats = ['total_blocked' => 0, 'breakdown' => [], 'recent' => []];
        }

        $stats['total_blocked'] = ($stats['total_blocked'] ?? 0) + 1;
        $stats['breakdown'][$reason] = ($stats['breakdown'][$reason] ?? 0) + 1;

        $entry = [
            'timestamp' => current_time('mysql'),
            'reason'    => $reason,
            'engine'    => $engine,
            'ip'        => $ip,
        ];

        if (!isset($stats['recent']) || !is_array($stats['recent'])) {
            $stats['recent'] = [];
        }

        array_unshift($stats['recent'], $entry);
        if (count($stats['recent']) > 50) {
            $stats['recent'] = array_slice($stats['recent'], 0, 50);
        }

        NextGen\RuntimeSqlRaspEngine::update_internal_option(self::OPTION_STATS, $stats, false);

        if (class_exists('\\WebCareProScanner\\System\\AuditLogger')) {
            AuditLogger::log('form_spam_neutralized', sprintf('Neutralized %s form spam from IP %s. Vector: %s', $engine, $ip, $reason));
        }
    }

    /**
     * Retrieves persistent Form Spam telemetry and statistics.
     *
     * @return array
     */
    public static function get_stats(): array {
        $stats = get_option(self::OPTION_STATS, [
            'total_blocked' => 0,
            'breakdown'     => [],
            'recent'        => []
        ]);
        return is_array($stats) ? $stats : ['total_blocked' => 0, 'breakdown' => [], 'recent' => []];
    }

    /**
     * Helper to extract plain text string representation from recursive request parameters.
     *
     * @param array $data
     * @return string
     */
    private static function extract_plain_text(array $data): string {
        $parts = [];
        array_walk_recursive($data, function ($value) use (&$parts) {
            if (is_scalar($value)) {
                $parts[] = (string) $value;
            }
        });
        return implode(' ', $parts);
    }

    /**
     * Safely resolve client IP address.
     *
     * @return string
     */
    private static function get_client_ip(): string {
        if (class_exists('\\WebCareProScanner\\Firewall\\FirewallEngine')) {
            return FirewallEngine::get_client_ip();
        }
        $raw = isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '127.0.0.1';
        return filter_var($raw, FILTER_VALIDATE_IP) ? $raw : '127.0.0.1';
    }

    /**
     * Retrieve sanitized User-Agent header for PoW clearance verification.
     */
    private static function get_user_agent(): string {
        return isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash((string) $_SERVER['HTTP_USER_AGENT'])) : '';
    }

    /**
     * Check whether the visitor holds a verified WebCrypto Proof-of-Work clearance cookie or solution header.
     */
    private static function has_pow_clearance(string $client_ip): bool {
        if (!class_exists(BotReconDefense::class)) {
            return false;
        }
        $ua = self::get_user_agent();
        if (method_exists(BotReconDefense::class, 'has_valid_clearance_cookie') && BotReconDefense::has_valid_clearance_cookie($client_ip, $ua)) {
            return true;
        }
        if (method_exists(BotReconDefense::class, 'verify_and_clear_pow_header') && BotReconDefense::verify_and_clear_pow_header($client_ip, $ua)) {
            return true;
        }
        return false;
    }

    /**
     * Derive an isolated per-visitor cryptographic scope digest from an active Proof-of-Work clearance token.
     */
    private static function get_pow_clearance_scope(string $client_ip): string {
        if (!class_exists(BotReconDefense::class) || empty($_COOKIE[BotReconDefense::POW_COOKIE_NAME])) {
            return '';
        }
        $raw = sanitize_text_field(wp_unslash((string) $_COOKIE[BotReconDefense::POW_COOKIE_NAME]));
        if ($raw === '' || !BotReconDefense::has_valid_clearance_cookie($client_ip, self::get_user_agent())) {
            return '';
        }
        return 'cf_pow:' . substr(hash_hmac('sha256', $raw, self::get_time_gate_hmac_key()), 0, 24);
    }

    /**
     * Derive a dedicated domain-separated HMAC key for privacy-preserving campaign digests.
     */
    private static function get_campaign_hmac_key(): string {
        return hash_hmac('sha256', 'webcare_form_campaign_v1', self::get_time_gate_hmac_key());
    }

    /**
     * Guarantee checkout, order, cart, and payment webhook surfaces are never routed into form quarantine.
     */
    public static function is_quarantine_eligible_source(string $form_source): bool {
        $src = strtolower($form_source);
        foreach (['checkout', 'order', 'payment', 'webhook', 'cart'] as $blocked_term) {
            if (str_contains($src, $blocked_term)) {
                return false;
            }
        }
        if (function_exists('is_checkout') && is_checkout()) {
            return false;
        }
        if (function_exists('did_action') && did_action('woocommerce_checkout_process') > 0) {
            return false;
        }
        if (function_exists('apply_filters')) {
            return (bool) apply_filters('webcareproscan_quarantine_eligible_source', true, $form_source);
        }
        return true;
    }

    /**
     * Extract user-authored message content excluding CSRF/honeypot/anti-bot control fields.
     *
     * @param array<string, mixed> $data
     * @param bool                 $prose_only When true, also exclude form structural IDs and contact metadata
     *                                         (email/phone/author) so cross-plugin campaigns match uniformly.
     */
    private static function extract_content_text_for_campaign(array $data, bool $prose_only = false): string {
        $skip_keys = [
            'webcare_time_gate',
            'webcare_human_telemetry',
            '_wpnonce',
            '_ajax_nonce',
            '_wp_http_referer',
            'action',
            '_wpcf7',
            '_wpcf7_version',
            '_wpcf7_locale',
            '_wpcf7_unit_tag',
            '_wpcf7_container_post',
            'comment_post_id',
            'comment_parent',
            'post_id',
            'form_id',
            'wpforms_id',
            'g-recaptcha-response',
            'h-captcha-response',
            'cf-turnstile-response',
            'woocommerce-login-nonce',
            'woocommerce-register-nonce',
        ];
        $contact_meta_keys = [
            'email',
            'your-email',
            'comment_author_email',
            'user_email',
            'phone',
            'your-phone',
            'tel',
            'author',
            'comment_author',
            'comment_author_url',
            'name',
            'your-name',
        ];

        $parts = [];
        $walker = static function (array $items) use (&$walker, &$parts, $skip_keys, $contact_meta_keys, $prose_only): void {
            foreach ($items as $k => $v) {
                $key_str = is_string($k) ? strtolower($k) : '';
                if (
                    $key_str !== ''
                    && (
                        in_array($key_str, $skip_keys, true)
                        || str_starts_with($key_str, 'webcare_hp_')
                        || ($prose_only && in_array($key_str, $contact_meta_keys, true))
                    )
                ) {
                    continue;
                }
                if (is_array($v)) {
                    $walker($v);
                } elseif (is_scalar($v)) {
                    $str = trim((string) $v);
                    if ($str !== '') {
                        $parts[] = $str;
                    }
                }
            }
        };
        $walker($data);

        return implode(' ', $parts);
    }

    /**
     * Compute a privacy-preserving keyed campaign fingerprint (template HMAC, 64-bit word-shingle
     * SimHash LSH bands, and keyed external domain hashes) without retaining raw PII.
     *
     * @param array<string, mixed> $request_data
     * @return array{campaign_hash: string, simhash_band_hashes: list<string>, domain_hashes: list<string>, domains: list<string>}
     */
    public static function compute_campaign_fingerprint(array $request_data): array {
        $raw_text   = self::extract_content_text_for_campaign($request_data, false);
        $prose_text = self::extract_content_text_for_campaign($request_data, true);
        if (strlen(trim($prose_text)) < 18) {
            $prose_text = $raw_text;
        }
        if ($raw_text === '') {
            return [
                'campaign_hash'       => '',
                'simhash_band_hashes' => [],
                'domain_hashes'       => [],
                'domains'             => [],
            ];
        }

        // Extract outbound external domains across all non-control fields before normalizing URLs
        $site_host = '';
        if (function_exists('home_url')) {
            $site_host = strtolower((string) (wp_parse_url((string) home_url(), PHP_URL_HOST) ?: ''));
        }
        $site_host_bare = preg_replace('/^www\./', '', $site_host) ?: '';

        $domains = [];
        if (preg_match_all('/https?:\/\/([^\s\/\?\'"<>#]+)/i', $raw_text, $url_matches)) {
            foreach ($url_matches[1] as $raw_host) {
                $host = strtolower(explode(':', trim((string) $raw_host))[0]);
                $host = preg_replace('/^www\./', '', $host) ?: '';
                if (
                    $host === ''
                    || !str_contains($host, '.')
                    || filter_var($host, FILTER_VALIDATE_IP) !== false
                    || ($site_host_bare !== '' && hash_equals($site_host_bare, $host))
                ) {
                    continue;
                }
                $domains[$host] = $host;
                if (count($domains) >= 10) {
                    break;
                }
            }
        }
        $domain_list = array_values($domains);

        // Unicode NFKC normalization + structural canonicalization on message prose
        $norm = wp_strip_all_tags($prose_text);
        if (class_exists('\Normalizer') && method_exists(\Normalizer::class, 'normalize')) {
            $nfkc = \Normalizer::normalize($norm, \Normalizer::FORM_KC);
            if (is_string($nfkc) && $nfkc !== '') {
                $norm = $nfkc;
            }
        }
        $norm = strtolower($norm);
        $norm = (string) preg_replace('/https?:\/\/[^\s]+/i', '<url>', $norm);
        $norm = (string) preg_replace('/[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}/i', '<email>', $norm);
        $norm = (string) preg_replace('/\d+/', '#', $norm);
        $norm = trim((string) preg_replace('/\s+/', ' ', $norm));

        $key           = self::get_campaign_hmac_key();
        $campaign_hash = '';
        $simhash_bands = [];

        if (strlen($norm) >= 18) {
            $campaign_hash = substr(hash_hmac('sha256', 'tpl:' . $norm, $key), 0, 24);
        }

        $words = preg_split('/\s+/', $norm, -1, PREG_SPLIT_NO_EMPTY);
        if (is_array($words) && count($words) >= 8) {
            $shingles = [];
            $limit    = count($words) - 2;
            for ($i = 0; $i < $limit; $i++) {
                $shingles[] = $words[$i] . ' ' . $words[$i + 1] . ' ' . $words[$i + 2];
            }
            $bits = array_fill(0, 64, 0);
            foreach ($shingles as $shingle) {
                $digest = hash_hmac('sha256', 'sh:' . $shingle, $key, true);
                $parts  = unpack('N2', substr($digest, 0, 8));
                if (!is_array($parts)) {
                    continue;
                }
                $hi = (int) $parts[1];
                $lo = (int) $parts[2];
                for ($b = 0; $b < 32; $b++) {
                    $bits[$b]      += (($hi >> $b) & 1) ? 1 : -1;
                    $bits[$b + 32] += (($lo >> $b) & 1) ? 1 : -1;
                }
            }
            $hi_mask = 0;
            $lo_mask = 0;
            for ($b = 0; $b < 32; $b++) {
                if ($bits[$b] >= 0) {
                    $hi_mask |= (1 << $b);
                }
                if ($bits[$b + 32] >= 0) {
                    $lo_mask |= (1 << $b);
                }
            }
            $simhash_bands[] = substr(hash_hmac('sha256', 'b0:' . sprintf('%08x', $hi_mask & 0xffffffff), $key), 0, 24);
            $simhash_bands[] = substr(hash_hmac('sha256', 'b1:' . sprintf('%08x', $lo_mask & 0xffffffff), $key), 0, 24);
        }

        $domain_hashes = [];
        foreach ($domain_list as $dom) {
            $domain_hashes[] = substr(hash_hmac('sha256', 'dom:' . $dom, $key), 0, 24);
        }

        return [
            'campaign_hash'       => $campaign_hash,
            'simhash_band_hashes' => $simhash_bands,
            'domain_hashes'       => $domain_hashes,
            'domains'             => $domain_list,
        ];
    }

    /**
     * Track distinct source networks sharing the same spam template or corroborated domain signature atomically.
     * An outbound domain match alone NEVER quarantines without content template/SimHash overlap or abuse signals.
     *
     * @param array{campaign_hash: string, simhash_band_hashes: list<string>, domain_hashes: list<string>, domains: list<string>} $fp
     * @param array<string, mixed> $corroboration Optional independent risk signals from evaluate_submission().
     * @return array{campaign_hit: bool, distinct_ips: int, campaign_key: string, hit_reason?: string}
     */
    public static function record_and_check_campaign(
        array $fp,
        string $client_ip,
        int $threshold = self::CAMPAIGN_DISTINCT_NETS,
        array $corroboration = []
    ): array {
        $template_key = is_string($fp['campaign_hash'] ?? null) ? trim((string) $fp['campaign_hash']) : '';
        $band_keys    = array_values(array_unique(array_filter(array_map('strval', (array) ($fp['simhash_band_hashes'] ?? [])))));
        $domain_keys  = array_values(array_unique(array_filter(array_map('strval', (array) ($fp['domain_hashes'] ?? [])))));

        if ($template_key === '' && empty($band_keys) && empty($domain_keys)) {
            return ['campaign_hit' => false, 'distinct_ips' => 0, 'campaign_key' => ''];
        }

        if (function_exists('apply_filters')) {
            $threshold = max(2, (int) apply_filters('webcareproscan_form_campaign_threshold', $threshold));
        }

        $net_identity = $client_ip;
        if (str_contains($client_ip, ':') && class_exists(ClientIpResolver::class)) {
            $v6_bucket = ClientIpResolver::get_bucket_ip($client_ip);
            if ($v6_bucket !== '') {
                $net_identity = $v6_bucket;
            }
        }
        $key      = self::get_campaign_hmac_key();
        $net_hash = (class_exists(ClientIpResolver::class) && ClientIpResolver::is_unverified_cloudflare_peer($client_ip))
            ? substr(hash_hmac('sha256', 'cf_unv:' . self::get_user_agent(), $key), 0, 16)
            : substr(hash_hmac('sha256', 'net:' . $net_identity, $key), 0, 16);

        $record_key = static function (string $ckey) use ($net_hash): int {
            if (class_exists(AdaptiveRateLimiter::class) && method_exists(AdaptiveRateLimiter::class, 'record_sliding_member_atomic')) {
                $res = AdaptiveRateLimiter::record_sliding_member_atomic('form_campaign', $ckey, $net_hash, self::CAMPAIGN_WINDOW_SECONDS, 64);
                return is_array($res) ? (int) ($res['members_count'] ?? 0) : 0;
            }
            return 0;
        };

        $best_count = 0;
        $hit_key    = '';
        $hit        = false;
        $hit_reason = '';

        // 1. Normalized full-content template signature
        if ($template_key !== '') {
            $tpl_count  = $record_key($template_key);
            $best_count = max($best_count, $tpl_count);
            if ($tpl_count >= $threshold) {
                $hit        = true;
                $hit_key    = $template_key;
                $hit_reason = 'template_match';
            }
        }

        // 2. 64-bit word-shingle SimHash LSH bands (require both bands at threshold OR 1 band >= 2 as domain corroboration)
        $simhash_max         = 0;
        $simhash_bands_at_th = 0;
        $best_band_key       = '';
        foreach ($band_keys as $bkey) {
            $bcount = $record_key($bkey);
            $best_count = max($best_count, $bcount);
            if ($bcount > $simhash_max) {
                $simhash_max   = $bcount;
                $best_band_key = $bkey;
            }
            if ($bcount >= $threshold) {
                $simhash_bands_at_th++;
            }
        }
        if (!$hit && count($band_keys) >= 2 && $simhash_bands_at_th >= 2) {
            $hit        = true;
            $hit_key    = $best_band_key;
            $hit_reason = 'simhash_match';
        }

        // 3. Outbound link domains: NEVER trigger campaign quarantine alone; require independent content/spam/automation corroboration
        $dom_max      = 0;
        $best_dom_key = '';
        foreach ($domain_keys as $dkey) {
            $dcount = $record_key($dkey);
            $best_count = max($best_count, $dcount);
            if ($dcount > $dom_max) {
                $dom_max      = $dcount;
                $best_dom_key = $dkey;
            }
        }

        $has_corroboration = ($simhash_max >= 2)
            || !empty($corroboration['pattern_hits'])
            || ((int) ($corroboration['url_count'] ?? 0) >= 2)
            || !empty($corroboration['low_entropy'])
            || !empty($corroboration['fast_submission']);

        if (!$hit && $dom_max >= $threshold && $has_corroboration) {
            $hit        = true;
            $hit_key    = $best_dom_key;
            $hit_reason = 'corroborated_domain';
        }

        return [
            'campaign_hit' => $hit,
            'distinct_ips' => $best_count,
            'campaign_key' => $hit_key !== '' ? $hit_key : ($best_band_key !== '' ? $best_band_key : $best_dom_key),
            'hit_reason'   => $hit_reason,
        ];
    }

    /**
     * Record drop metric, quarantine recoverable spam when enabled, and return a WP_Error rejection.
     *
     * @param array<string, mixed> $request_data
     * @param array<string, mixed> $settings
     * @param array<string, mixed> $extra_meta
     */
    private static function reject_and_quarantine(
        string $error_code,
        string $drop_reason,
        string $message,
        array $request_data,
        string $form_source,
        string $client_ip,
        array $settings,
        array $extra_meta = []
    ): \WP_Error {
        self::record_spam_drop($drop_reason, $form_source, $client_ip);

        $qid = null;
        if (!empty($settings['form_quarantine_enabled']) && self::is_quarantine_eligible_source($form_source)) {
            $qid = self::quarantine_submission($request_data, $form_source, $client_ip, $drop_reason, $extra_meta);
        }

        $data = array_merge($extra_meta, ['quarantine_id' => $qid]);
        return new \WP_Error($error_code, $message, $data);
    }

    /**
     * Sanitize and bound original form submission fields prior to SecretVault encryption.
     * Never stores internal anti-bot tokens or payment/password secrets.
     *
     * @param array<string, mixed> $request_data
     * @return array<string, mixed>
     */
    private static function sanitize_quarantine_payload_fields(array $request_data): array {
        $blocked_keys = [
            'webcare_time_gate',
            'webcare_human_telemetry',
            'password',
            'pass1',
            'pass2',
            'pwd',
            'user_pass',
            'card_number',
            'cvv',
            'cvc',
            'cardnumber',
            'credit_card',
            'recovery_ciphertext',
        ];
        $clean = [];
        $count = 0;
        $sanitize_node = static function (mixed $val, int $depth = 0) use (&$sanitize_node): mixed {
            if ($depth > 4) {
                return '';
            }
            if (is_array($val)) {
                $out = [];
                foreach (array_slice($val, 0, 25, true) as $k => $v) {
                    $sk = is_string($k) ? sanitize_key($k) : (int) $k;
                    $out[$sk] = $sanitize_node($v, $depth + 1);
                }
                return $out;
            }
            if (is_scalar($val)) {
                $str = sanitize_textarea_field(wp_unslash((string) $val));
                return function_exists('mb_substr') ? mb_substr($str, 0, 2000) : substr($str, 0, 2000);
            }
            return '';
        };

        foreach ($request_data as $raw_key => $raw_val) {
            if ($count >= 40) {
                break;
            }
            $k_str = is_string($raw_key) ? strtolower(trim($raw_key)) : (string) $raw_key;
            if (
                $k_str === ''
                || in_array($k_str, $blocked_keys, true)
                || str_starts_with($k_str, 'webcare_hp_')
                || str_contains($k_str, 'nonce')
                || str_contains($k_str, 'password')
                || str_contains($k_str, 'cvv')
            ) {
                continue;
            }
            $clean[sanitize_text_field((string) $raw_key)] = $sanitize_node($raw_val, 0);
            $count++;
        }

        return $clean;
    }

    /**
     * Store a privacy-scrubbed summary alongside a SecretVault AES-encrypted full recovery payload
     * inside the 14-day review Quarantine Vault.
     *
     * @param array<string, mixed> $request_data
     * @param array<string, mixed> $extra
     */
    public static function quarantine_submission(
        array $request_data,
        string $form_source,
        string $client_ip,
        string $reason,
        array $extra = []
    ): ?string {
        if (!self::is_quarantine_eligible_source($form_source)) {
            return null;
        }
        if (function_exists('apply_filters') && !apply_filters('webcareproscan_quarantine_form_submission', true, $request_data, $form_source, $reason)) {
            return null;
        }

        $raw_text = self::extract_content_text_for_campaign($request_data);
        $excerpt  = wp_strip_all_tags($raw_text);
        $excerpt  = (string) preg_replace('/[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}/i', '[redacted-email]', $excerpt);
        $excerpt  = (string) preg_replace('/\b\d{7,}\b/', '[redacted-num]', $excerpt);
        $excerpt  = trim((string) preg_replace('/\s+/', ' ', $excerpt));
        $excerpt  = function_exists('mb_substr') ? mb_substr($excerpt, 0, 180) : substr($excerpt, 0, 180);

        $safe_fields = self::sanitize_quarantine_payload_fields($request_data);
        $json_fields = (string) wp_json_encode($safe_fields);
        if (strlen($json_fields) > 16384) {
            $json_fields = (string) wp_json_encode(['excerpt' => $excerpt, 'truncated' => true]);
        }
        $recovery_ciphertext = class_exists(SecretVault::class)
            ? SecretVault::encrypt($json_fields)
            : '';

        $masked_net = 'masked';
        if (str_contains($client_ip, ':') && class_exists(ClientIpResolver::class)) {
            $masked_net = ClientIpResolver::get_bucket_ip($client_ip) . '/64';
        } elseif (filter_var($client_ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $masked_net = preg_replace('/\.\d+$/', '.0/24', $client_ip) ?: '0.0.0.0/24';
        }

        $now   = time();
        $id    = 'wfq_' . bin2hex(random_bytes(6));
        $entry = [
            'id'                  => $id,
            'form_source'         => sanitize_text_field($form_source),
            'reason'              => sanitize_key($reason),
            'excerpt'             => $excerpt,
            'domains'             => array_values(array_slice(array_map('sanitize_text_field', (array) ($extra['domains'] ?? [])), 0, 5)),
            'network'             => $masked_net,
            'ip_hash'             => substr(hash_hmac('sha256', 'q:' . $client_ip, self::get_campaign_hmac_key()), 0, 16),
            'campaign_key'        => sanitize_key((string) ($extra['campaign_key'] ?? '')),
            'shadow_drop'         => !empty($extra['shadow_drop']),
            'has_recovery_payload'=> $recovery_ciphertext !== '',
            'recovery_ciphertext' => $recovery_ciphertext,
            'quarantined_at'      => $now,
            'expires_at'          => $now + self::QUARANTINE_TTL_SECONDS,
            'status'              => 'quarantined',
        ];

        $items = self::load_pruned_quarantine_list($now);
        array_unshift($items, $entry);
        if (count($items) > self::QUARANTINE_MAX_ENTRIES) {
            $items = array_slice($items, 0, self::QUARANTINE_MAX_ENTRIES);
        }
        NextGen\RuntimeSqlRaspEngine::update_internal_option(self::OPTION_QUARANTINE, $items, false);

        return $id;
    }

    /**
     * Load active (unexpired) quarantined form submissions (scrubbing raw ciphertext from summary output).
     *
     * @return list<array<string, mixed>>
     */
    public static function get_quarantined_submissions(bool $include_all_statuses = false): array {
        $now    = time();
        $pruned = self::load_pruned_quarantine_list($now, true);
        $list   = $include_all_statuses
            ? $pruned
            : array_values(array_filter(
                $pruned,
                static fn(array $item): bool => ($item['status'] ?? 'quarantined') === 'quarantined'
            ));

        return array_values(array_map(static function (array $item): array {
            $has_payload = !empty($item['has_recovery_payload']) || !empty($item['recovery_ciphertext']);
            unset($item['recovery_ciphertext']);
            $item['has_recovery_payload'] = $has_payload;
            return $item;
        }, $list));
    }

    /**
     * Decrypt and recover a quarantined form submission for administrator recovery/reprocessing.
     *
     * @return array{success: bool, entry: array<string, mixed>|null, restored_payload?: array<string, mixed>|null}
     */
    public static function restore_quarantined_submission(string $id): array {
        $items = self::load_pruned_quarantine_list(time());
        foreach ($items as $idx => $entry) {
            if (($entry['id'] ?? '') === $id) {
                $restored_payload = null;
                $cipher = (string) ($entry['recovery_ciphertext'] ?? '');
                if ($cipher !== '' && class_exists(SecretVault::class)) {
                    $json = SecretVault::decrypt($cipher);
                    if (is_string($json) && $json !== '') {
                        $decoded = json_decode($json, true);
                        if (is_array($decoded)) {
                            $restored_payload = $decoded;
                        }
                    }
                }

                $was_quarantined = ($entry['status'] ?? 'quarantined') === 'quarantined';
                $items[$idx]['status']      = 'restored';
                $items[$idx]['restored_at'] = time();

                $restored_comment_id = null;
                if (
                    $was_quarantined
                    && ($entry['form_source'] ?? '') === 'WordPress Comments / Reviews'
                    && is_array($restored_payload)
                    && function_exists('wp_insert_comment')
                ) {
                    $comment_content = (string) ($restored_payload['comment'] ?? ($restored_payload['comment_content'] ?? ''));
                    if ($comment_content !== '') {
                        $inserted = wp_insert_comment([
                            'comment_post_ID'      => (int) ($restored_payload['comment_post_ID'] ?? 0),
                            'comment_author'       => sanitize_text_field((string) ($restored_payload['author'] ?? ($restored_payload['comment_author'] ?? ''))),
                            'comment_author_email' => sanitize_email((string) ($restored_payload['email'] ?? ($restored_payload['comment_author_email'] ?? ''))),
                            'comment_author_url'   => esc_url_raw((string) ($restored_payload['url'] ?? ($restored_payload['comment_author_url'] ?? ''))),
                            'comment_content'      => $comment_content,
                            'comment_approved'     => 0,
                        ]);
                        if (is_int($inserted) && $inserted > 0) {
                            $restored_comment_id = $inserted;
                            $items[$idx]['restored_comment_id'] = $inserted;
                        }
                    }
                }

                NextGen\RuntimeSqlRaspEngine::update_internal_option(self::OPTION_QUARANTINE, $items, false);

                $public_entry = $items[$idx];
                unset($public_entry['recovery_ciphertext']);
                $public_entry['has_recovery_payload'] = is_array($restored_payload);
                $public_entry['restored_payload']     = $restored_payload;
                if ($restored_comment_id !== null) {
                    $public_entry['restored_comment_id'] = $restored_comment_id;
                }

                if (function_exists('do_action')) {
                    do_action('webcareproscan_form_quarantine_restored', $public_entry, $restored_payload);
                }
                return [
                    'success'          => true,
                    'entry'            => $public_entry,
                    'restored_payload' => $restored_payload,
                ];
            }
        }
        return ['success' => false, 'entry' => null, 'restored_payload' => null];
    }

    /**
     * Permanently remove a quarantined entry by ID.
     */
    public static function delete_quarantined_submission(string $id): bool {
        $items  = self::load_pruned_quarantine_list(time());
        $before = count($items);
        $items  = array_values(array_filter($items, static fn(array $entry): bool => ($entry['id'] ?? '') !== $id));
        if (count($items) === $before) {
            return false;
        }
        NextGen\RuntimeSqlRaspEngine::update_internal_option(self::OPTION_QUARANTINE, $items, false);
        return true;
    }

    /**
     * Purge expired entries (>14 days) from form quarantine storage.
     */
    public static function purge_expired_quarantine(): int {
        $raw = get_option(self::OPTION_QUARANTINE, []);
        if (!is_array($raw)) {
            return 0;
        }
        $now   = time();
        $fresh = [];
        $purged = 0;
        foreach ($raw as $item) {
            if (!is_array($item) || (int) ($item['expires_at'] ?? 0) <= $now) {
                $purged++;
                continue;
            }
            $fresh[] = $item;
        }
        if ($purged > 0) {
            NextGen\RuntimeSqlRaspEngine::update_internal_option(self::OPTION_QUARANTINE, $fresh, false);
        }
        return $purged;
    }

    /**
     * Read and filter unexpired quarantine entries, optionally persisting pruned cleanup.
     *
     * @return list<array<string, mixed>>
     */
    private static function load_pruned_quarantine_list(int $now, bool $persist_if_dirty = false): array {
        $raw = get_option(self::OPTION_QUARANTINE, []);
        if (!is_array($raw)) {
            return [];
        }
        $dirty = false;
        $fresh = [];
        foreach ($raw as $item) {
            if (!is_array($item) || (int) ($item['expires_at'] ?? 0) <= $now) {
                $dirty = true;
                continue;
            }
            $fresh[] = $item;
        }
        if ($dirty && $persist_if_dirty) {
            NextGen\RuntimeSqlRaspEngine::update_internal_option(self::OPTION_QUARANTINE, $fresh, false);
        }
        return $fresh;
    }
}
