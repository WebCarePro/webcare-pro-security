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

    const OPTION_STATS = 'webcareproscan_form_spam_stats';
    const TRANSIENT_IP_FLOOD = 'webcareproscan_form_flood_';
    const HONEYPOT_SESSION_SALT = 'webcareproscan_hp_salt';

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
        $settings = self::get_settings();
        if (empty($settings['form_spam_protection_enabled'])) {
            return;
        }

        // 1. Frontend Asset Enqueue & Lazy Cache-Safe Token Minting Endpoints
        add_action('wp_enqueue_scripts', [__CLASS__, 'enqueue_frontend_armor']);
        add_action('login_enqueue_scripts', [__CLASS__, 'enqueue_frontend_armor']);
        add_action('rest_api_init', [__CLASS__, 'register_rest_routes']);
        add_action('wp_ajax_webcare_form_token', [__CLASS__, 'ajax_mint_form_token']);
        add_action('wp_ajax_nopriv_webcare_form_token', [__CLASS__, 'ajax_mint_form_token']);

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
            'form_spam_protection_enabled' => !empty($main_settings['form_spam_protection_enabled']),
            'form_block_headless_browsers' => !empty($main_settings['form_block_headless_browsers'] ?? true),
            'form_honeypot_enabled'        => !empty($main_settings['form_honeypot_enabled'] ?? true),
            'form_speed_gate_enabled'      => !empty($main_settings['form_speed_gate_enabled'] ?? true),
            'form_min_interaction_seconds' => (int) ($main_settings['form_min_interaction_seconds'] ?? 1),
            'form_flood_limit_enabled'     => !empty($main_settings['form_flood_limit_enabled'] ?? true),
            'form_max_submits_per_window'  => (int) ($main_settings['form_max_submits_per_window'] ?? 15),
            'form_flood_window_minutes'    => (int) ($main_settings['form_flood_window_minutes'] ?? 10),
            'form_content_filtering'       => !empty($main_settings['form_content_filtering'] ?? true),
            'form_max_urls_allowed'        => (int) ($main_settings['form_max_urls_allowed'] ?? 2),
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
            update_option(self::HONEYPOT_SESSION_SALT, $salt, false);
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
            '    var hpWrap = document.createElement("div");',
            '    hpWrap.style.cssText = "position:absolute!important;left:-9999px!important;top:-9999px!important;opacity:0!important;height:0!important;width:0!important;overflow:hidden!important;pointer-events:none!important;";',
            '    hpWrap.setAttribute("aria-hidden", "true");',
            '    hpWrap.setAttribute("tabindex", "-1");',
            '    var hpInput = document.createElement("input");',
            '    hpInput.type = "text";',
            '    hpInput.name = cfg.hpName;',
            '    hpInput.value = "";',
            '    hpInput.autocomplete = "new-password";',
            '    hpInput.setAttribute("data-webcare-hp", "1");',
            '    hpInput.setAttribute("data-1p-ignore", "true");',
            '    hpInput.setAttribute("data-lpignore", "true");',
            '    hpInput.setAttribute("data-bwignore", "true");',
            '    hpInput.setAttribute("data-form-type", "other");',
            '    hpInput.tabIndex = -1;',
            '    hpWrap.appendChild(hpInput);',
            '    form.appendChild(hpWrap);',
            '    var tokenInput = document.createElement("input");',
            '    tokenInput.type = "hidden";',
            '    tokenInput.name = "webcare_time_gate";',
            '    tokenInput.value = cfg.token;',
            '    form.appendChild(tokenInput);',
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
            '    for (var i = 0; i < forms.length; i++) {',
            '      injectArmor(forms[i]);',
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
                if (isset($request_data[$hp_name]) && trim((string) $request_data[$hp_name]) !== '') {
                    $payload_sample = sanitize_text_field(substr(trim((string) $request_data[$hp_name]), 0, 100));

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
                                'payload'     => "Field: {$hp_name} Value: {$payload_sample} Engine: {$form_source} IP: {$client_ip}",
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
                                'payload'     => "Field: {$hp_name} Value: {$payload_sample} Engine: {$form_source} IP: {$client_ip}",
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
        if (isset($request_data['webcare_human_telemetry'])) {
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
        $token_elapsed = null;
        if (!empty($settings['form_speed_gate_enabled'])) {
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
                    $claim = AdaptiveRateLimiter::claim_single_use_key_atomic('form_gate', hash('sha256', $raw_token), $max_ttl);
                    $claim_reason = (string) ($claim['reason'] ?? '');
                    if (empty($claim['claimed']) && in_array($claim_reason, ['already_claimed', 'capacity_exhausted'], true)) {
                        self::record_spam_drop('replayed_time_gate', $form_source, $client_ip);
                        return new \WP_Error('webcare_spam_replay_token', __('This form security token has already been used. Please refresh the page and resubmit.', 'webcare-pro-security'));
                    }
                }

                $token_elapsed = $elapsed;
            }
        }

        // Tier 4: Atomic High-Velocity Form Flooding Limiter (with dual-axis IPv6 /64 ceiling)
        if (!empty($settings['form_flood_limit_enabled'])) {
            $max_submits = max(2, (int) $settings['form_max_submits_per_window']);
            $window_secs = max(60, (int) $settings['form_flood_window_minutes'] * 60);

            if (class_exists(AdaptiveRateLimiter::class) && method_exists(AdaptiveRateLimiter::class, 'check_bucket_velocity')) {
                $flood = AdaptiveRateLimiter::check_bucket_velocity('form_flood', $client_ip, $max_submits, $window_secs);
                if (empty($flood['allowed'])) {
                    self::record_spam_drop('ip_flood_exceeded', $form_source, $client_ip);
                    return new \WP_Error('webcare_spam_flood_limited', __('Too many submissions from your connection. Please wait several minutes before trying again.', 'webcare-pro-security'));
                }

                if (str_contains($client_ip, ':') && class_exists(ClientIpResolver::class)) {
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

        // Tier 5: Multi-Signal Content & Keyword Heuristics (never bans CGNAT IPs)
        if (!empty($settings['form_content_filtering'])) {
            $content_text = self::extract_plain_text($request_data);

            $url_count = (int) preg_match_all('/https?:\/\/[^\s]+/i', $content_text);
            $max_urls  = max(1, (int) $settings['form_max_urls_allowed']);
            if ($url_count > $max_urls) {
                self::record_spam_drop('excessive_links_detected', $form_source, $client_ip);
                return new \WP_Error('webcare_spam_excessive_links', __('Your message contains too many links. Please remove excessive URLs before sending.', 'webcare-pro-security'));
            }

            $pattern_hits = 0;
            foreach (self::SPAM_PATTERNS as $pattern) {
                if (preg_match($pattern, $content_text)) {
                    $pattern_hits++;
                }
            }

            if ($pattern_hits >= 2) {
                self::record_spam_drop('spam_keyword_matched', $form_source, $client_ip);
                return new \WP_Error('webcare_spam_keyword', __('Submission contained disallowed promotional or prohibited keywords.', 'webcare-pro-security'));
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
                    self::record_spam_drop('spam_keyword_matched', $form_source, $client_ip);
                    return new \WP_Error('webcare_spam_keyword', __('Submission contained disallowed promotional or prohibited keywords.', 'webcare-pro-security'));
                }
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
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $data = !empty($_POST) ? wp_unslash($_POST) : [];
        $check = self::evaluate_submission($data, 'WordPress Comments / Reviews');

        if (is_wp_error($check)) {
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

        update_option(self::OPTION_STATS, $stats, false);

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
     * Check whether the visitor holds a verified WebCrypto Proof-of-Work clearance cookie.
     */
    private static function has_pow_clearance(string $client_ip): bool {
        if (
            class_exists(BotReconDefense::class)
            && method_exists(BotReconDefense::class, 'has_valid_clearance_cookie')
        ) {
            return BotReconDefense::has_valid_clearance_cookie($client_ip, self::get_user_agent());
        }
        return false;
    }
}
