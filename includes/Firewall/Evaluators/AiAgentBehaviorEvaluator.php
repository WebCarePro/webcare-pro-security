<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall\Evaluators;

use WebCareProScanner\Contracts\EvaluatorFailurePolicy;
use WebCareProScanner\Contracts\RequestContext;
use WebCareProScanner\Contracts\RouteClass;
use WebCareProScanner\Contracts\WafAction;
use WebCareProScanner\Contracts\WafEvaluatorInterface;
use WebCareProScanner\Contracts\WafVerdict;
use WebCareProScanner\Firewall\AdaptiveRateLimiter;
use WebCareProScanner\Firewall\BotReconDefense;
use WebCareProScanner\Firewall\Core\ClientIpResolver;
use WebCareProScanner\Firewall\Core\CommerceSessionGuard;
use WebCareProScanner\Firewall\FirewallEngine;
use WebCareProScanner\Security\SecretVault;
use WebCareProScanner\System\SettingsManager;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * AiAgentBehaviorEvaluator
 *
 * 2026–2027 Browser Integrity & Behavioral AI-Agent Evaluator.
 * Scores incoming requests on high-signal browser integrity heuristics to distinguish
 * real interactive browser sessions from automated headless AI scrapers and HTTP agents.
 *
 * Evaluates:
 * 1. HTTPS Sec-Fetch-* Absence (+35 risk): Real browsers on HTTPS always send Sec-Fetch-Site/Mode/Dest.
 * 2. Sec-CH-UA vs User-Agent Contradiction (+40 risk): Mismatched platform/architecture/brand claims.
 * 3. Sub-250ms Form-Submit Velocity (+35 risk): Fast automated form submission without human typing latency.
 * 4. Zero-Asset Crawl Pattern (+25 risk): High-velocity HTML/API hits with zero static asset fetches.
 *
 * Invariant: If risk score >= 60, triggers an invisible WebCrypto PoW challenge (<150ms solve time).
 * NEVER hard-bans shared CGNAT IPs, verified customers, or active membership sessions.
 *
 * Author: Mir Alamin (WebCare Pro)
 * Senior Linux SysAdmin & WordPress Security Engineer
 *
 * @package WebCareProScanner\Firewall\Evaluators
 */
final readonly class AiAgentBehaviorEvaluator implements WafEvaluatorInterface {

    public function get_module_id(): string {
        return 'ai-agent-behavior';
    }

    public function is_required(): bool {
        return false;
    }

    public function get_route_classes(): array {
        return [
            RouteClass::PublicGet,
            RouteClass::PublicMutation,
            RouteClass::Commerce,
            RouteClass::RestApi,
        ];
    }

    public function get_required_capabilities(): array {
        return [];
    }

    public function get_failure_policy(): EvaluatorFailurePolicy {
        return EvaluatorFailurePolicy::DegradedLog;
    }

    /**
     * Stateless rules compilable into micro-waf-compiled.php.
     *
     * @return array<string, mixed>
     */
    public function compile_preload_ast(): array {
        return [
            'id'       => 'WAF-AI-AGENT-BEHAVIOR',
            'category' => 'AI Threat Defense',
            'evaluator' => self::class,
        ];
    }

    /**
     * Evaluate incoming request at plugins_loaded runtime.
     *
     * @param RequestContext $ctx
     * @return WafVerdict|null
     */
    public function evaluate_runtime_request(RequestContext $ctx): ?WafVerdict {
        $settings = SettingsManager::get_settings();

        // Check if stealth agent challenge or AI bot defense is active
        $challenge_stealth = !empty($settings['waf_ai_challenge_stealth_agents']) || !empty($settings['waf_block_ai_scrapers']);
        if (!$challenge_stealth) {
            return null;
        }

        // 1. Exemption: Authenticated administrators, editors, builders, admin screen prefetching (WP 7.2), and loopbacks
        if (
            FirewallEngine::is_authenticated_administrator() ||
            FirewallEngine::is_authenticated_editor_or_builder() ||
            FirewallEngine::is_authenticated_admin_prefetch($ctx) ||
            ClientIpResolver::is_server_origin_or_loopback($ctx->ip)
        ) {
            return null;
        }

        // 1b. Exemption: Logged in WordPress users, active WooCommerce shoppers, and JSON/AJAX API requests
        if (self::is_exempt_session($ctx)) {
            return null;
        }

        // 1c. Exemption: Standard read-only public crawl metadata & active WebCare MCP/OAuth 2.1 surfaces
        $req_path_early = strtolower((string) (wp_parse_url($ctx->uri, PHP_URL_PATH) ?: $ctx->uri));
        if (
            in_array($ctx->method, ['GET', 'HEAD'], true)
            && empty($ctx->queryParams)
            && in_array($req_path_early, ['/robots.txt', '/.well-known/security.txt'], true)
        ) {
            return null;
        }
        if (
            !empty($settings['mcp_enabled'])
            && class_exists(\WebCareProScanner\Api\McpOAuthServer::class)
            && \WebCareProScanner\Api\McpOAuthServer::is_mcp_or_oauth_request_path($ctx->uri)
        ) {
            return null;
        }

        // 2. Exemption: Already solved WebCrypto PoW in current session (cookie, header, or POST submission)
        $ua = $ctx->userAgent;
        if (class_exists(BotReconDefense::class)) {
            if (BotReconDefense::has_valid_clearance_cookie($ctx->ip, $ua) || BotReconDefense::verify_and_clear_pow_submission($ctx->ip, $ua)) {
                return null;
            }
        }

        // 3. Exemption / Explicit Policy: Website-Owner Custom Crawlers & Built-In Verified Search/Citation Crawlers
        if (class_exists('\\WebCareProScanner\\Firewall\\CustomCrawlerRegistry')) {
            $custom_verdict = \WebCareProScanner\Firewall\CustomCrawlerRegistry::inspect_request($ctx->ip, $ua, $ctx->uri, $ctx->method);
            if ($custom_verdict['action'] === 'block') {
                return new WafVerdict(
                    WafAction::Block,
                    $custom_verdict['rule_id'] ?: 'BOT-CUSTOM-CRAWLER-BLOCKED',
                    $custom_verdict['reason'],
                    ['category' => 'Bot Recon Defense', 'status_code' => 403]
                );
            }
            if ($custom_verdict['action'] === 'allow' && $custom_verdict['verified']) {
                return null;
            }
        }

        $is_read_only_crawl = class_exists(BotReconDefense::class)
            ? BotReconDefense::is_read_only_public_crawl($ctx->uri, $ctx->method)
            : in_array($ctx->method, ['GET', 'HEAD', 'OPTIONS'], true);

        if ($is_read_only_crawl) {
            $allow_citations = !array_key_exists('waf_ai_allow_search_citations', $settings) || !empty($settings['waf_ai_allow_search_citations']);
            if (class_exists(BotReconDefense::class)) {
                if (BotReconDefense::is_genuine_search_engine($ctx->ip, $ua, $ctx->uri, $ctx->method)) {
                    return null;
                }
                if ($allow_citations && BotReconDefense::is_verified_ai_citation_bot($ctx->ip, $ua, $ctx->uri, $ctx->method)) {
                    return null;
                }
            }
            if (class_exists('\\WebCareProScanner\\Firewall\\OfficialCrawlerRegistry')) {
                if (\WebCareProScanner\Firewall\OfficialCrawlerRegistry::is_verified_search_or_preview_crawler($ctx->ip, $ua, $allow_citations)) {
                    return null;
                }
            }
        }

        // 3b. Check Commercial / SEO Crawler Swarm Guard (PetalBot, Bytespider, Semrush, etc.)
        if (class_exists('\\WebCareProScanner\\Firewall\\Core\\SubnetSwarmGuard')) {
            $swarm_check = \WebCareProScanner\Firewall\Core\SubnetSwarmGuard::inspect_crawler_swarm($ctx->ip, $ua, $settings, $ctx);
            if ($swarm_check !== null) {
                if ($swarm_check['action'] === 'block') {
                    return new WafVerdict(
                        'block',
                        $swarm_check['rule_id'] ?? \WebCareProScanner\Firewall\Core\SubnetSwarmGuard::BLOCK_RULE_ID,
                        $swarm_check['message'] ?? 'Commercial crawler blocked by policy.',
                        ['category' => 'Bot Recon Defense', 'status_code' => 403]
                    );
                }
                if ($swarm_check['action'] === 'throttle') {
                    return new WafVerdict(
                        'rate_limit',
                        $swarm_check['rule_id'] ?? \WebCareProScanner\Firewall\Core\SubnetSwarmGuard::THROTTLE_RULE_ID,
                        $swarm_check['message'] ?? 'Commercial crawler subnet swarm throttled.',
                        [
                            'category'    => 'Bot Recon Defense',
                            'status_code' => 429,
                            'retry_after' => $swarm_check['retry_after'] ?? 120,
                        ]
                    );
                }
            }
        }
        $risk_score = 0;
        $signals = [];

        // Heuristic 1: HTTPS Sec-Fetch-* Absence (+35 risk)
        if (array_key_exists('HTTPS', $ctx->server)) {
            $is_https = !empty($ctx->server['HTTPS']) && strtolower((string) $ctx->server['HTTPS']) !== 'off';
        } else {
            $is_https = function_exists('is_ssl') && is_ssl();
        }

        $has_sec_fetch = isset($ctx->headers['sec-fetch-site']) || isset($ctx->headers['sec-fetch-mode']) || isset($ctx->headers['sec-fetch-dest'])
            || isset($ctx->server['HTTP_SEC_FETCH_SITE']) || isset($ctx->server['HTTP_SEC_FETCH_MODE']) || isset($ctx->server['HTTP_SEC_FETCH_DEST']);
        if ($is_https && !$has_sec_fetch && $ua !== '') {
            // Modern desktop & mobile browsers support Fetch Metadata, whereas in-app WebViews,
            // iOS privacy browsers (Aloha, DuckDuckGo, Focus, GSA), Samsung/UC mobile browsers,
            // and older browser milestones (Chrome/Firefox < 90, Safari < 16.4) legitimately omit Sec-Fetch-*.
            $is_inapp_or_privacy_browser = preg_match('/\b(?:FBAN|FBAV|Instagram|BytedanceWebview|TikTok|Line\/|Snapchat|LinkedInApp|MicroMessenger|Pinterest|AlohaBrowser|Ddg|DuckDuckGo|GSA|FxiOS|CriOS|EdgiOS|Focus|Klar|UCBrowser|SamsungBrowser|Whale)\b/i', $ua) === 1;
            // Only skip Sec-Fetch-* for crawlers already governed by SubnetSwarmGuard/AI_SCRAPERS or non-browser chat expanders.
            // Search & social crawlers (Googlebot, Bingbot, Applebot, meta-webindexer, facebookexternalhit, etc.) MUST pass
            // authoritative CIDR/FCrDNS verification in Step 3 above; unverified spoofed IPs do NOT get a UA-only Sec-Fetch-* exemption.
            $is_declared_crawler = preg_match('/\b(?:PetalBot|Bytespider|SemrushBot|AhrefsBot|DotBot|MJ12bot|BLEXBot|meta-externalagent|GPTBot|ClaudeBot|Slackbot|Discordbot|WhatsApp)\b/i', $ua) === 1;

            $supports_sec_fetch = false;
            if (preg_match('/Chrome\/(\d+)\./i', $ua, $cm)) {
                $supports_sec_fetch = ((int) ($cm[1] ?? 0)) >= 90;
            } elseif (preg_match('/Firefox\/(\d+)\./i', $ua, $fm)) {
                $supports_sec_fetch = ((int) ($fm[1] ?? 0)) >= 90;
            } elseif (str_contains($ua, 'Safari/') && preg_match('/Version\/(\d+)(?:\.(\d+))?/i', $ua, $sm)) {
                $safari_maj = (int) ($sm[1] ?? 0);
                $safari_min = (int) ($sm[2] ?? 0);
                $supports_sec_fetch = $safari_maj > 16 || ($safari_maj === 16 && $safari_min >= 4);
            }

            $is_desktop_or_mobile_ua = (
                $supports_sec_fetch
                && str_contains($ua, 'Mozilla/')
                && (str_contains($ua, 'Chrome/') || str_contains($ua, 'Safari/') || str_contains($ua, 'Firefox/'))
            );

            if ($is_desktop_or_mobile_ua && !$is_inapp_or_privacy_browser && !$is_declared_crawler) {
                // Weak contextual indicator (+20): never triggers challenge without corroboration from timing, velocity, or spoofed origin signals
                $risk_score += 20;
                $signals[] = 'missing_sec_fetch_on_https';
            }
        }

        // Heuristic 2: Sec-CH-UA vs User-Agent Contradiction (+40 risk)
        $sec_ch_ua = (string) ($ctx->headers['sec-ch-ua'] ?? ($ctx->server['HTTP_SEC_CH_UA'] ?? ''));
        $sec_ch_mobile = (string) ($ctx->headers['sec-ch-ua-mobile'] ?? ($ctx->server['HTTP_SEC_CH_UA_MOBILE'] ?? ''));
        $sec_ch_platform = strtolower((string) ($ctx->headers['sec-ch-ua-platform'] ?? ($ctx->server['HTTP_SEC_CH_UA_PLATFORM'] ?? '')));

        if ($sec_ch_ua !== '' && $ua !== '') {
            $ua_lower = strtolower($ua);
            // Mobile contradiction: Sec-CH-UA-Mobile says "?1" but UA says Windows/Macintosh/Linux
            if ($sec_ch_mobile === '?1' && (str_contains($ua_lower, 'windows') || str_contains($ua_lower, 'macintosh'))) {
                $risk_score += 40;
                $signals[] = 'sec_ch_mobile_mismatch';
            }
            // Platform contradiction: Sec-CH-UA-Platform says "Windows" but UA says iPhone/Android
            if (str_contains($sec_ch_platform, 'windows') && (str_contains($ua_lower, 'iphone') || str_contains($ua_lower, 'android'))) {
                $risk_score += 40;
                $signals[] = 'sec_ch_platform_mismatch';
            }
        }

        // Heuristic 2b: Impossible Future Browser Major Version (Signal +45 risk ONLY — never independent ban trigger)
        // Calendar-aware ceiling: accounts for ~15 Chromium milestones/year + Canary margin so current browsers never false-positive
        $max_plausible_chrome = 145 + max(0, ((int) gmdate('Y') - 2025) * 15) + 15;
        if ($ua !== '' && preg_match('/Chrome\/(\d+)\./i', $ua, $chrome_matches)) {
            $major_ver = (int) ($chrome_matches[1] ?? 0);
            if ($major_ver >= $max_plausible_chrome) {
                $risk_score += 45;
                $signals[] = 'impossible_browser_version_future';
            }
        }

        // Heuristic 2d: Declared Shopping/Product Scrapers or Truncated/Malformed Chrome UA (+25 risk)
        if ($ua !== '') {
            $is_declared_product_scraper = preg_match('/\b(?:GeedoShopProductFinder|ShopProductFinder|PriceScraper|ProductScraper)\b/i', $ua) === 1;
            $is_truncated_chrome_ua = str_contains($ua, 'Mozilla/')
                && str_contains($ua, 'Chrome/')
                && !str_contains($ua, 'AppleWebKit/');
            if ($is_declared_product_scraper || $is_truncated_chrome_ua) {
                $risk_score += 40;
                $signals[] = 'declared_or_malformed_agent_ua';
            }
        }

        // Heuristic 2c: Hard-block raw HTTP clients probing PHP subsystems or non-existent webshell scripts
        if ($ua !== '' && preg_match('/^(?:Go-http-client|python-requests|python-urllib|python-httpx|curl|libwww-perl|Wget|aiohttp|httpx|Java\/|okhttp|fasthttp|zgrab|Nuclei)(?:\/|\s|$)/i', $ua)) {
            $req_path = strtolower((string) (wp_parse_url($ctx->uri, PHP_URL_PATH) ?: $ctx->uri));
            if (str_ends_with($req_path, '.php')) {
                $is_protected_wp_php = str_starts_with($req_path, '/wp-content/')
                    || str_starts_with($req_path, '/wp-includes/')
                    || (
                        str_starts_with($req_path, '/wp-admin/')
                        && !in_array($req_path, ['/wp-admin/admin-ajax.php', '/wp-admin/admin-post.php'], true)
                    );

                $is_missing_webshell_probe = !$is_protected_wp_php
                    && !in_array($req_path, ['/index.php', '/wp-login.php', '/wp-cron.php', '/xmlrpc.php'], true)
                    && !str_contains($req_path, '..')
                    && defined('ABSPATH')
                    && !is_file(rtrim(ABSPATH, '/\\') . '/' . ltrim($req_path, '/'));

                if ($is_protected_wp_php || $is_missing_webshell_probe) {
                    $camp_meta = [];
                    if (class_exists('\\WebCareProScanner\\Firewall\\Core\\BehavioralCampaignEngine')) {
                        $camp_res = \WebCareProScanner\Firewall\Core\BehavioralCampaignEngine::record_probe($ctx->ip, 'webshell_probe', $req_path);
                        if (!empty($camp_res['escalate_ban'])) {
                            $camp_meta['cf_sync_state']   = $camp_res['cf_sync_state'] ?? null;
                            $camp_meta['cf_operation_id'] = $camp_res['cf_operation_id'] ?? null;
                        }
                    }
                    return new WafVerdict(
                        'block',
                        'WAF-RAW-CLIENT-PHP-PROBE',
                        'Direct scripted HTTP client reconnaissance against PHP subsystem forbidden.',
                        array_merge([
                            'category'      => 'Exploit Reconnaissance',
                            'status_code'   => 403,
                            'user_agent'    => $ua,
                            'path'          => $req_path,
                            'is_hard_block' => true,
                        ], $camp_meta)
                    );
                }
            }
        }

        // Heuristic 3: Sub-250ms Form-Submit Velocity (+40 risk)
        // Validates HMAC-signed webcare_render_ts (ts:sig) to verify genuine human elapsed submit time
        if ($ctx->method === 'POST') {
            // phpcs:disable WordPress.Security.NonceVerification.Missing -- Passive timing token read from $_POST when RequestContext formParams omitted
            $post_render_fallback = (empty($ctx->formParams) && isset($_POST['webcare_render_ts']) && is_scalar($_POST['webcare_render_ts']))
                ? sanitize_text_field(wp_unslash((string) $_POST['webcare_render_ts']))
                : '';
            // phpcs:enable WordPress.Security.NonceVerification.Missing
            $render_field = (string) ($ctx->formParams['webcare_render_ts'] ?? ($ctx->params['webcare_render_ts'] ?? $post_render_fallback));
            if ($render_field !== '') {
                $post_ts = self::verify_render_timestamp($render_field);
                if ($post_ts > 0.0) {
                    $elapsed_ms = (microtime(true) - $post_ts) * 1000;
                    if ($elapsed_ms > 0 && $elapsed_ms < 250.0) {
                        $risk_score += 40;
                        $signals[] = 'sub_250ms_form_velocity';
                    }
                }
            } else {
                // Automated bot POST without render timestamp.
                // Distinguish passive absent Referer on real browsers carrying Accept/Accept-Language (+20)
                // from cross-origin/spoofed Referers, bare headerless clients, or declared crawlers making POSTs (+40).
                $referer       = (string) ($ctx->headers['referer'] ?? ($ctx->server['HTTP_REFERER'] ?? ''));
                $canonical_url = function_exists('home_url') ? (string) home_url() : '';

                $is_plausible_browser_ua = $ua !== ''
                    && str_contains($ua, 'Mozilla/')
                    && (str_contains($ua, 'Chrome/') || str_contains($ua, 'Safari/') || str_contains($ua, 'Firefox/') || str_contains($ua, 'OPR/') || str_contains($ua, 'Edg/'));

                $has_trusted_same_site_referer = false;
                if ($is_plausible_browser_ua && $referer !== '' && $canonical_url !== '') {
                    $ref_parts = wp_parse_url($referer);
                    $can_parts = wp_parse_url($canonical_url);
                    if (is_array($ref_parts) && is_array($can_parts) && !empty($ref_parts['host']) && !empty($can_parts['host'])) {
                        $ref_scheme = strtolower((string) ($ref_parts['scheme'] ?? ''));
                        $can_scheme = strtolower((string) ($can_parts['scheme'] ?? ''));
                        $ref_host   = strtolower((string) $ref_parts['host']);
                        $can_host   = strtolower((string) $can_parts['host']);
                        $ref_port   = (int) ($ref_parts['port'] ?? ($ref_scheme === 'https' ? 443 : ($ref_scheme === 'http' ? 80 : 0)));
                        $can_port   = (int) ($can_parts['port'] ?? ($can_scheme === 'https' ? 443 : ($can_scheme === 'http' ? 80 : 0)));

                        $scheme_matches = ($ref_scheme !== '' && $ref_scheme === $can_scheme)
                            || ($is_https && $ref_scheme === 'https' && $can_scheme === 'http' && $ref_port === 443 && !isset($can_parts['port']));
                        $port_matches = ($ref_port > 0 && $ref_port === $can_port)
                            || ($is_https && $ref_scheme === 'https' && $can_scheme === 'http' && $ref_port === 443 && !isset($can_parts['port']));

                        $has_trusted_same_site_referer = ($ref_host === $can_host) && $scheme_matches && $port_matches;
                    }
                }

                $has_browser_accept_context = !empty($ctx->headers['accept-language'])
                    || !empty($ctx->server['HTTP_ACCEPT_LANGUAGE'])
                    || !empty($ctx->headers['accept'])
                    || !empty($ctx->server['HTTP_ACCEPT']);
                $is_crawler_or_scraper_ua = $ua !== ''
                    && preg_match('/\b(?:meta-webindexer|meta-externalagent|meta-externalfetcher|facebookexternalhit|Googlebot|Bingbot|Applebot|PetalBot|Bytespider|SemrushBot|AhrefsBot|GPTBot|ClaudeBot|PerplexityBot|OAI-SearchBot|Claude-SearchBot)\b|crawler|spider|scraper/i', $ua) === 1;

                if ($has_trusted_same_site_referer) {
                    $risk_score += 15;
                } elseif ($referer === '' && $has_browser_accept_context && !$is_crawler_or_scraper_ua) {
                    $risk_score += 20;
                } else {
                    $risk_score += 40;
                }
                $signals[] = 'missing_render_timestamp';
            }
        }

        // Heuristic 3b: WebDriver / CDP Headless Automation Signals (+45 risk)
        $has_webdriver_signal = preg_match('/\b(?:HeadlessChrome|Playwright|Puppeteer|Selenium|PhantomJS)\b/i', $ua) === 1
            || !empty($ctx->headers['x-devtools-emulate-network-conditions-client-id'])
            || !empty($ctx->server['HTTP_X_DEVTOOLS_EMULATE_NETWORK_CONDITIONS_CLIENT_ID'])
            || !empty($ctx->headers['sec-webdriver'])
            || !empty($ctx->server['HTTP_SEC_WEBDRIVER']);
        if ($has_webdriver_signal) {
            $risk_score += 45;
            $signals[] = 'webdriver_cdp_automation';
        }

        // Heuristic 3c: RFC 9421 HTTP Message Signatures (Signature-Input / Signature) validation
        $sig_input = (string) ($ctx->headers['signature-input'] ?? ($ctx->server['HTTP_SIGNATURE_INPUT'] ?? ''));
        $sig_value = (string) ($ctx->headers['signature'] ?? ($ctx->server['HTTP_SIGNATURE'] ?? ''));
        if ($sig_input !== '' || $sig_value !== '') {
            $valid_sig_structure = $sig_input !== '' && $sig_value !== ''
                && str_contains($sig_input, 'keyid=')
                && str_contains($sig_input, 'created=');
            $sig_expired = false;
            if ($valid_sig_structure && preg_match('/created=(\d+)/', $sig_input, $sm)) {
                $created_ts = (int) $sm[1];
                if ($created_ts > 0 && abs(time() - $created_ts) > 300) {
                    $sig_expired = true;
                }
            }
            if (!$valid_sig_structure || $sig_expired) {
                $risk_score += 35;
                $signals[] = 'invalid_http_message_signature';
            }
        }

        // Heuristic 4: Zero-Asset Crawl Pattern (+40 risk)
        // Track rapid page-navigation bursts in a time-bucketed 60s window while excluding background
        // AJAX/REST/wc-ajax subrequests so multi-plugin WooCommerce storefronts behind CDNs never inflate hits.
        $req_uri_lc = strtolower($ctx->uri);
        $is_api_subrequest = str_contains($req_uri_lc, '/wp-json/')
            || str_contains($req_uri_lc, 'rest_route=')
            || str_contains($req_uri_lc, 'wc-ajax=')
            || str_contains($req_uri_lc, 'admin-ajax.php')
            || str_contains($req_uri_lc, 'admin-post.php')
            || (function_exists('wp_doing_ajax') && wp_doing_ajax());

        if (!$is_api_subrequest) {
            $session_key = 'ai_hit_' . substr(hash('xxh128', $ctx->ip . ($ctx->userAgent ?: '')), 0, 16);
            $hits = self::increment_session_hits($session_key, 60);
            $has_accept_lang = !empty($ctx->headers['accept-language']) || !empty($ctx->server['HTTP_ACCEPT_LANGUAGE']);
            $accept_hdr = strtolower((string) ($ctx->headers['accept'] ?? ($ctx->server['HTTP_ACCEPT'] ?? '')));
            $has_html_accept = $accept_hdr !== '' && str_contains($accept_hdr, 'text/html');
            if ($hits > 45 || (!$has_accept_lang && !$has_html_accept && $hits > 25)) {
                $risk_score += 40;
                $signals[] = 'zero_asset_high_velocity';
            }
        }

        // Action Decision: If risk score >= 60, evaluate API-native 429 vs browser WebCrypto PoW
        if ($risk_score >= 60) {
            // Skip HTML WebCrypto PoW on non-interactive browser discovery/icon resources (cannot execute JS)
            $req_path = strtolower((string) (wp_parse_url($ctx->uri, PHP_URL_PATH) ?: $ctx->uri));
            $req_path = '/' . ltrim($req_path, '/');
            if (
                $ctx->method === 'GET'
                && (
                    in_array($req_path, ['/favicon.ico', '/favicon.png', '/robots.txt', '/ads.txt', '/app-ads.txt', '/.well-known/security.txt'], true)
                    || str_starts_with($req_path, '/apple-touch-icon')
                )
            ) {
                return null;
            }

            $can_translate = function_exists('did_action') && did_action('init');
            /* translators: %s: Comma-separated list of behavioral threat signals */
            $challenge_fmt = $can_translate
                /* translators: %s: Comma-separated list of behavioral threat signals */
                ? __('Browser integrity validation required (signals: %s).', 'webcare-pro-security')
                : 'Browser integrity validation required (signals: %s).';

            // Check if this is an API / REST / AJAX call or a declared non-JS crawler on a read-only crawl (which cannot solve WebCrypto PoW)
            $is_api_or_rest = str_contains($ctx->uri, '/wp-json/') || str_contains($ctx->uri, 'rest_route=') || (function_exists('wp_doing_ajax') && wp_doing_ajax());
            $is_non_js_crawler = $is_read_only_crawl && $ua !== '' && preg_match('/\b(?:PetalBot|Bytespider|Sogou|YandexBot|YandexImages|YandexMobileBot|Baiduspider|SemrushBot|AhrefsBot|DotBot|MJ12bot|BLEXBot|Googlebot|AdsBot-Google|Mediapartners-Google|Google-InspectionTool|GoogleOther|Storebot-Google|Bingbot|AdIdxBot|BingPreview|MSNBot|Applebot|DuckDuckBot|DuckAssistBot|Slurp|SeznamBot|Qwantify|Qwantbot|MojeekBot|Yeti|NaverBot|Bravebot|Amazonbot|YouBot|OAI-SearchBot|Claude-SearchBot|PerplexityBot|meta-webindexer|meta-externalfetcher|meta-externalagent|facebookexternalhit|facebookcatalog|Facebot|Pinterestbot|LinkedInBot|Twitterbot|TelegramBot|Slackbot|Discordbot)\b/i', $ua) === 1;
            if ($is_api_or_rest || $is_non_js_crawler) {
                // Return lightweight 429 rate limit verdict instead of rendering HTML PoW challenge
                return new WafVerdict(
                    'rate_limit',
                    $is_non_js_crawler ? 'WAF-CRAWLER-VELOCITY-THROTTLE' : 'WAF-AI-AGENT-API-RATELIMIT',
                    $is_non_js_crawler ? 'Automated crawler velocity throttled.' : 'Automated high-velocity API access pattern restricted.',
                    [
                        'category'    => 'AI Threat Defense',
                        'risk_score'  => $risk_score,
                        'signals'     => $signals,
                        'status_code' => 429,
                        'retry_after' => 120,
                    ]
                );
            }

            // Favicon and browser icon discovery requests can target an icon in a subdirectory.
            if ($ctx->method === 'GET' && $ctx->effectiveMethod === 'GET' && $ctx->restRoute === ''
                && !str_contains($req_path, '.php')
                && preg_match('#/(?:favicon(?:\.ico)?(?:-[0-9]+x[0-9]+)?\.(?:ico|png|svg)|apple-touch-icon[^/]*\.png)$#i', $req_path) === 1
            ) {
                return null;
            }

            return WafVerdict::challenge(
                'WAF-AI-AGENT-STEPUP',
                sprintf(
                    /* translators: %s: Comma-separated behavioral signals */
                    $challenge_fmt,
                    implode(', ', $signals)
                ),
                [
                    'category'    => 'AI Threat Defense',
                    'risk_score'  => $risk_score,
                    'signals'     => $signals,
                    'status_code' => 429,
                ]
            );
        }

        return null;
    }

    /**
     * Check if request belongs to an authenticated user, verified shopper, or machine API/AJAX call.
     */
    private static function is_exempt_session(RequestContext $ctx): bool {
        // 1. Logged-in WordPress user
        if (function_exists('is_user_logged_in') && is_user_logged_in()) {
            return true;
        }

        // 2. Cookie check for logged-in user: Must validate cryptographic auth cookie to prevent forgery
        if (!empty($ctx->cookies)) {
            foreach ($ctx->cookies as $name => $val) {
                if (str_starts_with((string) $name, 'wordpress_logged_in_')) {
                    if (function_exists('wp_validate_auth_cookie')) {
                        $user_id = wp_validate_auth_cookie((string) $val, 'logged_in');
                        if (!empty($user_id)) {
                            return true;
                        }
                    }
                }
            }
        }

        // 3. Active WooCommerce or Membership shopper session
        if (class_exists(CommerceSessionGuard::class) && CommerceSessionGuard::has_active_shopper_session()) {
            return true;
        }

        // 4. AJAX or WooCommerce JSON endpoints (strictly validate wc-ajax against known WooCommerce actions or require valid WC session)
        $wc_ajax_act = !empty($ctx->queryParams['wc-ajax'])
            ? sanitize_key((string) $ctx->queryParams['wc-ajax'])
            : (!empty($ctx->formParams['wc-ajax']) ? sanitize_key((string) $ctx->formParams['wc-ajax']) : '');

        if ($wc_ajax_act !== '') {
            $allowed_wc_ajax = [
                'get_refreshed_fragments', 'apply_coupon', 'remove_coupon', 'update_shipping_method',
                'checkout', 'get_cart_totals', 'add_to_cart', 'remove_from_cart',
            ];
            if (in_array($wc_ajax_act, $allowed_wc_ajax, true) || (class_exists(CommerceSessionGuard::class) && CommerceSessionGuard::has_active_shopper_session())) {
                return true;
            }
        }

        return false;
    }

    /**
     * Verify HMAC-signed render timestamp (ts:sig).
     *
     * @param string $field Raw field value in format "timestamp:signature".
     * @return float Verified timestamp or 0.0 on mismatch.
     */
    public static function verify_render_timestamp(string $field): float {
        if ($field === '' || !str_contains($field, ':')) {
            return 0.0;
        }

        $parts = explode(':', $field, 2);
        if (count($parts) !== 2) {
            return 0.0;
        }

        [$ts_str, $sig] = $parts;
        $ts = (float) $ts_str;
        if ($ts <= 0.0) {
            return 0.0;
        }

        $secret = class_exists(SecretVault::class)
            ? SecretVault::get_key()
            : (defined('AUTH_KEY') && AUTH_KEY !== '' ? AUTH_KEY : '');
        if ($secret === '') {
            return 0.0;
        }

        $expected = hash_hmac('sha256', "render_ts:{$ts_str}", $secret);
        if (!hash_equals($expected, $sig)) {
            return 0.0;
        }

        return $ts;
    }

    /**
     * Generate an HMAC-signed render timestamp string for hidden form inputs.
     *
     * @return string "timestamp:signature"
     */
    public static function generate_render_timestamp(): string {
        $now = (string) microtime(true);
        $secret = class_exists(SecretVault::class)
            ? SecretVault::get_key()
            : (defined('AUTH_KEY') && AUTH_KEY !== '' ? AUTH_KEY : '');
        $sig = $secret !== '' ? hash_hmac('sha256', "render_ts:{$now}", $secret) : '';
        return "{$now}:{$sig}";
    }

    /**
     * Memory-efficient session hit counter with cross-request durability.
     * Hierarchy:
     * 1. Fast APCu in-memory counter.
     * 2. Persistent WP Object Cache (Redis / Memcached via wp_cache_add / wp_cache_incr / wp_cache_set).
     * 3. Bounded transient fallback (never a PHP static array that resets across HTTP requests).
     *
     * @param string $key Cache key.
     * @param int $ttl Time to live in seconds.
     * @return int Current hit count.
     */
    private static function increment_session_hits(string $key, int $ttl = 60): int {
        $window_seconds = max(1, $ttl);
        $key = $key . '_' . (int) floor(time() / $window_seconds);

        // 1. Fast APCu in-memory counter
        if (function_exists('apcu_inc') && ini_get('apc.enabled') && (php_sapi_name() !== 'cli' || ini_get('apc.enable_cli'))) {
            $success = false;
            $val = apcu_inc($key, 1, $success, $window_seconds);
            if ($success) {
                return (int) $val;
            }
            if (function_exists('apcu_store')) {
                apcu_store($key, 1, $window_seconds);
                return 1;
            }
        }

        // 2. Persistent External Object Cache (Redis / Memcached) if configured
        if (function_exists('wp_using_ext_object_cache') && wp_using_ext_object_cache()) {
            if (function_exists('wp_cache_incr')) {
                $val = wp_cache_incr($key, 1, 'webcare_ai_sess');
                if ($val !== false) {
                    return (int) $val;
                }
            }
            $val = function_exists('wp_cache_get') ? wp_cache_get($key, 'webcare_ai_sess') : false;
            $count = ($val !== false) ? ((int) $val + 1) : 1;
            if (function_exists('wp_cache_set')) {
                wp_cache_set($key, $count, 'webcare_ai_sess', $window_seconds);
            }
            return $count;
        }

        // 3. Durable bounded transient fallback (cross-request tracking)
        $transient_key = 'webcareproscan_ai_h_' . substr(hash('xxh128', $key), 0, 16);
        $val = get_transient($transient_key);
        $count = ($val !== false && is_numeric($val)) ? ((int) $val + 1) : 1;
        set_transient($transient_key, $count, $window_seconds);
        return $count;
    }
}
