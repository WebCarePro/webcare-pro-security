<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall;

use WebCareProScanner\Contracts\RequestContext;
use WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine;
use WebCareProScanner\System\SettingsManager;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Bot Recon Defense & AI Scraper Shield
 *
 * Provides:
 * 1. Fake Search Engine Crawler Detection:
 *    Detects requests claiming to be Googlebot, Bingbot, Applebot, Yahoo Slurp, DuckDuckBot, Yandex, Baidu, etc.
 *    Validates authenticity via official vendor CIDRs and reverse DNS lookup (PTR) followed by forward DNS confirmation (A/AAAA).
 *    Results are transiently cached for 24 hours to prevent repeated DNS resolution overhead.
 *    Any crawler impersonating genuine FCrDNS search engines is blocked as an adversarial reconnaissance probe.
 *
 * 2. AI Scraper & Unethical Harvester Shield:
 *    Identifies and blocks aggressive AI model scrapers (e.g. GPTBot, CCBot, Bytespider, ClaudeBot, meta-externalagent).
 *
 * 3. Dynamic Virtual robots.txt Ingestion:
 *    Automatically injects standard Disallow directives for AI scrapers into WordPress virtual robots.txt.
 */
class BotReconDefense {

    /**
     * Map of supported search engine, indexing & social link-preview crawlers and their authorized FCrDNS host suffixes.
     */
    private const SEARCH_BOTS = [
        'googlebot'              => ['googlebot.com', 'google.com'],
        'adsbot-google'          => ['googlebot.com', 'google.com'],
        'google-adwords-instant' => ['googlebot.com', 'google.com'],
        'mediapartners-google'   => ['googlebot.com', 'google.com'],
        'apis-google'           => ['googlebot.com', 'google.com'],
        'google-inspectiontool' => ['googlebot.com', 'google.com'],
        'googleother'           => ['googlebot.com', 'google.com'],
        'storebot-google'       => ['googlebot.com', 'google.com'],
        'google-read-aloud'     => ['googlebot.com', 'google.com'],
        'feedfetcher-google'    => ['googlebot.com', 'google.com'],
        'bingbot'               => ['search.msn.com', 'bing.com'],
        'adidxbot'              => ['search.msn.com', 'bing.com'],
        'bingpreview'           => ['search.msn.com', 'bing.com'],
        'msnbot'                => ['search.msn.com', 'bing.com'],
        'applebot'              => ['applebot.apple.com', 'apple.com'],
        'slurp'                 => ['crawl.yahoo.net', 'yahoo.com', 'yahoodns.net'],
        'duckduckbot'           => ['duckduckgo.com'],
        'yandex'                => ['yandex.ru', 'yandex.net', 'yandex.com'],
        'baiduspider'           => ['baidu.com', 'baidu.jp'],
        'seznambot'             => ['seznam.cz'],
        'qwantify'              => ['qwant.com'],
        'qwantbot'              => ['qwant.com'],
        'bleriot'               => ['qwant.com'],
        'mojeekbot'             => ['mojeek.com'],
        'yeti/'                 => ['naver.com', 'naver.jp'],
        'naverbot'              => ['naver.com', 'naver.jp'],
        'sogou web spider'      => ['sogou.com'],
        'sogou inst spider'     => ['sogou.com'],
        'sogou pic spider'      => ['sogou.com'],
        'bravebot'              => ['brave.com'],
        'ecosia'                => ['ecosia.org'],
        'kagibot'               => ['kagi.com'],
        'meta-webindexer'       => ['fbsv.net', 'tfbnw.net', 'facebook.com'],
        'meta-externalfetcher'  => ['fbsv.net', 'tfbnw.net', 'facebook.com'],
        'facebookexternalhit'   => ['fbsv.net', 'tfbnw.net', 'facebook.com'],
        'facebookcatalog'       => ['fbsv.net', 'tfbnw.net', 'facebook.com'],
        'facebot'               => ['fbsv.net', 'tfbnw.net', 'facebook.com'],
        'pinterestbot'          => ['pinterest.com', 'pinterestcrawler.com'],
        'linkedinbot'           => ['linkedin.com', 'fwd.linkedin.com'],
        'telegrambot'           => ['telegram.org'],
        'twitterbot'            => ['twttr.com', 'twitter.com'],
    ];

    /**
     * Map of AI search citation & answer-engine crawlers (governed by waf_ai_allow_search_citations).
     */
    private const AI_CITATION_BOTS = [
        'oai-searchbot'    => ['openai.com'],
        'perplexitybot'    => ['perplexity.ai'],
        'claude-searchbot' => ['anthropic.com'],
        'duckassistbot'    => ['duckduckgo.com'],
        'amazonbot'        => ['crawl.amazonbot.amazon'],
        'youbot'           => ['you.com'],
    ];

    /**
     * Crawlers whose genuine infrastructure uses cloud Elastic IPs / transit subnets without guaranteed
     * brand-matching PTR records. These bots require official CIDR or positive FCrDNS to become 'verified',
     * and generic upstream cloud PTRs resolve to 'unknown' (not verified) rather than false 'conflicting' bans.
     */
    private const CIDR_PRIMARY_BOTS = [
        'duckduckbot',
        'duckassistbot',
        'seznambot',
        'qwantify',
        'qwantbot',
        'bleriot',
        'mojeekbot',
        'bravebot',
        'ecosia',
        'kagibot',
        'meta-webindexer',
        'meta-externalfetcher',
        'facebookexternalhit',
        'facebookcatalog',
        'facebot',
        'pinterestbot',
        'linkedinbot',
        'twitterbot',
        'telegrambot',
        'oai-searchbot',
        'perplexitybot',
        'claude-searchbot',
        'youbot',
    ];

    /**
     * Map of recognized SEO audit crawlers and their authorized FCrDNS domain suffixes.
     */
    private const SEO_BOTS = [
        'ahrefsbot'    => ['ahrefs.com', 'ahrefs.net'],
        'semrushbot'   => ['semrush.com'],
        'siteauditbot' => ['semrush.com'],
        'dotbot'       => ['moz.com', 'seomoz.org'],
        'rogerbot'     => ['moz.com', 'seomoz.org'],
        'mj12bot'                => ['majestic12.co.uk'],
        'seokicks'               => ['seokicks.de'],
        'geedoshopproductfinder' => ['geedo.com'],
    ];

    /**
     * Map of recognized desktop audit spiders.
     * These spiders typically run from auditor workstation/office IPs without fixed PTR records.
     */
    private const DESKTOP_SPIDERS = [
        'screaming frog' => 'Screaming Frog SEO Spider',
        'sitebulb'       => 'Sitebulb SEO Spider',
    ];

    /**
     * Official Verified Search Crawler Network CIDR Ranges (IPv4 & IPv6).
     * High-speed authoritative fallback when reverse DNS PTR queries fail, time out,
     * or are blocked by container network resolvers (e.g. Docker, NAT environments).
     */
    private const CRAWLER_CIDR_RANGES = [
        'googlebot' => [
            // Strict Googlebot-specific crawl CIDRs (excluding broad GCP Cloud/Services subnets)
            '66.249.64.0/19',
            '64.233.160.0/19',
            '72.14.192.0/18',
            '209.85.128.0/17',
            '108.177.8.0/21',
            '216.58.192.0/19',
            '34.22.85.0/27',
            '35.247.243.240/28',
            '192.178.4.0/22',
            // Googlebot Primary IPv6 Subnets
            '2001:4860::/32',
            '2404:6800::/32',
            '2a00:1450::/32',
            '2c0f:fb50::/32',
        ],
        'bingbot' => [
            // Strict Bingbot-specific crawl CIDRs (excluding broad Azure customer subnets)
            '157.55.39.0/24',
            '207.46.13.0/24',
            '40.77.167.0/24',
            '13.66.139.0/24',
            '13.66.144.0/24',
            '52.167.144.0/24',
        ],
        'oai-searchbot' => [
            // OpenAI published search crawler IP ranges
            '20.171.206.0/24',
            '20.171.207.0/24',
            '40.83.2.0/24',
        ],
        'perplexitybot' => [
            // Exact Perplexity-published crawler IP ranges (broad shared Fastly /16 ranges removed)
            // Unrelated Fastly clients cannot spoof PerplexityBot; fallback uses cached FCrDNS
        ],
        'claude-searchbot' => [
            // Anthropic Claude search citation IP ranges
            '160.79.104.0/23',
        ],
        'dotbot' => [
            // Official Moz DotBot crawler subnet
            '216.244.64.0/19',
        ],
        'geedoshopproductfinder' => [
            // Official Geedo SIA e-commerce product discovery crawler subnet
            '83.99.206.0/24',
        ],
    ];

    /**
     * Map of verified uptime & performance monitoring services and their authorized reverse DNS host suffixes.
     */
    private const MONITORING_BOTS = [
        'uptimerobot' => ['uptimerobot.com'],
        'pingdom'     => ['pingdom.com'],
        'statuscake'  => ['statuscake.com'],
        'betteruptime'=> ['betteruptime.com'],
        'gtmetrix'    => ['gtmetrix.com'],
    ];

    /**
     * Known AI scrapers & training harvesters User-Agent signatures.
     */
    private const AI_SCRAPERS = [
        'gptbot'              => 'OpenAI GPTBot',
        'chatgpt-user'        => 'ChatGPT Web Crawler',
        'ccbot'               => 'Common Crawl Bot',
        'bytespider'          => 'ByteDance Spider',
        'anthropic-ai'        => 'Anthropic AI Crawler',
        'claudebot'           => 'ClaudeBot',
        'perplexitybot'       => 'Perplexity AI Bot',
        'meta-externalagent'  => 'Meta AI Training Scraper',
        'applebot-extended'   => 'Apple AI Training Scraper',
        'google-extended'     => 'Google AI Training Scraper',
        'diffbot'             => 'Diffbot Harvester',
        'cohere-ai'           => 'Cohere AI Harvester',
        'omgili'              => 'Omgili Web Scraper',
        'facebookexternalhit' => false, // Verified Meta link-preview crawler
    ];

    public const CRON_HOOK_DNS_VERIFY       = 'webcareproscan_verify_bot_dns_bg';
    public const OPTION_DNS_QUEUE           = 'webcareproscan_bot_dns_queue';
    public const OPTION_VERIFIED_DNS_INDEX  = 'webcareproscan_verified_bot_dns_index';
    private const MAX_DNS_QUEUE_SIZE        = 20;
    private const MAX_VERIFIED_INDEX_SIZE   = 500;

    /**
     * Initialize Dynamic robots.txt Hook and Background Crawler DNS Verification Worker.
     */
    public static function init() {
        add_filter('robots_txt', [__CLASS__, 'filter_dynamic_robots_txt'], 10, 2);
        add_action(self::CRON_HOOK_DNS_VERIFY, [__CLASS__, 'process_background_dns_queue']);
    }

    /**
     * Inspect Bot / User-Agent against Fake Search Engine and AI Scraper Shields
     *
     * @param string      $client_ip
     * @param string      $user_agent
     * @param array       $settings
     * @param string|null $request_uri
     * @param string|null $method
     * @return array|null Returns rule definition if suspicious/blocked, or null if allowed.
     */
    public static function inspect_bot(
        string $client_ip,
        string $user_agent,
        array $settings,
        ?string $request_uri = null,
        ?string $method = null,
        ?RequestContext $request = null
    ): ?array {
        if (empty($user_agent)) {
            return null;
        }

        // 0. Check Website-Owner Custom Search Engine & Crawler Registry first
        if (class_exists(CustomCrawlerRegistry::class)) {
            $custom_res = CustomCrawlerRegistry::inspect_request($client_ip, $user_agent, $request_uri, $method);
            if ($custom_res['action'] === 'block') {
                return [
                    'id'          => $custom_res['rule_id'] ?: 'BOT-CUSTOM-CRAWLER-BLOCKED',
                    'name'        => $custom_res['reason'],
                    'description' => $custom_res['reason'],
                    'category'    => 'Bot Recon Defense',
                    'match_type'  => 'Custom Crawler Policy',
                    'match_value' => substr($user_agent, 0, 150),
                ];
            }
            if ($custom_res['action'] === 'allow' && $custom_res['verified']) {
                return null;
            }
        }

        $ua_lower         = strtolower($user_agent);
        $claimed_search   = self::detect_claimed_search_bot($ua_lower);
        $claimed_citation = self::detect_claimed_citation_bot($ua_lower);
        $claimed_seo      = self::detect_claimed_seo_bot($ua_lower);
        $claimed_desktop  = self::detect_claimed_desktop_spider($ua_lower);

        $bot_label = null;
        if ($claimed_search !== null) {
            $bot_label = ucfirst(rtrim($claimed_search, '/'));
        } elseif ($claimed_citation !== null) {
            $bot_label = ucfirst($claimed_citation);
        } elseif ($claimed_seo !== null) {
            $bot_label = ucfirst($claimed_seo);
        } elseif ($claimed_desktop !== null) {
            $bot_label = $claimed_desktop;
        }

        // 1. Strict Read-Only Crawl Jail:
        // Genuine search engines, AI citation bots, SEO suites, and desktop spiders ONLY crawl public URLs with GET/HEAD/OPTIONS
        // (plus the two public Form Armor token-issuance endpoints triggered when JS-capable crawlers render pages with forms).
        // If any crawler attempts a state-mutating method (POST/PUT/DELETE) or touches auth/cart/admin endpoints,
        // it is an adversarial spoof or crawler exploit attempt - immediately block it.
        if (
            $bot_label !== null
            && !self::is_read_only_public_crawl($request_uri, $method)
            && !self::is_public_form_token_issuance_request($request_uri, $method)
        ) {
            $req_method = $method ?? (isset($_SERVER['REQUEST_METHOD']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'])) : 'GET');
            $req_uri    = $request_uri ?? (isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '/');

            return [
                'id'          => 'BOT-CRAWLER-MUTATION-BLOCKED',
                'name'        => 'Crawler Restricted to Read-Only Public URLs (' . $bot_label . ')',
                'category'    => 'Bot Recon Defense',
                'match_type'  => 'Crawler State-Mutation / Auth Violation',
                'match_value' => sprintf('Bot "%s" attempted non-crawl request (%s %s)', $bot_label, $req_method, substr($req_uri, 0, 100)),
            ];
        }

        // 2. Check AI Scrapers & Crawler Policy (3-Switch Controls)
        $ai_bot_matched = self::match_ai_scraper($ua_lower);
        if ($ai_bot_matched) {
            // Switch 1: Allow ONLY IP/rDNS-verified search & citation assistants (OAI-SearchBot, PerplexityBot, Claude-SearchBot, etc.)
            $allow_citations = !empty($settings['waf_ai_allow_search_citations']);
            if ($allow_citations && self::is_verified_ai_citation_bot($client_ip, $user_agent, $request_uri, $method)) {
                return null;
            }

            // Switch 2: Token-bucket HTTP 429 rate limit or block for bulk training harvesters
            $throttle_training = !empty($settings['waf_ai_throttle_training_scrapers']);
            if ($throttle_training || !empty($settings['waf_block_ai_scrapers'])) {
                // Apply token-bucket rate limiting (max 10 requests / minute)
                $hit_res = \WebCareProScanner\Firewall\Core\FastLocalStore::increment('ai_harvester', md5($client_ip), 60, 1);
                $hits    = (int) $hit_res['count'] - 1;

                if ($hits > 10 || !empty($settings['waf_block_ai_scrapers'])) {
                    return [
                        'id'          => 'BOT-AI-SCRAPER-BLOCKED',
                        'name'        => 'AI Content Scraper / Harvester Rate-Limited (' . $ai_bot_matched . ')',
                        'category'    => 'Bot Recon Defense',
                        'match_type'  => 'User-Agent Signature',
                        'match_value' => substr($user_agent, 0, 150),
                    ];
                }
            }
        }

        // 2b. Check Commercial / SEO Crawler Policy & Multi-Level Subnet Swarms (PetalBot, Bytespider, etc.)
        if (class_exists('\\WebCareProScanner\\Firewall\\Core\\SubnetSwarmGuard')) {
            $swarm_decision = \WebCareProScanner\Firewall\Core\SubnetSwarmGuard::inspect_crawler_swarm($client_ip, $user_agent, $settings, $request);
            if ($swarm_decision !== null) {
                if ($swarm_decision['action'] === 'block') {
                    return [
                        'id'          => $swarm_decision['rule_id'] ?? 'WAF-CRAWLER-POLICY-BLOCKED',
                        'name'        => 'Commercial Crawler Blocked by Policy',
                        'category'    => 'Bot Recon Defense',
                        'match_type'  => 'Crawler Policy',
                        'match_value' => $swarm_decision['message'] ?? 'Crawler blocked',
                    ];
                }
                if ($swarm_decision['action'] === 'throttle') {
                    return [
                        'id'          => $swarm_decision['rule_id'] ?? 'WAF-SUBNET-SWARM-THROTTLE',
                        'name'        => 'Commercial Crawler Rate Limited',
                        'category'    => 'Bot Recon Defense',
                        'description' => $swarm_decision['message'] ?? 'Crawler throttled',
                        'match_type'  => 'Crawler Rate Limit',
                        'status_code' => 429,
                        'retry_after' => $swarm_decision['retry_after'] ?? 120,
                    ];
                }
            }
        }

        // 3. Check Fake Search Engine & Cloud SEO Crawler Spoofing (Zero synchronous DNS on request path)
        // Treat 'unknown' strictly as pending verification (never verified, never auto-blocked as spoofing).
        // Block as BOT-FAKE-CRAWLER-SPOOF only when background FCrDNS has confirmed a 'conflicting' PTR/forward-DNS verdict.
        if (!empty($settings['waf_block_fake_bots'])) {
            $spoof_check_bot = $claimed_search ?? $claimed_citation;
            if ($spoof_check_bot !== null) {
                $dns_state = self::get_cached_bot_dns_state($client_ip, $spoof_check_bot);
                if ($dns_state === 'conflicting') {
                    $clean_label = ucfirst(rtrim($spoof_check_bot, '/'));
                    return [
                        'id'          => 'BOT-FAKE-CRAWLER-SPOOF',
                        'name'        => 'Fake Search Engine Crawler Spoofing Detected (' . $clean_label . ')',
                        'description' => 'Fake Search Engine Crawler Spoofing Detected (' . $clean_label . ')',
                        'category'    => 'Bot Recon Defense',
                        'match_type'  => 'Reverse DNS Verification Failure',
                        'match_value' => 'IP: ' . $client_ip . ' claiming UA: ' . substr($user_agent, 0, 100),
                    ];
                }
            } elseif ($claimed_seo !== null) {
                $dns_state = self::get_cached_bot_dns_state($client_ip, $claimed_seo);
                if ($dns_state === 'conflicting') {
                    return [
                        'id'          => 'BOT-FAKE-CRAWLER-SPOOF',
                        'name'        => 'Fake SEO Crawler Spoofing Detected (' . ucfirst($claimed_seo) . ')',
                        'description' => 'Fake SEO Crawler Spoofing Detected (' . ucfirst($claimed_seo) . ')',
                        'category'    => 'Bot Recon Defense',
                        'match_type'  => 'Reverse DNS Verification Failure',
                        'match_value' => 'IP: ' . $client_ip . ' claiming UA: ' . substr($user_agent, 0, 100),
                    ];
                }
            }
            // Desktop spiders (Screaming Frog, Sitebulb) run from local user IPs, so they don't have fixed PTR records;
            // they are soft-allowed on read-only public crawl requests.
        }

        return null;
    }

    /**
     * Check if User Agent matches known AI Scrapers
     */
    public static function match_ai_scraper(string $ua_lower): ?string {
        foreach (self::AI_SCRAPERS as $signature => $label) {
            if ($label !== false && strpos($ua_lower, $signature) !== false) {
                return $label;
            }
        }
        return null;
    }

    /**
     * Detect if User Agent claims to be a well-known search or link-preview crawler
     * (excluding foundation-model training opt-out tokens like applebot-extended / google-extended / meta-externalagent).
     */
    public static function detect_claimed_search_bot(string $ua_lower): ?string {
        if (
            str_contains($ua_lower, 'applebot-extended')
            || str_contains($ua_lower, 'google-extended')
            || str_contains($ua_lower, 'meta-externalagent')
        ) {
            return null;
        }

        foreach (self::SEARCH_BOTS as $bot_key => $domains) {
            if (str_contains($ua_lower, $bot_key)) {
                return $bot_key;
            }
        }
        return null;
    }

    /**
     * Detect if User Agent claims to be a recognized AI search citation crawler.
     */
    public static function detect_claimed_citation_bot(string $ua_lower): ?string {
        foreach (self::AI_CITATION_BOTS as $bot_key => $domains) {
            if (str_contains($ua_lower, $bot_key)) {
                return $bot_key;
            }
        }
        return null;
    }

    /**
     * Detect if User Agent claims to be a recognized SEO crawler.
     */
    public static function detect_claimed_seo_bot(string $ua_lower): ?string {
        foreach (self::SEO_BOTS as $bot_key => $domains) {
            if (str_contains($ua_lower, $bot_key)) {
                return $bot_key;
            }
        }
        return null;
    }

    /**
     * Detect if User Agent claims to be a recognized desktop SEO spider.
     */
    public static function detect_claimed_desktop_spider(string $ua_lower): ?string {
        foreach (self::DESKTOP_SPIDERS as $token => $label) {
            if (str_contains($ua_lower, $token)) {
                return $label;
            }
        }
        return null;
    }

    /**
     * Verify that the current request is strictly a read-only public URL crawl.
     * Search engines and SEO analyzers must NEVER sign up, log in, submit forms,
     * add items to cart, execute checkouts, or send state-mutating HTTP methods.
     *
     * @param string|null $request_uri Optional URI to evaluate (defaults to $_SERVER['REQUEST_URI'])
     * @param string|null $method Optional HTTP method to evaluate (defaults to $_SERVER['REQUEST_METHOD'])
     * @return bool True if strictly read-only public URL crawl, false otherwise.
     */
    public static function is_read_only_public_crawl(?string $request_uri = null, ?string $method = null): bool {
        $req_method = strtoupper($method ?? (isset($_SERVER['REQUEST_METHOD']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'])) : 'GET'));
        if (!in_array($req_method, ['GET', 'HEAD', 'OPTIONS'], true)) {
            return false;
        }

        $raw_uri = $request_uri ?? (isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '/');
        $uri     = strtolower($raw_uri);
        $path    = (string) (wp_parse_url($uri, PHP_URL_PATH) ?: $uri);
        $query   = (string) (wp_parse_url($uri, PHP_URL_QUERY) ?: (isset($_SERVER['QUERY_STRING']) ? strtolower(sanitize_text_field(wp_unslash($_SERVER['QUERY_STRING']))) : ''));

        // Normalize URL encoded characters
        $path  = rawurldecode($path);
        $query = rawurldecode($query);

        $normalized_path = '/' . ltrim($path, '/');
        $trimmed_path    = rtrim($normalized_path, '/');

        // Interactive, authentication, account creation, and admin paths are forbidden for crawlers
        if ($trimmed_path === '/wp-admin' || str_starts_with($normalized_path, '/wp-admin/')) {
            return false;
        }

        // Store pages (/cart, /checkout, /my-account) are permitted for verified search crawlers only when:
        // A) Request method is GET or HEAD (read-only)
        // B) Request has no query string ($query === ''), EXCEPT read-only /checkout/order-received/ URLs
        //    carrying strictly benign receipt/analytics parameters (e.g. Google-Read-Aloud fetching ?key=wc_order_...)
        $is_order_received = ($trimmed_path === '/checkout/order-received' || str_starts_with($normalized_path, '/checkout/order-received/'));
        if ($is_order_received && $query !== '') {
            $order_q = [];
            parse_str($query, $order_q);
            $benign_exact = ['key', 'fbclid', 'gclid', 'msclkid', 'mc_cid', 'mc_eid', '_ga', '_gl', 'utm_nooverride'];
            foreach (array_keys($order_q) as $q_key) {
                $k_lower = strtolower((string) $q_key);
                if ($k_lower === '' || (!in_array($k_lower, $benign_exact, true) && !str_starts_with($k_lower, 'utm_'))) {
                    return false;
                }
            }
        } else {
            $store_paths = ['/my-account', '/checkout', '/cart'];
            foreach ($store_paths as $s_path) {
                if ($trimmed_path === $s_path || str_starts_with($normalized_path, $s_path . '/')) {
                    if ($query !== '') {
                        return false; // Any query params on cart/checkout/my-account are forbidden for crawlers
                    }
                }
            }
        }

        // Script-specific filenames
        $forbidden_scripts = [
            'wp-login.php',
            'wp-register.php',
            'wp-signup.php',
            'wp-activate.php',
            'xmlrpc.php',
            'wp-comments-post.php',
            'wp-trackback.php',
        ];
        foreach ($forbidden_scripts as $script) {
            if ($trimmed_path === '/' . $script || str_ends_with($trimmed_path, '/' . $script)) {
                return false;
            }
        }

        // Forbidden transactional, account, or cart query parameters on GET requests
        if ($query !== '' && preg_match('/(?:^|&)(?:action=(?:register|lostpassword|retrievepassword|resetpass|rp|login|logout)|wc-ajax=|add-to-cart=|remove_item=)/i', $query)) {
            return false;
        }

        return true;
    }

    /**
     * Check whether a request strictly targets WebCare Pro's public lazy form-token issuance
     * endpoint (`/wp-json/webcare-pro-security/v1/form-token` with GET/POST or
     * `admin-ajax.php?action=webcare_form_token` with POST), keeping token-minting velocity limits
     * active while avoiding false `BOT-CRAWLER-MUTATION-BLOCKED` strikes on headless crawlers.
     */
    public static function is_public_form_token_issuance_request(?string $request_uri = null, ?string $method = null): bool {
        $req_method = strtoupper($method ?? (isset($_SERVER['REQUEST_METHOD']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'])) : 'GET'));
        if (!in_array($req_method, ['GET', 'POST'], true)) {
            return false;
        }

        $raw_uri   = $request_uri ?? (isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '/');
        $clean_uri = str_replace(["\0", "\r", "\n"], '', $raw_uri);
        if (str_contains($clean_uri, '..') || str_contains(rawurldecode($clean_uri), '..')) {
            return false;
        }

        $path_raw  = (string) (wp_parse_url($clean_uri, PHP_URL_PATH) ?: $clean_uri);
        $query_raw = (string) (wp_parse_url($clean_uri, PHP_URL_QUERY) ?: (isset($_SERVER['QUERY_STRING']) ? sanitize_text_field(wp_unslash((string) $_SERVER['QUERY_STRING'])) : ''));
        $norm_path = '/' . ltrim(strtolower(rawurldecode($path_raw)), '/');
        $trim_path = rtrim($norm_path, '/');

        // 1. Canonical REST endpoint: GET/POST /wp-json/webcare-pro-security/v1/form-token (including subdirectory installs)
        if (
            $trim_path === '/wp-json/webcare-pro-security/v1/form-token'
            || str_ends_with($trim_path, '/wp-json/webcare-pro-security/v1/form-token')
        ) {
            return true;
        }

        // 2. Plain-permalink REST endpoint: ?rest_route=/webcare-pro-security/v1/form-token
        if (($trim_path === '' || $trim_path === '/' || str_ends_with($trim_path, '/index.php')) && $query_raw !== '') {
            parse_str($query_raw, $q_params);
            if (isset($q_params['rest_route']) && is_string($q_params['rest_route'])) {
                $rest_route = '/' . trim(strtolower($q_params['rest_route']), '/');
                if ($rest_route === '/webcare-pro-security/v1/form-token') {
                    return true;
                }
            }
        }

        // 3. Fallback Admin-AJAX endpoint: GET or POST /wp-admin/admin-ajax.php?action=webcare_form_token
        // Must have both query and POST `action` (if present) strictly equal to `webcare_form_token`.
        if (in_array($req_method, ['GET', 'POST'], true) && ($trim_path === '/wp-admin/admin-ajax.php' || str_ends_with($trim_path, '/wp-admin/admin-ajax.php'))) {
            $q_action = '';
            if ($query_raw !== '') {
                parse_str($query_raw, $q_params);
                if (isset($q_params['action'])) {
                    if (!is_string($q_params['action'])) {
                        return false;
                    }
                    $q_action = strtolower(trim($q_params['action']));
                }
            }

            // phpcs:disable WordPress.Security.NonceVerification.Missing -- Pre-auth crawler read-only check verifying exact stateless token action
            $post_action = '';
            if (isset($_POST['action'])) {
                if (!is_string($_POST['action'])) {
                    return false;
                }
                $post_action = strtolower(trim(sanitize_text_field(wp_unslash($_POST['action']))));
            }
            // phpcs:enable WordPress.Security.NonceVerification.Missing

            if ($q_action !== '' && $post_action !== '' && $q_action !== $post_action) {
                return false;
            }

            $effective_action = $post_action !== '' ? $post_action : $q_action;
            return $effective_action === 'webcare_form_token';
        }

        return false;
    }

    /**
     * Confirm forward DNS resolution (IPv4 A and IPv6 AAAA) matches the connecting IP.
     */
    private static function forward_dns_matches_ip(string $hostname, string $ip): bool {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $single = @gethostbyname($hostname);
            if ($single === $ip) {
                return true;
            }
            $all_v4 = @gethostbynamel($hostname);
            return is_array($all_v4) && in_array($ip, $all_v4, true);
        }

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) && function_exists('dns_get_record')) {
            $target_bin = @inet_pton($ip);
            if ($target_bin === false) {
                return false;
            }
            $records = @dns_get_record($hostname, DNS_AAAA);
            if (is_array($records)) {
                foreach ($records as $rec) {
                    if (!empty($rec['ipv6']) && is_string($rec['ipv6'])) {
                        $cand_bin = @inet_pton($rec['ipv6']);
                        if ($cand_bin !== false && hash_equals($target_bin, $cand_bin)) {
                            return true;
                        }
                    }
                }
            }
        }

        return false;
    }

    private const OPTION_DNS_QUEUE_LOCK = 'webcareproscan_bot_dns_queue_lock';

    /**
     * Acquire an ownership-fenced atomic mutex lock for DNS queue mutations.
     * Uses add_option() for initial acquisition and an atomic SQL compare-and-swap (CAS)
     * on expired locks so concurrent stale-lock recovery can never delete another worker's lock.
     *
     * @return string|null Lock value ("<expires>:<token>") on success, or null if locked.
     */
    private static function acquire_dns_queue_lock(int $ttl = 15): ?string {
        global $wpdb;

        $now        = time();
        $lock_value = ($now + $ttl) . ':' . bin2hex(random_bytes(16));

        return RuntimeSqlRaspEngine::run_internal_query(static function () use ($wpdb, $now, $lock_value): ?string {
            if (add_option(self::OPTION_DNS_QUEUE_LOCK, $lock_value, '', 'no')) {
                return $lock_value;
            }

            $existing = (string) get_option(self::OPTION_DNS_QUEUE_LOCK, '');
            if ($existing === '' || !str_contains($existing, ':')) {
                return null;
            }

            [$exp_str] = explode(':', $existing, 2);
            if (!ctype_digit($exp_str) || $now <= (int) $exp_str) {
                return null;
            }

            // Atomic CAS stale-lock takeover: succeeds ONLY if option_value still matches the exact stale token
            if (isset($wpdb) && is_object($wpdb) && !empty($wpdb->options) && method_exists($wpdb, 'prepare') && method_exists($wpdb, 'query')) {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Atomic CAS stale-lock takeover
                $updated = $wpdb->query(
                    $wpdb->prepare(
                        "UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND option_value = %s",
                        $lock_value,
                        self::OPTION_DNS_QUEUE_LOCK,
                        $existing
                    )
                );
                if ($updated === 1) {
                    wp_cache_delete(self::OPTION_DNS_QUEUE_LOCK, 'options');
                    return $lock_value;
                }
                return null;
            }

            return null;
        });
    }

    /**
     * Release the DNS queue mutex lock strictly if the caller still owns the exact lock token.
     */
    private static function release_dns_queue_lock(string $lock_value): void {
        global $wpdb;

        RuntimeSqlRaspEngine::run_internal_query(static function () use ($wpdb, $lock_value): void {
            if (isset($wpdb) && is_object($wpdb) && !empty($wpdb->options) && method_exists($wpdb, 'prepare') && method_exists($wpdb, 'query')) {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Atomic owner-fenced lock release
                $wpdb->query(
                    $wpdb->prepare(
                        "DELETE FROM {$wpdb->options} WHERE option_name = %s AND option_value = %s",
                        self::OPTION_DNS_QUEUE_LOCK,
                        $lock_value
                    )
                );
                wp_cache_delete(self::OPTION_DNS_QUEUE_LOCK, 'options');
                return;
            }

            if ((string) get_option(self::OPTION_DNS_QUEUE_LOCK, '') === $lock_value) {
                delete_option(self::OPTION_DNS_QUEUE_LOCK);
            }
        });
    }

    /**
     * Resolve cached tri-state crawler verification status without executing synchronous DNS on the request path.
     *
     * States:
     * - 'verified': IP matches authoritative vendor CIDRs or previously passed background FCrDNS.
     * - 'conflicting': Background FCrDNS confirmed a mismatched non-vendor PTR hostname.
     * - 'unknown': Outside static CIDRs and not yet resolved (queued for bounded background WP-Cron lookup).
     *
     * @param string $ip
     * @param string $bot_key
     * @return string 'verified'|'conflicting'|'unknown'
     */
    public static function get_cached_bot_dns_state(string $ip, string $bot_key): string {
        // Skip private or local IPs (never verified)
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return 'unknown';
        }

        $allowed_domains = self::SEARCH_BOTS[$bot_key] ?? self::AI_CITATION_BOTS[$bot_key] ?? self::SEO_BOTS[$bot_key] ?? [];
        if (empty($allowed_domains)) {
            return 'unknown';
        }

        // 1. Authoritative Vendor CIDR check first (zero DNS latency & zero timeout risk)
        if (self::is_search_bot_in_official_cidrs($ip, $bot_key)) {
            return 'verified';
        }

        // 2. Check cached tri-state verdict (zero synchronous DNS on HTTP request path)
        $transient_key = 'webcareproscan_bot_dns_v2_' . md5($ip . '_' . $bot_key);
        $cached = \WebCareProScanner\Firewall\Core\FastLocalStore::get('bot_dns', $transient_key, false);
        if ($cached === 'failed') {
            return 'unknown';
        }
        if (is_string($cached) && in_array($cached, ['verified', 'conflicting', 'unknown'], true)) {
            return $cached;
        }

        // 3. Enqueue bounded background WP-Cron resolution; only cache 'unknown' for 5m if enqueue persisted
        if (self::enqueue_background_dns_lookup($ip, $bot_key)) {
            \WebCareProScanner\Firewall\Core\FastLocalStore::set('bot_dns', $transient_key, 'unknown', 300);
        }

        return 'unknown';
    }

    /**
     * Resolve cached FCrDNS state for custom search engine entries without executing synchronous DNS.
     *
     * @param string             $ip
     * @param string             $bot_key
     * @param array<int, string> $allowed_domains
     * @param bool               $enqueue_on_miss
     * @return string 'verified'|'conflicting'|'unknown'
     */
    public static function get_cached_custom_bot_dns_state(
        string $ip,
        string $bot_key,
        array $allowed_domains,
        bool $enqueue_on_miss = true
    ): string {
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE) || empty($allowed_domains)) {
            return 'unknown';
        }

        $transient_key = 'webcareproscan_bot_dns_v2_' . md5($ip . '_' . $bot_key);
        $cached        = \WebCareProScanner\Firewall\Core\FastLocalStore::get('bot_dns', $transient_key, false);
        if ($cached === 'failed') {
            return 'unknown';
        }
        if (is_string($cached) && in_array($cached, ['verified', 'conflicting', 'unknown'], true)) {
            return $cached;
        }

        if ($enqueue_on_miss && self::enqueue_background_dns_lookup($ip, $bot_key, $allowed_domains)) {
            \WebCareProScanner\Firewall\Core\FastLocalStore::set('bot_dns', $transient_key, 'unknown', 300);
        }

        return 'unknown';
    }

    /**
     * Enqueue an IP/bot pair for asynchronous background FCrDNS verification under an atomic mutex lock.
     *
     * @param array<int, string> $custom_domains Optional domain suffixes for custom crawlers.
     * @return bool True if entry is persisted in the background queue, false if lock/cap/write failed.
     */
    private static function enqueue_background_dns_lookup(string $ip, string $bot_key, array $custom_domains = []): bool {
        if (!\WebCareProScanner\Core\PrivacyGate::is_channel_allowed(\WebCareProScanner\Core\PrivacyGate::CHANNEL_VISITOR_DNS)) {
            return false;
        }
        $lock_token = self::acquire_dns_queue_lock();
        if ($lock_token === null) {
            return false;
        }

        $enqueued = false;
        try {
            $queue = get_option(self::OPTION_DNS_QUEUE, []);
            if (!is_array($queue)) {
                $queue = [];
            }

            $entry_key = md5($ip . '_' . $bot_key);
            if (isset($queue[$entry_key])) {
                $enqueued = true;
            } elseif (count($queue) < self::MAX_DNS_QUEUE_SIZE) {
                $item = [
                    'ip'      => $ip,
                    'bot_key' => $bot_key,
                    'queued'  => time(),
                ];
                if (!empty($custom_domains)) {
                    $item['domains'] = array_values($custom_domains);
                }
                $queue[$entry_key] = $item;
                $enqueued = RuntimeSqlRaspEngine::update_internal_option(self::OPTION_DNS_QUEUE, $queue, false);
            }
        } finally {
            self::release_dns_queue_lock($lock_token);
        }

        if ($enqueued && function_exists('wp_next_scheduled') && function_exists('wp_schedule_single_event')) {
            if (!wp_next_scheduled(self::CRON_HOOK_DNS_VERIFY)) {
                wp_schedule_single_event(time() + 10, self::CRON_HOOK_DNS_VERIFY);
            }
        }

        return $enqueued;
    }

    /**
     * Background WP-Cron worker that atomically claims and drains queued IPs under mutex lock,
     * then executes PTR + IPv4/IPv6 forward DNS verification outside the lock so concurrent
     * enqueues arriving during DNS resolution are never lost.
     */
    public static function process_background_dns_queue(): void {
        $lock_token = self::acquire_dns_queue_lock();
        if ($lock_token === null) {
            return;
        }

        $claimed = [];
        try {
            $queue = get_option(self::OPTION_DNS_QUEUE, []);
            if (is_array($queue) && !empty($queue)) {
                // Only treat drain as a successful claim if clearing the persisted queue succeeds
                if (RuntimeSqlRaspEngine::update_internal_option(self::OPTION_DNS_QUEUE, [], false)) {
                    $claimed = $queue;
                }
            }
        } finally {
            self::release_dns_queue_lock($lock_token);
        }

        if (empty($claimed) || !\WebCareProScanner\Core\PrivacyGate::is_transport_allowed(\WebCareProScanner\Core\PrivacyGate::CHANNEL_VISITOR_DNS, 'dns')) {
            return;
        }

        foreach ($claimed as $item) {
            if (!is_array($item) || empty($item['ip']) || empty($item['bot_key'])) {
                continue;
            }
            $ip      = (string) $item['ip'];
            $bot_key = (string) $item['bot_key'];
            $allowed_domains = self::SEARCH_BOTS[$bot_key] ?? self::AI_CITATION_BOTS[$bot_key] ?? self::SEO_BOTS[$bot_key] ?? [];
            if (empty($allowed_domains) && !empty($item['domains']) && is_array($item['domains'])) {
                $allowed_domains = array_values(array_filter(array_map('strval', $item['domains'])));
            }
            if (empty($allowed_domains)) {
                continue;
            }

            $transient_key = 'webcareproscan_bot_dns_v2_' . md5($ip . '_' . $bot_key);
            $state = 'unknown';
            $ttl   = 600;

            $hostname = @gethostbyaddr($ip);
            if (!empty($hostname) && $hostname !== $ip) {
                $hostname_lower = strtolower(rtrim($hostname, '.'));
                $domain_matches = false;
                foreach ($allowed_domains as $domain) {
                    if ($hostname_lower === $domain || str_ends_with($hostname_lower, '.' . $domain)) {
                        $domain_matches = true;
                        break;
                    }
                }

                if ($domain_matches && self::forward_dns_matches_ip($hostname, $ip)) {
                    $state = 'verified';
                    $ttl   = DAY_IN_SECONDS;
                    self::record_verified_dns_ip_index($ip, $bot_key, time() + $ttl);
                } elseif (in_array($bot_key, self::CIDR_PRIMARY_BOTS, true)) {
                    $state = 'unknown';
                    $ttl   = 3600;
                } else {
                    $state = 'conflicting';
                    $ttl   = DAY_IN_SECONDS;
                }
            }

            \WebCareProScanner\Firewall\Core\FastLocalStore::set('bot_dns', $transient_key, $state, $ttl);
        }
    }

    /**
     * Validate genuine search crawler using official CIDRs and cached background FCrDNS.
     * Never performs synchronous DNS resolution on the request path, and never treats 'unknown' as verified.
     */
    public static function verify_search_bot_reverse_dns(string $ip, string $bot_key): bool {
        return self::get_cached_bot_dns_state($ip, $bot_key) === 'verified';
    }

    /**
     * Check whether a read-only public crawl belongs to an official non-CIDR crawler (such as Amazonbot,
     * Slurp, Yandex, Baiduspider, Naver, Sogou, or recognized SEO crawlers) whose async FCrDNS lookup
     * is currently pending ('unknown') rather than failed/conflicting.
     *
     * Never exempts crawlers that publish authoritative static CIDRs (Googlebot, Bingbot, Applebot, Meta, OpenAI,
     * Perplexity, Claude) or AI training scrapers (meta-externalagent, GPTBot).
     */
    public static function is_pending_async_fcrdns_crawler(
        string $ip,
        string $user_agent,
        ?string $uri = null,
        ?string $method = null
    ): bool {
        if ($ip === '' || $user_agent === '') {
            return false;
        }
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return false;
        }
        if (!self::is_read_only_public_crawl($uri, $method)) {
            return false;
        }

        $settings = SettingsManager::get_settings();
        $lower_ua = strtolower($user_agent);

        $candidate_bots = [
            'slurp',
            'yandex',
            'baiduspider',
            'yeti/',
            'naverbot',
            'sogou web spider',
            'sogou inst spider',
            'sogou pic spider',
        ];
        if (!isset($settings['waf_ai_allow_search_citations']) || !empty($settings['waf_ai_allow_search_citations'])) {
            $candidate_bots[] = 'amazonbot';
        }
        if (empty($settings['waf_block_seo_bots'])) {
            $candidate_bots = array_merge($candidate_bots, [
                'ahrefsbot',
                'semrushbot',
                'siteauditbot',
                'dotbot',
                'rogerbot',
                'mj12bot',
                'seokicks',
            ]);
        }

        $matched_bot = null;
        foreach ($candidate_bots as $token) {
            if (str_contains($lower_ua, $token)) {
                $matched_bot = $token;
                break;
            }
        }
        if ($matched_bot === null) {
            return false;
        }

        $cache_key    = 'webcareproscan_bot_dns_v2_' . md5($ip . '_' . $matched_bot);
        $cached_state = \WebCareProScanner\Firewall\Core\FastLocalStore::get('bot_dns', $cache_key, false);
        if ($cached_state === 'failed' || $cached_state === 'conflicting') {
            return false;
        }

        $dns_state = self::get_cached_bot_dns_state($ip, $matched_bot);
        return $dns_state === 'verified' || $dns_state === 'unknown';
    }

    /**
     * Check if client IP belongs to official verified search crawler CIDR ranges.
     */
    public static function is_search_bot_in_official_cidrs(string $ip, string $bot_key): bool {
        $normalized_key = match ($bot_key) {
            'adsbot-google', 'google-adwords-instant', 'mediapartners-google', 'apis-google', 'google-read-aloud', 'feedfetcher-google' => 'google-special',
            'google-inspectiontool', 'googleother', 'storebot-google' => 'googlebot',
            'adidxbot', 'bingpreview', 'msnbot' => 'bingbot',
            'duckassistbot' => 'duckduckbot',
            'yandex' => 'yandexbot',
            'qwantbot', 'bleriot' => 'qwantify',
            'meta-webindexer', 'meta-externalfetcher', 'facebookexternalhit', 'facebookcatalog', 'facebot' => 'meta-crawler',
            default => $bot_key,
        };

        if (class_exists('\\WebCareProScanner\\Firewall\\OfficialCrawlerRegistry')) {
            if (
                OfficialCrawlerRegistry::is_ip_in_crawler_cidrs($ip, $bot_key)
                || OfficialCrawlerRegistry::is_ip_in_crawler_cidrs($ip, $normalized_key)
                || ($normalized_key === 'google-special' && OfficialCrawlerRegistry::is_ip_in_crawler_cidrs($ip, 'googlebot'))
            ) {
                return true;
            }
        }

        $cidrs = self::CRAWLER_CIDR_RANGES[$bot_key] ?? self::CRAWLER_CIDR_RANGES[$normalized_key] ?? [];
        if (empty($cidrs)) {
            return false;
        }

        foreach ($cidrs as $cidr) {
            if (class_exists('\\WebCareProScanner\\Firewall\\FirewallEngine') && FirewallEngine::ip_in_range($ip, $cidr)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Check whether an incoming request belongs to an authenticated, verified search engine or link-preview crawler.
     *
     * @param string      $ip Client IP address.
     * @param string      $user_agent Client User-Agent string.
     * @param string|null $request_uri Optional URI to evaluate.
     * @param string|null $method Optional HTTP method to evaluate.
     * @return bool True if genuine search/preview crawler, false otherwise.
     */
    /**
     * Verify official search-engine / SEO-crawler IP ownership independent of request URI/method.
     * Used by ViolationResponder so verified Google/Bing/Applebot IPs are never auto-banned or pushed to Cloudflare Edge.
     */
    public static function is_verified_search_engine_ip(
        string $ip,
        string $user_agent,
        ?string $request_uri = null,
        ?string $method = null
    ): bool {
        if (empty($user_agent)) {
            return false;
        }

        if (class_exists(CustomCrawlerRegistry::class)) {
            $custom_res = CustomCrawlerRegistry::inspect_request($ip, $user_agent, $request_uri, $method);
            if ($custom_res['action'] === 'block') {
                return false;
            }
            if ($custom_res['action'] === 'allow' && $custom_res['verified']) {
                return true;
            }
        }

        $ua_lower = strtolower($user_agent);
        $bot_key  = self::detect_claimed_search_bot($ua_lower);

        if ($bot_key !== null) {
            return self::verify_search_bot_reverse_dns($ip, $bot_key);
        }

        $seo_key = self::detect_claimed_seo_bot($ua_lower);
        if ($seo_key !== null) {
            return self::verify_search_bot_reverse_dns($ip, $seo_key);
        }

        return false;
    }

    /**
     * Check whether an incoming request belongs to a genuine verified search crawler
     * (Googlebot, Bingbot, Applebot, DuckDuckBot, Yahoo Slurp, Yandex, Baiduspider)
     * strictly on read-only public crawl endpoints.
     *
     * @param string      $ip Client IP address.
     * @param string      $user_agent Client User-Agent string.
     * @param string|null $request_uri Optional URI to evaluate.
     * @param string|null $method Optional HTTP method to evaluate.
     * @return bool
     */
    public static function is_genuine_search_engine(
        string $ip,
        string $user_agent,
        ?string $request_uri = null,
        ?string $method = null
    ): bool {
        if (empty($user_agent) || !self::is_read_only_public_crawl($request_uri, $method)) {
            return false;
        }

        return self::is_verified_search_engine_ip($ip, $user_agent, $request_uri, $method);
    }

    /**
     * Check whether an incoming request belongs to an authenticated, verified AI citation bot
     * (OAI-SearchBot, PerplexityBot, Claude-SearchBot, DuckAssistBot, Amazonbot, YouBot, meta-webindexer).
     *
     * Validates:
     * 1. Request is strictly a read-only public crawl (GET/HEAD/OPTIONS).
     * 2. Client IP matches verified vendor IP ranges or passes cached FCrDNS confirmation.
     *
     * @param string      $ip Client IP address.
     * @param string      $user_agent Client User-Agent string.
     * @param string|null $request_uri Optional URI to evaluate.
     * @param string|null $method Optional HTTP method to evaluate.
     * @return bool True if verified AI citation bot, false otherwise.
     */
    public static function is_verified_ai_citation_bot(
        string $ip,
        string $user_agent,
        ?string $request_uri = null,
        ?string $method = null
    ): bool {
        if (empty($user_agent) || !self::is_read_only_public_crawl($request_uri, $method)) {
            return false;
        }

        $ua_lower = strtolower($user_agent);
        $matched_bot = self::detect_claimed_citation_bot($ua_lower);
        if ($matched_bot === null && str_contains($ua_lower, 'meta-webindexer')) {
            $matched_bot = 'meta-webindexer';
        }

        if ($matched_bot === null) {
            return false;
        }

        return self::verify_search_bot_reverse_dns($ip, $matched_bot);
    }

    /**
     * Check whether a target IP is a verified search engine, AI citation crawler (including Amazonbot/YouBot),
     * SEO crawler, or social link-preview crawler — independently of the current request's User-Agent.
     * Used by Cloudflare Edge ban safety guards so admin/async IP bans never block verified crawlers.
     *
     * @param string $ip
     * @return bool
     */
    public static function is_ip_verified_crawler(string $ip): bool {
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return false;
        }

        if (
            class_exists('\\WebCareProScanner\\Firewall\\OfficialCrawlerRegistry')
            && OfficialCrawlerRegistry::is_ip_in_any_search_or_preview_crawler_cidrs($ip)
        ) {
            return true;
        }

        // Check cached positive FCrDNS verification across all search, AI citation (Amazonbot, YouBot, etc.), and SEO crawlers
        $all_bot_keys = array_unique(array_merge(
            array_keys(self::SEARCH_BOTS),
            array_keys(self::AI_CITATION_BOTS),
            array_keys(self::SEO_BOTS)
        ));

        foreach ($all_bot_keys as $bot_key) {
            $transient_key = 'webcareproscan_bot_dns_v2_' . md5($ip . '_' . $bot_key);
            if (\WebCareProScanner\Firewall\Core\FastLocalStore::get('bot_dns', $transient_key, false) === 'verified') {
                return true;
            }
        }

        if (class_exists(CustomCrawlerRegistry::class) && CustomCrawlerRegistry::is_ip_verified_custom_crawler($ip)) {
            return true;
        }

        return false;
    }

    /**
     * Check whether an IP or CIDR target overlaps any verified crawler CIDR
     * (official built-in crawlers, custom search engines, or enumerable positive FCrDNS IPs).
     *
     * @param string $target_ip_or_cidr
     * @return bool
     */
    public static function is_target_overlapping_verified_crawler(string $target_ip_or_cidr): bool {
        $target = trim($target_ip_or_cidr);
        if ($target === '') {
            return false;
        }

        if (!str_contains($target, '/')) {
            return self::is_ip_verified_crawler($target);
        }

        if (
            class_exists(OfficialCrawlerRegistry::class)
            && OfficialCrawlerRegistry::does_target_overlap_search_or_preview_crawler($target)
        ) {
            return true;
        }

        if (
            class_exists(CustomCrawlerRegistry::class)
            && CustomCrawlerRegistry::does_target_overlap_verified_custom_crawler($target)
        ) {
            return true;
        }

        $index = get_option(self::OPTION_VERIFIED_DNS_INDEX, []);
        if (is_array($index) && !empty($index['entries']) && is_array($index['entries'])) {
            $now = time();
            foreach ($index['entries'] as $row) {
                if (!is_array($row) || empty($row['ip']) || (int) ($row['expires_at'] ?? 0) < $now) {
                    continue;
                }
                if (Core\ClientIpResolver::cidrs_overlap($target, (string) $row['ip'])) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Determine whether cached FCrDNS-only crawler identities (e.g. Amazonbot, YouBot, Yahoo Slurp, Yeti,
     * or custom FCrDNS engines whose positive transients cannot be safely enumerated in a complete IP index)
     * require conservatively disallowing broad CIDR bans.
     *
     * @param array<string, mixed> $settings
     * @return bool
     */
    public static function has_unenumerable_fcrdns_crawlers(array $settings = []): bool {
        if (!empty($settings['waf_ai_allow_search_citations']) || !empty($settings['waf_block_fake_bots'])) {
            return true;
        }

        if (class_exists(CustomCrawlerRegistry::class)) {
            foreach (CustomCrawlerRegistry::get_all_crawlers() as $entry) {
                if (!empty($entry['enabled']) && ($entry['policy'] ?? 'allow') === 'allow' && !empty($entry['fcrdns_suffixes'])) {
                    return true;
                }
            }
        }

        $index = get_option(self::OPTION_VERIFIED_DNS_INDEX, []);
        return is_array($index) && (!empty($index['overflowed']) || !empty($index['entries']));
    }

    /**
     * Record a positively FCrDNS-verified crawler IP in the enumerable index under mutex lock.
     */
    private static function record_verified_dns_ip_index(string $ip, string $bot_key, int $expires_at): void {
        $lock_token = self::acquire_dns_queue_lock();
        if ($lock_token === null) {
            return;
        }

        try {
            $now   = time();
            $index = get_option(self::OPTION_VERIFIED_DNS_INDEX, []);
            if (!is_array($index) || empty($index['entries']) || !is_array($index['entries'])) {
                $index = ['entries' => [], 'overflowed' => false];
            }

            $entries = array_filter(
                $index['entries'],
                static fn($row): bool => is_array($row) && !empty($row['ip']) && (int) ($row['expires_at'] ?? 0) >= $now
            );

            $key = md5($ip . '_' . $bot_key);
            if (!isset($entries[$key]) && count($entries) >= self::MAX_VERIFIED_INDEX_SIZE) {
                $index['overflowed'] = true;
            } else {
                $entries[$key] = [
                    'ip'         => $ip,
                    'bot_key'    => $bot_key,
                    'expires_at' => $expires_at,
                ];
            }

            $index['entries'] = $entries;
            RuntimeSqlRaspEngine::update_internal_option(self::OPTION_VERIFIED_DNS_INDEX, $index, false);
        } finally {
            self::release_dns_queue_lock($lock_token);
        }
    }

    /**
     * Check whether an incoming request belongs to an authenticated, verified uptime monitoring service
     * (UptimeRobot, Pingdom, StatusCake, BetterUptime, GTmetrix).
     *
     * @param string      $ip
     * @param string      $user_agent
     * @param array       $settings
     * @param string|null $request_uri
     * @param string|null $method
     * @return bool
     */
    public static function is_genuine_uptime_monitor(
        string $ip,
        string $user_agent,
        array $settings,
        ?string $request_uri = null,
        ?string $method = null
    ): bool {
        if (empty($settings['waf_allow_uptime_monitors']) || empty($user_agent) || !self::is_read_only_public_crawl($request_uri, $method)) {
            return false;
        }

        $ua_lower = strtolower($user_agent);
        $matched_key = null;
        foreach (self::MONITORING_BOTS as $bot_key => $domains) {
            if (strpos($ua_lower, $bot_key) !== false) {
                $matched_key = $bot_key;
                break;
            }
        }

        if ($matched_key === null) {
            return false;
        }

        // Validate via cached DNS PTR / Forward A record check
        $transient_key = 'webcareproscan_monitor_dns_' . md5($ip . '_' . $matched_key);
        $cached = \WebCareProScanner\Firewall\Core\FastLocalStore::get('monitor_dns', $transient_key, false);
        if ($cached !== false) {
            return ($cached === 'genuine');
        }

        // Skip private or local IPs
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return false;
        }

        if (!\WebCareProScanner\Core\PrivacyGate::is_channel_allowed(\WebCareProScanner\Core\PrivacyGate::CHANNEL_VISITOR_DNS)) {
            return false;
        }
        $allowed_domains = self::MONITORING_BOTS[$matched_key] ?? [];
        $is_genuine = false;

        $hostname = @gethostbyaddr($ip);
        if (!empty($hostname) && $hostname !== $ip) {
            $hostname_lower = strtolower($hostname);
            $domain_matches = false;
            foreach ($allowed_domains as $domain) {
                if ($hostname_lower === $domain || str_ends_with($hostname_lower, '.' . $domain)) {
                    $domain_matches = true;
                    break;
                }
            }

            if ($domain_matches) {
                $resolved_ip = @gethostbyname($hostname);
                if ($resolved_ip === $ip) {
                    $is_genuine = true;
                }
            }
        }

        \WebCareProScanner\Firewall\Core\FastLocalStore::set('monitor_dns', $transient_key, $is_genuine ? 'genuine' : 'fake', DAY_IN_SECONDS);
        return $is_genuine;
    }

    /**
     * Check whether an incoming request belongs to a recognized synthetic performance audit tool
     * (WebPageTest, Chrome Lighthouse, Google PageSpeed, GTmetrix, SpeedCurve, Pingdom TMS).
     *
     * @param string      $user_agent
     * @param string|null $request_uri
     * @param string|null $method
     * @return bool
     */
    public static function is_synthetic_performance_tool(
        string $user_agent,
        ?string $request_uri = null,
        ?string $method = null
    ): bool {
        if (empty($user_agent) || !self::is_read_only_public_crawl($request_uri, $method)) {
            return false;
        }

        // WebPageTest test agent token (e.g. PTST/261109.195727) or explicit WebPageTest
        if (str_contains($user_agent, 'PTST/') || stripos($user_agent, 'WebPageTest') !== false) {
            return true;
        }

        // Chrome Lighthouse / Google PageSpeed Insights
        if (stripos($user_agent, 'Chrome-Lighthouse') !== false || stripos($user_agent, 'Google-PageSpeed') !== false || stripos($user_agent, 'PageSpeed') !== false) {
            return true;
        }

        // GTmetrix synthetic testing runner
        if (stripos($user_agent, 'GTmetrix') !== false) {
            return true;
        }

        // SpeedCurve synthetic runner
        if (stripos($user_agent, 'SpeedCurve') !== false) {
            return true;
        }

        // Pingdom TMS (Transaction Monitoring System)
        if (stripos($user_agent, 'PingdomTMS') !== false) {
            return true;
        }

        return false;
    }

    /**
     * Append AI Scraper blocking rules to virtual robots.txt
     */
    public static function filter_dynamic_robots_txt(string $output, bool|string|int $public = true): string {
        $settings = SettingsManager::get_settings();

        $throttle_training = !empty($settings['waf_ai_throttle_training_scrapers']);
        $block_ai          = !empty($settings['waf_dynamic_robots_ai']) || !empty($settings['waf_block_ai_scrapers']);

        if (!$throttle_training && !$block_ai) {
            return $output;
        }

        $ai_rules = "\n# WebCare Pro Security - AI Content Harvester Rules\n";
        // Bulk training scrapers
        $training_scrapers = [
            'GPTBot', 'ChatGPT-User', 'CCBot', 'Bytespider', 'anthropic-ai',
            'ClaudeBot', 'meta-externalagent', 'Applebot-Extended', 'Google-Extended',
            'Diffbot', 'Cohere-ai',
        ];

        foreach ($training_scrapers as $bot) {
            $ai_rules .= "User-agent: " . $bot . "\n";
            $ai_rules .= "Disallow: /\n\n";
        }

        // Allow search citations if enabled
        if (empty($settings['waf_ai_allow_search_citations'])) {
            $ai_rules .= "User-agent: PerplexityBot\nDisallow: /\n\n";
            $ai_rules .= "User-agent: OAI-SearchBot\nDisallow: /\n\n";
            $ai_rules .= "User-agent: Claude-SearchBot\nDisallow: /\n\n";
            $ai_rules .= "User-agent: DuckAssistBot\nDisallow: /\n\n";
        }

        return $output . $ai_rules;
    }

    public const POW_COOKIE_NAME = 'webcare_pow_clearance';
    public const POW_DIFFICULTY  = 4; // 4 hex zeros = 16 leading zero bits (~65,536 hashes max)
    public const CLEARANCE_TTL   = 3600;

    /**
     * Verify if the client holds a valid PoW clearance cookie or just submitted a valid PoW solution.
     * Invoked when high-velocity reconnaissance or scraping anomaly is detected.
     */
    public static function verify_or_challenge_client(): void {
        $client_ip = class_exists('\\WebCareProScanner\\Firewall\\FirewallEngine') ? FirewallEngine::get_client_ip() : (isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '0.0.0.0');
        $ua        = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';

        if (self::has_valid_clearance_cookie($client_ip, $ua)) {
            return;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        if (isset($_POST['webcare_pow_challenge'], $_POST['webcare_pow_nonce'])) {
            // phpcs:ignore WordPress.Security.NonceVerification.Missing
            $challenge = sanitize_text_field(wp_unslash($_POST['webcare_pow_challenge']));
            // phpcs:ignore WordPress.Security.NonceVerification.Missing
            $nonce     = sanitize_text_field(wp_unslash($_POST['webcare_pow_nonce']));

            if (self::verify_pow_solution($challenge, $nonce, $client_ip, $ua)) {
                self::issue_clearance_cookie($client_ip, $ua);
                $req_uri = isset($_SERVER['REQUEST_URI']) ? esc_url_raw(wp_unslash($_SERVER['REQUEST_URI'])) : '/';
                wp_safe_redirect($req_uri);
                exit;
            }
        }

        self::render_webcrypto_challenge($client_ip, $ua);
    }

    /**
     * Inspect HTTP/2 & HTTP/3 pseudo-header ordering and letter-case anomalies.
     * Genuine modern web browsers (Chrome, Firefox, Safari) strictly send pseudo-headers
     * in standardized order (:method -> :authority -> :scheme -> :path) in lowercase.
     * Automated scripts (Python requests, Go net/http, custom cURL scrapers) often violate this.
     *
     * @return array|null Anomaly report if detected, null if clean or non-HTTP/2
     */
    public static function check_http2_pseudo_header_anomaly(): ?array {
        $protocol = isset($_SERVER['SERVER_PROTOCOL']) ? sanitize_text_field(wp_unslash($_SERVER['SERVER_PROTOCOL'])) : '';
        $is_h2 = (strpos($protocol, 'HTTP/2') !== false || strpos($protocol, 'HTTP/3') !== false || (!empty($_SERVER['HTTP2']) && $_SERVER['HTTP2'] === 'on'));

        // If not running under HTTP/2 or HTTP/3, skip check
        if (!$is_h2) {
            return null;
        }

        // Check if raw request headers can be retrieved
        $raw_headers = [];
        if (function_exists('getallheaders')) {
            $raw_headers = getallheaders();
        }

        if (empty($raw_headers) && is_array($_SERVER)) {
            foreach ($_SERVER as $k => $v) {
                if (str_starts_with($k, 'HTTP_')) {
                    $raw_headers[substr($k, 5)] = $v;
                }
            }
        }

        // Anomaly 1: Check for uppercase HTTP/2 headers if raw headers exposed
        if (!empty($raw_headers)) {
            foreach (array_keys($raw_headers) as $header_name) {
                if (is_string($header_name) && str_starts_with($header_name, ':')) {
                    if ($header_name !== strtolower($header_name)) {
                        return [
                            'anomaly'     => 'uppercase_pseudo_header',
                            'description' => sprintf('Invalid uppercase HTTP/2 pseudo-header detected: %s', esc_html($header_name)),
                            'severity'    => 'high',
                        ];
                    }
                }
            }
        }

        // Anomaly 2: Check for missing standard User-Agent or known script agent impersonating browser HTTP/2
        $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
        if (preg_match('/^(python|go-http-client|curl|libwww|aiohttp)/i', $ua)) {
            return [
                'anomaly'     => 'script_http2_signature',
                'description' => sprintf('Script scraper "%s" connecting over HTTP/2 with automated bot signature.', esc_html($ua)),
                'severity'    => 'medium',
            ];
        }

        // Anomaly 3: Client-Hint (Sec-CH-UA) Consistency Check (CAF Phase 3)
        // Modern Chromium browsers (Chrome >= 89, Edge >= 89) on HTTPS always emit Sec-CH-UA, Sec-CH-UA-Mobile, and Sec-CH-UA-Platform.
        // Scrapers claiming modern Chrome User-Agents without Client-Hints or with platform contradictions are flagged.
        $client_hint_anomaly = self::check_client_hint_consistency($ua, $raw_headers);
        if ($client_hint_anomaly !== null) {
            return $client_hint_anomaly;
        }

        return null;
    }

    /**
     * Inspect Client-Hint headers (Sec-CH-UA, Sec-CH-UA-Mobile, Sec-CH-UA-Platform)
     * against declared User-Agent.
     *
     * @param string $ua
     * @param array $headers
     * @return array|null Anomaly description or null
     */
    public static function check_client_hint_consistency(string $ua, array $headers): ?array {
        if (empty($ua) || !is_ssl()) {
            return null; // Client-Hints are standard on HTTPS
        }

        // Normalize header keys to uppercase for search
        $normalized = [];
        foreach ($headers as $k => $v) {
            $normalized[strtoupper(str_replace('-', '_', (string) $k))] = (string) $v;
        }

        $sec_ch_ua          = $normalized['SEC_CH_UA'] ?? ($normalized['HTTP_SEC_CH_UA'] ?? '');
        $sec_ch_ua_mobile   = $normalized['SEC_CH_UA_MOBILE'] ?? ($normalized['HTTP_SEC_CH_UA_MOBILE'] ?? '');
        $sec_ch_ua_platform = $normalized['SEC_CH_UA_PLATFORM'] ?? ($normalized['HTTP_SEC_CH_UA_PLATFORM'] ?? '');

        // Pattern: User-Agent claims modern Chrome on Desktop (Version >= 90)
        $is_modern_desktop_chrome = false;
        if (preg_match('/Chrome\/([0-9]{2,3})\./i', $ua, $matches)) {
            $version = (int) $matches[1];
            if ($version >= 95 && !preg_match('/(Mobile|Android|iPhone|iPad)/i', $ua)) {
                $is_modern_desktop_chrome = true;
            }
        }

        // Check 1: User-Agent claims modern Chrome desktop but Sec-CH-UA header is absent
        // NOTE: Privacy-focused browsers like Brave, Tor, or hardened Firefox forks intentionally strip Sec-CH-UA,
        // and search crawlers or privacy extensions may omit it. Do not hard-block; only evaluate if platform contradicts.

        // Check 2: Mobile Client-Hint mismatch (?1 on desktop UA)
        // Chrome Android ("Desktop site") and iPadOS ("Request Desktop Website") keep mobile hints while requesting desktop layouts.
        if (!empty($sec_ch_ua_mobile)) {
            $is_mobile_ua = (bool) preg_match('/(Mobile|Android|iPhone|iPad)/i', $ua);
            if ($sec_ch_ua_mobile === '?1' && !$is_mobile_ua) {
                $platform_hint = strtolower(trim($sec_ch_ua_platform, '" '));
                $is_desktop_mode_toggle = in_array($platform_hint, ['android', 'ios', 'ipados'], true)
                    || (bool) preg_match('/X11;\s*Linux\s+x86_64.*Chrome\//i', $ua)
                    || (bool) preg_match('/Macintosh;.*Mac\s+OS\s+X.*Version\/[\d.]+.*Safari\//i', $ua);

                if ($is_desktop_mode_toggle) {
                    return null;
                }

                return [
                    'anomaly'     => 'client_hint_mobile_mismatch',
                    'description' => 'Sec-CH-UA-Mobile indicates mobile client (?1) with non-mobile User-Agent.',
                    'severity'    => 'low',
                ];
            }
        }

        // Check 3: Platform contradiction (e.g. Windows UA with Linux/Android Client-Hint)
        if (!empty($sec_ch_ua_platform)) {
            $platform_clean = strtolower(trim($sec_ch_ua_platform, '" '));
            if ($platform_clean === 'windows' && preg_match('/(Linux|Macintosh|Android)/i', $ua)) {
                return [
                    'anomaly'     => 'client_hint_platform_mismatch',
                    'description' => 'Sec-CH-UA-Platform ("Windows") contradicts non-Windows operating system in User-Agent.',
                    'severity'    => 'high',
                ];
            } elseif ($platform_clean === 'linux' && preg_match('/(Windows NT|Macintosh)/i', $ua)) {
                return [
                    'anomaly'     => 'client_hint_platform_mismatch',
                    'description' => 'Sec-CH-UA-Platform ("Linux") contradicts Windows/Mac operating system in User-Agent.',
                    'severity'    => 'high',
                ];
            }
        }

        return null;
    }

    /**
     * Render the stateless WebCrypto Proof-of-Work (PoW) HTML5 challenge.
     * Public alias for active bot defense and suspicious IP mitigation.
     *
     * @param string $ip
     * @param string $action_context
     */
    public static function render_pow_challenge(string $ip, string $action_context = 'High-velocity probe'): void {
        $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
        self::render_webcrypto_challenge($ip, $ua);
    }

    /**
     * Retrieve a persistent, cryptographically secure salt for Proof-of-Work challenge and cookie signing.
     * Prevents static fallback strings if NONCE_KEY or AUTH_KEY constants are undefined.
     *
     * @param string $type 'nonce' | 'auth'
     * @return string
     */
    public static function get_secure_pow_salt(string $type = 'nonce'): string {
        if ($type === 'auth') {
            if (function_exists('wp_salt')) {
                return wp_salt('auth');
            }
            if (defined('AUTH_KEY') && AUTH_KEY !== '') {
                return AUTH_KEY;
            }
        } else {
            if (function_exists('wp_salt')) {
                return wp_salt('nonce');
            }
            if (defined('NONCE_KEY') && NONCE_KEY !== '') {
                return NONCE_KEY;
            }
        }

        $opt_key = 'webcareproscan_pow_salt_' . $type;
        $salt = get_option($opt_key);
        if (empty($salt) || !is_string($salt)) {
            $salt = function_exists('wp_generate_password')
                ? wp_generate_password(64, true, true)
                : hash('sha256', bin2hex(random_bytes(32)) . microtime());
            RuntimeSqlRaspEngine::update_internal_option($opt_key, $salt, false);
        }
        return $salt;
    }

    public static function generate_challenge(string $ip, string $ua, ?int $target_window = null): string {
        $window       = (string) ($target_window !== null ? $target_window : (int) floor(time() / 300)); // Valid for 5-minute window
        $challenge_id = bin2hex(random_bytes(16));
        $salt         = self::get_secure_pow_salt('nonce');
        $mac          = substr(hash_hmac('sha256', $ip . '|' . $ua . '|' . $window . '|' . $challenge_id, $salt), 0, 32);
        return $window . '.' . $challenge_id . '.' . $mac;
    }

    public static function verify_pow_solution(string $challenge, string $nonce, string $ip, string $ua): bool {
        $parts = explode('.', $challenge, 3);
        if (count($parts) !== 3) {
            return false;
        }
        [$window_str, $challenge_id, $mac] = $parts;
        if (!ctype_digit($window_str) || strlen($challenge_id) !== 32 || !ctype_xdigit($challenge_id) || strlen($mac) !== 32) {
            return false;
        }

        $cur_window = (int) floor(time() / 300);
        $window_int = (int) $window_str;
        if ($window_int !== $cur_window && $window_int !== ($cur_window - 1)) {
            return false;
        }

        $salt         = self::get_secure_pow_salt('nonce');
        $expected_mac = substr(hash_hmac('sha256', $ip . '|' . $ua . '|' . $window_int . '|' . $challenge_id, $salt), 0, 32);
        if (!hash_equals($expected_mac, $mac)) {
            return false;
        }

        $digest = hash('sha256', $challenge . ':' . $nonce);
        if (strpos($digest, str_repeat('0', self::POW_DIFFICULTY)) !== 0) {
            return false;
        }

        // Atomic single-use consumption bound strictly to this unique server-issued challenge identifier
        $token_hash = hash('sha256', 'pow_chal:' . $challenge_id . ':' . $window_int);
        if (class_exists(AdaptiveRateLimiter::class) && method_exists(AdaptiveRateLimiter::class, 'claim_single_use_key_atomic')) {
            $claim = AdaptiveRateLimiter::claim_single_use_key_atomic('pow_used', substr($token_hash, 0, 32), 600);
            return !empty($claim['claimed']);
        }

        $used_key = substr($token_hash, 0, 32);
        if (\WebCareProScanner\Firewall\Core\FastLocalStore::get('pow_used', $used_key, false)) {
            return false;
        }
        \WebCareProScanner\Firewall\Core\FastLocalStore::set('pow_used', $used_key, 1, 600);
        return true;
    }

    public static function issue_clearance_cookie(string $ip, string $ua): void {
        $expires  = time() + self::CLEARANCE_TTL;
        $token_id = bin2hex(random_bytes(16));
        $salt     = self::get_secure_pow_salt('auth');
        $sig      = hash_hmac('sha256', $ip . '|' . $ua . '|' . $expires . '|' . $token_id, $salt);
        $value    = $expires . '.' . $token_id . '.' . $sig;

        $_COOKIE[self::POW_COOKIE_NAME] = $value;

        setcookie(self::POW_COOKIE_NAME, $value, [
            'expires'  => $expires,
            'path'     => defined('COOKIEPATH') && COOKIEPATH ? COOKIEPATH : '/',
            'secure'   => is_ssl(),
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
    }

    public static function has_valid_clearance_cookie(string $ip, string $ua): bool {
        if (empty($_COOKIE[self::POW_COOKIE_NAME])) {
            return false;
        }

        $raw   = sanitize_text_field(wp_unslash($_COOKIE[self::POW_COOKIE_NAME]));
        $parts = explode('.', $raw, 3);
        if (count($parts) !== 3) {
            return false;
        }

        [$expires_str, $token_id, $sig] = $parts;
        if (!ctype_digit($expires_str) || strlen($token_id) !== 32 || !ctype_xdigit($token_id) || $sig === '') {
            return false;
        }

        $expires = (int) $expires_str;
        if (time() > $expires) {
            return false;
        }

        $salt         = self::get_secure_pow_salt('auth');
        $expected_sig = hash_hmac('sha256', $ip . '|' . $ua . '|' . $expires . '|' . $token_id, $salt);
        return hash_equals($expected_sig, $sig);
    }

    /**
     * Inspect and verify an incoming X-WebCare-PoW-Solution header for headless / REST / API clients.
     * If valid, issues a clearance cookie and returns true so the request can proceed without a 429 block.
     *
     * @param string $ip
     * @param string $ua
     * @return bool
     */
    public static function verify_and_clear_pow_header(string $ip, string $ua): bool {
        $pow_hdr = isset($_SERVER['HTTP_X_WEBCARE_POW_SOLUTION'])
            ? sanitize_text_field(wp_unslash($_SERVER['HTTP_X_WEBCARE_POW_SOLUTION']))
            : '';
        if ($pow_hdr !== '' && strpos($pow_hdr, ':') !== false) {
            [$ch, $no] = explode(':', $pow_hdr, 2);
            if (self::verify_pow_solution($ch, $no, $ip, $ua)) {
                self::issue_clearance_cookie($ip, $ua);
                return true;
            }
        }
        return false;
    }

    /**
     * Verify a PoW submission from either the X-WebCare-PoW-Solution header or HTML form POST fields,
     * issuing the signed clearance cookie when valid.
     */
    public static function verify_and_clear_pow_submission(string $ip, string $ua): bool {
        if (self::verify_and_clear_pow_header($ip, $ua)) {
            return true;
        }

        // phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.NonceVerification.Recommended -- Proof-of-Work challenge submission is cryptographically HMAC-bound
        $challenge = '';
        if (isset($_POST['webcare_pow_challenge']) && is_scalar($_POST['webcare_pow_challenge'])) {
            $challenge = sanitize_text_field(wp_unslash((string) $_POST['webcare_pow_challenge']));
        } elseif (isset($_GET['webcare_pow_challenge']) && is_scalar($_GET['webcare_pow_challenge'])) {
            $challenge = sanitize_text_field(wp_unslash((string) $_GET['webcare_pow_challenge']));
        } elseif (isset($_REQUEST['webcare_pow_challenge']) && is_scalar($_REQUEST['webcare_pow_challenge'])) {
            $challenge = sanitize_text_field(wp_unslash((string) $_REQUEST['webcare_pow_challenge']));
        }

        $nonce = '';
        if (isset($_POST['webcare_pow_nonce']) && is_scalar($_POST['webcare_pow_nonce'])) {
            $nonce = sanitize_text_field(wp_unslash((string) $_POST['webcare_pow_nonce']));
        } elseif (isset($_GET['webcare_pow_nonce']) && is_scalar($_GET['webcare_pow_nonce'])) {
            $nonce = sanitize_text_field(wp_unslash((string) $_GET['webcare_pow_nonce']));
        } elseif (isset($_REQUEST['webcare_pow_nonce']) && is_scalar($_REQUEST['webcare_pow_nonce'])) {
            $nonce = sanitize_text_field(wp_unslash((string) $_REQUEST['webcare_pow_nonce']));
        }
        // phpcs:enable WordPress.Security.NonceVerification.Missing, WordPress.Security.NonceVerification.Recommended

        if ($challenge !== '' && $nonce !== '' && self::verify_pow_solution($challenge, $nonce, $ip, $ua)) {
            self::issue_clearance_cookie($ip, $ua);
            return true;
        }

        return false;
    }

    /**
     * Build the standalone WebCrypto Proof-of-Work HTML challenge document.
     *
     * Supports pure-JS SHA-256 fallback on plain HTTP origins where WebCrypto `crypto.subtle`
     * is unavailable, and never silently drops or auto-replays non-idempotent POST requests.
     */
    public static function build_webcrypto_challenge_html(
        string $challenge,
        string $req_method = 'GET',
        string $referer_url = ''
    ): string {
        $zeros            = str_repeat('0', self::POW_DIFFICULTY);
        $can_translate    = function_exists('did_action') && did_action('init');
        $is_mutating_post = in_array(strtoupper($req_method), ['POST', 'PUT', 'PATCH', 'DELETE'], true);

        $title_text = $can_translate
            ? esc_html__('Security Verification', 'webcare-pro-security')
            : esc_html('Security Verification');
        $heading_text = $can_translate
            ? esc_html__('Browser Integrity Verification', 'webcare-pro-security')
            : esc_html('Browser Integrity Verification');
        $status_text = $can_translate
            ? esc_html__('Verifying browser cryptographic environment to prevent automated scraping...', 'webcare-pro-security')
            : esc_html('Verifying browser cryptographic environment to prevent automated scraping...');
        $post_verified_msg = $can_translate
            ? __('Browser verification succeeded. To avoid duplicate submissions, your previous form submission was paused—click below to return and submit once.', 'webcare-pro-security')
            : 'Browser verification succeeded. To avoid duplicate submissions, your previous form submission was paused—click below to return and submit once.';
        $return_btn_text = $can_translate
            ? esc_html__('Return to Form', 'webcare-pro-security')
            : esc_html('Return to Form');
        $safe_referer = ($referer_url !== '' && filter_var($referer_url, FILTER_VALIDATE_URL))
            ? $referer_url
            : (function_exists('home_url') ? home_url('/') : '/');

        $ob_level = ob_get_level();
        ob_start();
        try {
        ?>
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width,initial-scale=1">
            <title><?php echo $title_text; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?></title>
        </head>
        <body style="font-family:system-ui,-apple-system,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;background:#0f172a;color:#f8fafc;">
            <div style="text-align:center;max-width:440px;padding:32px;background:#1e293b;border-radius:12px;border:1px solid rgba(255,255,255,0.08);box-shadow:0 10px 25px -5px rgba(0,0,0,0.5);">
                <div style="font-size:36px;margin-bottom:12px;">&#x1F6E1;&#xFE0F;</div>
                <h2 style="margin:0 0 8px 0;font-size:20px;font-weight:600;"><?php echo $heading_text; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?></h2>
                <p id="webcare-status" style="color:#cbd5e1;font-size:14px;margin:0 0 20px 0;line-height:1.5;"><?php echo $status_text; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?></p>
                <div id="webcare-progress" style="height:4px;width:100%;background:#334155;border-radius:2px;overflow:hidden;position:relative;">
                    <div style="height:100%;width:50%;background:#4f46e5;border-radius:2px;animation:webcarePulse 1.2s infinite ease-in-out;"></div>
                </div>
                <div id="webcare-post-action" style="display:none;margin-top:18px;">
                    <a id="webcare-return-link" href="<?php echo esc_url($safe_referer); ?>" style="display:inline-block;padding:10px 18px;border-radius:8px;background:#4f46e5;color:#ffffff;font-weight:600;font-size:14px;text-decoration:none;"><?php echo $return_btn_text; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?></a>
                </div>
                <form id="webcare-pow-form" method="GET" action="">
                    <input type="hidden" name="webcare_pow_challenge" value="<?php echo esc_attr($challenge); ?>">
                    <input type="hidden" name="webcare_pow_nonce" id="webcare-pow-nonce" value="">
                </form>
            </div>
            <style>
                @keyframes webcarePulse {
                    0% { transform: translateX(-100%); }
                    100% { transform: translateX(250%); }
                }
            </style>
            <script>
            (async function() {
                const challenge = <?php echo wp_json_encode($challenge); ?>;
                const target = <?php echo wp_json_encode($zeros); ?>;
                const isMutatingPost = <?php echo $is_mutating_post ? 'true' : 'false'; ?>;
                const postVerifiedMsg = <?php echo wp_json_encode($post_verified_msg); ?>;
                const returnFallbackUrl = <?php echo wp_json_encode($safe_referer); ?>;

                // Pure-JS UTF-8 + SHA-256 fallback for plain HTTP / non-secure contexts without crypto.subtle
                function sha256HexFallback(str) {
                    const bytes = [];
                    for (let i = 0; i < str.length; i++) {
                        let c = str.charCodeAt(i);
                        if (c < 0x80) bytes.push(c);
                        else if (c < 0x800) { bytes.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f)); }
                        else if (c < 0xd800 || c >= 0xe000) { bytes.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f)); }
                        else {
                            i++;
                            c = 0x10000 + (((c & 0x3ff) << 10) | (str.charCodeAt(i) & 0x3ff));
                            bytes.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 0x3f), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
                        }
                    }
                    const K = [
                        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
                        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
                        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
                        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
                        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
                        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
                        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
                        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
                    ];
                    const H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
                    const bitLen = bytes.length * 8;
                    bytes.push(0x80);
                    while ((bytes.length % 64) !== 56) bytes.push(0);
                    for (let i = 7; i >= 0; i--) bytes.push((bitLen / Math.pow(2, i * 8)) & 0xff);
                    const w = new Array(64);
                    const rotr = (n, x) => (x >>> n) | (x << (32 - n));
                    for (let off = 0; off < bytes.length; off += 64) {
                        for (let i = 0; i < 16; i++) {
                            w[i] = (bytes[off + i * 4] << 24) | (bytes[off + i * 4 + 1] << 16) | (bytes[off + i * 4 + 2] << 8) | bytes[off + i * 4 + 3];
                        }
                        for (let i = 16; i < 64; i++) {
                            const s0 = rotr(7, w[i - 15]) ^ rotr(18, w[i - 15]) ^ (w[i - 15] >>> 3);
                            const s1 = rotr(17, w[i - 2]) ^ rotr(19, w[i - 2]) ^ (w[i - 2] >>> 10);
                            w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
                        }
                        let [a, b, c, d, e, f, g, h] = H;
                        for (let i = 0; i < 64; i++) {
                            const S1 = rotr(6, e) ^ rotr(11, e) ^ rotr(25, e);
                            const ch = (e & f) ^ (~e & g);
                            const t1 = (h + S1 + ch + K[i] + w[i]) | 0;
                            const S0 = rotr(2, a) ^ rotr(13, a) ^ rotr(22, a);
                            const maj = (a & b) ^ (a & c) ^ (b & c);
                            const t2 = (S0 + maj) | 0;
                            h = g; g = f; f = e; e = (d + t1) | 0;
                            d = c; c = b; b = a; a = (t1 + t2) | 0;
                        }
                        H[0]=(H[0]+a)|0; H[1]=(H[1]+b)|0; H[2]=(H[2]+c)|0; H[3]=(H[3]+d)|0;
                        H[4]=(H[4]+e)|0; H[5]=(H[5]+f)|0; H[6]=(H[6]+g)|0; H[7]=(H[7]+h)|0;
                    }
                    return H.map(v => (v >>> 0).toString(16).padStart(8, '0')).join('');
                }

                const hasWebCrypto = Boolean(window.crypto && window.crypto.subtle && window.TextEncoder);
                const enc = hasWebCrypto ? new TextEncoder() : null;
                async function digestHex(input) {
                    if (hasWebCrypto) {
                        const buf = await crypto.subtle.digest('SHA-256', enc.encode(input));
                        return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
                    }
                    return sha256HexFallback(input);
                }

                let nonce = 0;
                while (true) {
                    const hex = await digestHex(challenge + ':' + nonce);
                    if (hex.startsWith(target)) {
                        const solutionHeader = challenge + ':' + String(nonce);
                        if (typeof fetch === 'function') {
                            try {
                                await fetch(window.location.href, {
                                    method: 'HEAD',
                                    headers: { 'X-WebCare-PoW-Solution': solutionHeader },
                                    credentials: 'same-origin'
                                });
                            } catch (e) {}
                        }
                        if (isMutatingPost) {
                            const statusEl = document.getElementById('webcare-status');
                            const progEl = document.getElementById('webcare-progress');
                            const actEl = document.getElementById('webcare-post-action');
                            const retLink = document.getElementById('webcare-return-link');
                            if (statusEl) statusEl.textContent = postVerifiedMsg;
                            if (progEl) progEl.style.display = 'none';
                            if (actEl) actEl.style.display = 'block';
                            if (retLink) {
                                retLink.addEventListener('click', function(ev) {
                                    if (window.history.length > 1) {
                                        ev.preventDefault();
                                        window.history.back();
                                    } else {
                                        retLink.href = returnFallbackUrl;
                                    }
                                });
                            }
                            return;
                        }
                        document.getElementById('webcare-pow-nonce').value = String(nonce);
                        if (typeof fetch === 'function') {
                            window.location.reload();
                        } else {
                            document.getElementById('webcare-pow-form').submit();
                        }
                        return;
                    }
                    nonce++;
                    if (nonce % 500 === 0) {
                        await new Promise(resolve => setTimeout(resolve, 0));
                    }
                }
            })();
            </script>
        </body>
        </html>
        <?php
            return (string) ob_get_clean();
        } finally {
            while (ob_get_level() > $ob_level) {
                ob_end_clean();
            }
        }
    }

    public static function render_webcrypto_challenge(string $ip, string $ua): void {
        // Allow headless/REST/AJAX/form clients presenting a valid PoW header or form solution to clear seamlessly
        if (self::verify_and_clear_pow_submission($ip, $ua)) {
            return;
        }

        $challenge = self::generate_challenge($ip, $ua);

        status_header(429);
        if (function_exists('nocache_headers')) {
            nocache_headers();
        }

        $can_translate = function_exists('did_action') && did_action('init');

        // Protocol-Appropriate Enforcement: Return structured JSON 429 on REST, AJAX, and WooCommerce JSON endpoints
        $raw_uri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '';
        $is_json_surface = (function_exists('wp_is_json_request') && wp_is_json_request())
            || (defined('REST_REQUEST') && REST_REQUEST)
            || (function_exists('wp_doing_ajax') && wp_doing_ajax())
            || strpos($raw_uri, 'wc-ajax=') !== false
            || strpos($raw_uri, '/wp-json/') !== false
            || strpos($raw_uri, 'rest_route=') !== false;

        if ($is_json_surface) {
            $json_msg = $can_translate
                ? __('Browser cryptographic verification (Proof-of-Work) is required before proceeding.', 'webcare-pro-security')
                : 'Browser cryptographic verification (Proof-of-Work) is required before proceeding.';
            $wc_err = $can_translate
                ? esc_html__('Security verification required. Please reload the page to complete browser verification.', 'webcare-pro-security')
                : esc_html('Security verification required. Please reload the page to complete browser verification.');

            header('Content-Type: application/json; charset=utf-8');
            header('Retry-After: 30');
            echo wp_json_encode([
                'code'         => 'webcare_pow_challenge_required',
                'result'       => 'failure',
                'status'       => 429,
                'pow_required' => true,
                'challenge'    => $challenge,
                'difficulty'   => self::POW_DIFFICULTY,
                'message'      => $json_msg,
                'messages'     => '<ul class="woocommerce-error" role="alert"><li>' . $wc_err . '</li></ul>',
            ]);
            exit;
        }

        $req_method  = isset($_SERVER['REQUEST_METHOD']) ? strtoupper(sanitize_text_field(wp_unslash((string) $_SERVER['REQUEST_METHOD']))) : 'GET';
        $referer_url = isset($_SERVER['HTTP_REFERER']) ? esc_url_raw(wp_unslash((string) $_SERVER['HTTP_REFERER'])) : '';
        // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- All dynamic slots escaped inside build_webcrypto_challenge_html()
        echo self::build_webcrypto_challenge_html($challenge, $req_method, $referer_url);
        exit;
    }
}
