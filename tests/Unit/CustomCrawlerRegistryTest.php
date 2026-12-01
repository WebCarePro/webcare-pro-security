<?php
declare(strict_types=1);

namespace WebCareProScanner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WebCareProScanner\Contracts\RequestContext;
use WebCareProScanner\Contracts\WafAction;
use WebCareProScanner\Firewall\BotReconDefense;
use WebCareProScanner\Firewall\CustomCrawlerRegistry;
use WebCareProScanner\Firewall\Evaluators\AiAgentBehaviorEvaluator;
use WebCareProScanner\Firewall\OfficialCrawlerRegistry;
use WebCareProScanner\System\SettingsManager;

final class CustomCrawlerRegistryTest extends TestCase {

    private AiAgentBehaviorEvaluator $evaluator;
    private array $origServer = [];

    protected function setUp(): void {
        parent::setUp();
        $this->origServer = $_SERVER;
        $_SERVER = ['HTTP_HOST' => 'example.com', 'HTTPS' => 'on'];
        delete_option(CustomCrawlerRegistry::OPTION_KEY);
        CustomCrawlerRegistry::set_policy_crawlers([]);
        CustomCrawlerRegistry::reset_cache();
        SettingsManager::update_setting('waf_ai_challenge_stealth_agents', true);
        SettingsManager::update_setting('waf_ai_allow_search_citations', true);
        $this->evaluator = new AiAgentBehaviorEvaluator();
    }

    protected function tearDown(): void {
        delete_option(CustomCrawlerRegistry::OPTION_KEY);
        CustomCrawlerRegistry::set_policy_crawlers([]);
        CustomCrawlerRegistry::reset_cache();
        $_SERVER = $this->origServer;
        parent::tearDown();
    }

    public function test_validation_rejects_unsafe_tokens_broad_cidrs_metadata_ips_and_ssrf_feeds(): void {
        // 1. User-Agent-only 'allow' without IP/CIDR/FCrDNS/feed must be rejected
        $uaOnly = CustomCrawlerRegistry::save_crawler([
            'name'      => 'Unsafe Bot',
            'policy'    => 'allow',
            'ua_tokens' => 'kagibot',
        ]);
        $this->assertFalse($uaOnly['success']);
        $this->assertStringContainsString('IP/CIDR range', $uaOnly['message']);

        // 2. Generic browser/script token must be rejected
        $genericTok = CustomCrawlerRegistry::save_crawler([
            'name'      => 'Fake Chrome',
            'policy'    => 'allow',
            'ua_tokens' => 'Mozilla',
            'cidrs'     => '198.51.100.0/24',
        ]);
        $this->assertFalse($genericTok['success']);

        // 3. Overly broad IPv4 (< /16), private/cloud-metadata IPs, or CIDRs whose base IP is outside reserved space yet overlap reserved space must be rejected
        foreach (['198.0.0.0/8', '169.254.169.254', '127.0.0.1', '10.0.0.0/24', '2001:db8::/16', '192.0.1.0/16', '64:ff9b:2::/32', '::ffff:0:0/96'] as $badCidr) {
            $res = CustomCrawlerRegistry::save_crawler([
                'name'      => 'Bad CIDR Bot',
                'policy'    => 'allow',
                'ua_tokens' => 'kagibot',
                'cidrs'     => $badCidr,
            ]);
            $this->assertFalse($res['success'], "Expected CIDR {$badCidr} to be rejected.");
        }

        // 4. Single-label wildcard TLD suffix rejected
        $badSuffix = CustomCrawlerRegistry::save_crawler([
            'name'            => 'Wildcard TLD',
            'policy'          => 'allow',
            'ua_tokens'       => 'kagibot',
            'fcrdns_suffixes' => 'com',
        ]);
        $this->assertFalse($badSuffix['success']);

        // 5. Non-HTTPS or localhost SSRF feed URL rejected
        $badFeed = CustomCrawlerRegistry::save_crawler([
            'name'      => 'SSRF Feed Bot',
            'policy'    => 'allow',
            'ua_tokens' => 'kagibot',
            'feed_url'  => 'http://127.0.0.1/feed.json',
        ]);
        $this->assertFalse($badFeed['success']);

        // 6. Protected bulk AI training token cannot be allow-listed as search engine
        $trainingAllow = CustomCrawlerRegistry::save_crawler([
            'name'      => 'GPTBot Override',
            'policy'    => 'allow',
            'ua_tokens' => 'gptbot',
            'cidrs'     => '198.51.100.0/24',
        ]);
        $this->assertFalse($trainingAllow['success']);
    }

    public function test_verified_custom_cidr_and_fcrdns_search_engines_allowed_on_read_only_crawl_and_protected_from_ban(): void {
        // 1. Register CIDR-verified custom search engine (with path scope /blog/*)
        $savedCidr = CustomCrawlerRegistry::save_crawler([
            'name'      => 'Kagi Search',
            'policy'    => 'allow',
            'ua_tokens' => 'Kagibot',
            'cidrs'     => '198.51.100.0/24',
            'paths'     => '/blog/*',
        ]);
        $this->assertTrue($savedCidr['success']);
        $kagiId = (string) ($savedCidr['entry']['id'] ?? '');
        $this->assertNotSame('', $kagiId);

        $kagiUa = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36 (compatible; Kagibot/1.0; +https://kagi.com)';

        // High-velocity GET inside allowed /blog/* path passes cleanly
        for ($i = 0; $i < 35; $i++) {
            $ctx = new RequestContext(
                ip: '198.51.100.42',
                method: 'GET',
                uri: '/blog/article-' . $i . '/',
                userAgent: $kagiUa,
                server: ['HTTPS' => 'on', 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/blog/article-' . $i . '/']
            );
            $this->assertNull($this->evaluator->evaluate_runtime_request($ctx));
        }
        $this->assertTrue(BotReconDefense::is_genuine_search_engine('198.51.100.42', $kagiUa, '/blog/article-1/', 'GET'));
        $this->assertTrue(BotReconDefense::is_ip_verified_crawler('198.51.100.42'));

        // Spoofed Kagibot UA from unverified IP 203.0.113.88 is NOT exempted and gets challenged under velocity
        $spoofVerdict = null;
        for ($i = 0; $i < 30; $i++) {
            $spoofCtx = new RequestContext(
                ip: '203.0.113.88',
                method: 'GET',
                uri: '/blog/article-' . $i . '/',
                userAgent: $kagiUa,
                server: ['HTTPS' => 'on', 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/blog/article-' . $i . '/']
            );
            $spoofVerdict = $this->evaluator->evaluate_runtime_request($spoofCtx);
        }
        $this->assertNotNull($spoofVerdict);
        $this->assertSame(WafAction::Challenge, $spoofVerdict->action);

        // Verified IP attempting POST or /wp-login.php is strictly blocked (Read-Only Crawl Jail)
        $postCheck = BotReconDefense::inspect_bot('198.51.100.42', $kagiUa, ['waf_block_fake_bots' => true], '/wp-login.php', 'POST');
        $this->assertIsArray($postCheck);
        $this->assertSame('BOT-CRAWLER-MUTATION-BLOCKED', $postCheck['id']);

        // 2. Register FCrDNS-verified custom search engine and confirm cached FCrDNS verification
        $savedDns = CustomCrawlerRegistry::save_crawler([
            'name'            => 'Marginalia Search',
            'policy'          => 'allow',
            'ua_tokens'       => 'MarginaliaBot',
            'fcrdns_suffixes' => 'marginalia.nu',
        ]);
        $this->assertTrue($savedDns['success']);
        $margId = (string) ($savedDns['entry']['id'] ?? '');
        set_transient('webcareproscan_bot_dns_v2_' . md5('203.0.113.55_custom_' . $margId), 'verified', 300);

        $margCtx = new RequestContext(
            ip: '203.0.113.55',
            method: 'GET',
            uri: '/docs/',
            userAgent: 'Mozilla/5.0 Chrome/145.0.0.0 Safari/537.36 (compatible; MarginaliaBot/1.0)',
            server: ['HTTPS' => 'on', 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/docs/']
        );
        $this->assertNull($this->evaluator->evaluate_runtime_request($margCtx));
        $this->assertTrue(BotReconDefense::is_ip_verified_crawler('203.0.113.55'));
    }

    public function test_custom_block_policy_and_code_policy_override(): void {
        $blocked = CustomCrawlerRegistry::save_crawler([
            'name'      => 'Aggressive Scraper',
            'policy'    => 'block',
            'ua_tokens' => 'BadRegionalScraper',
        ]);
        $this->assertTrue($blocked['success']);

        $ctx = new RequestContext(
            ip: '198.51.100.77',
            method: 'GET',
            uri: '/public-page/',
            userAgent: 'BadRegionalScraper/2.0',
            server: ['HTTPS' => 'on', 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/public-page/']
        );
        $verdict = $this->evaluator->evaluate_runtime_request($ctx);
        $this->assertNotNull($verdict);
        $this->assertSame(WafAction::Block, $verdict->action);
        $this->assertSame('BOT-CUSTOM-CRAWLER-BLOCKED', $verdict->ruleId);

        // PolicyManager code-first custom crawler registration works without DB storage
        CustomCrawlerRegistry::set_policy_crawlers([
            [
                'id'        => 'policy_partner_search',
                'name'      => 'Policy SearchBot',
                'policy'    => 'allow',
                'ua_tokens' => ['PartnerSearchBot'],
                'cidrs'     => ['192.0.2.0/24'],
            ],
        ]);
        $this->assertTrue(
            CustomCrawlerRegistry::is_verified_allowed_custom_crawler(
                '192.0.2.15',
                'PartnerSearchBot/1.0',
                '/catalog/',
                'GET'
            )
        );

        // Built-in directory metadata returns non-empty catalog
        $dir = OfficialCrawlerRegistry::get_built_in_directory();
        $this->assertNotEmpty($dir['crawlers']);
    }

    public function test_cloudflare_block_ip_protects_overlapping_cidrs_and_fcrdns_crawlers_while_allowing_exact_non_crawler_ip(): void {
        // 1. Binary CIDR overlap math covers supersets, subsets, and disjoint IPv4/IPv6 ranges
        $this->assertTrue(\WebCareProScanner\Firewall\Core\ClientIpResolver::cidrs_overlap('17.166.0.0/16', '17.166.20.0/22'));
        $this->assertTrue(\WebCareProScanner\Firewall\Core\ClientIpResolver::cidrs_overlap('17.166.21.0/24', '17.166.20.0/22'));
        $this->assertTrue(\WebCareProScanner\Firewall\Core\ClientIpResolver::cidrs_overlap('2a03:2880:f80e::/48', '2a03:2880::/32'));
        $this->assertFalse(\WebCareProScanner\Firewall\Core\ClientIpResolver::cidrs_overlap('198.51.100.0/24', '17.166.20.0/22'));

        SettingsManager::update_setting('cloudflare_zone_id', 'zone_test_123');
        SettingsManager::update_setting('cloudflare_api_token', 'token_test_abc');
        SettingsManager::update_setting('waf_ai_allow_search_citations', true);

        // 2. Broad /16 ban overlapping Applebot's 17.166.20.0/22 (base IP 17.166.0.0 is outside /22) must be rejected
        $appleOverlap = \WebCareProScanner\Cloudflare\CloudflareService::block_ip('17.166.0.0/16');
        $this->assertFalse($appleOverlap['success']);
        $this->assertStringContainsString('overlaps', $appleOverlap['message']);

        // 3. Custom crawler CIDR overlap guard rejects overlapping /24 ban (using non-reserved public block 93.184.216.0/24)
        CustomCrawlerRegistry::save_crawler([
            'name'      => 'Partner Crawl',
            'policy'    => 'allow',
            'ua_tokens' => 'PartnerBot',
            'cidrs'     => '93.184.216.128/25',
        ]);
        $customOverlap = \WebCareProScanner\Cloudflare\CloudflareService::block_ip('93.184.216.0/24');
        $this->assertFalse($customOverlap['success']);
        $this->assertStringContainsString('overlaps', $customOverlap['message']);

        // Remove custom CIDR crawler and verify broad /24 CIDR ban is still conservatively rejected while FCrDNS crawlers are active
        $stored = CustomCrawlerRegistry::get_stored_crawlers();
        CustomCrawlerRegistry::delete_crawler((string) $stored[0]['id']);

        $broadCidrRes = \WebCareProScanner\Cloudflare\CloudflareService::block_ip('93.184.216.0/24');
        $this->assertFalse($broadCidrRes['success']);
        $this->assertStringContainsString('FCrDNS-verified', $broadCidrRes['message']);

        // 4. Special-purpose/reserved IANA ranges (including benchmarking 198.18.0.0/15, IETF protocol assignment 192.0.0.0/24,
        // and supersets overlapping them) are rejected by full-network overlap checks
        $benchOverlap = \WebCareProScanner\Cloudflare\CloudflareService::block_ip('198.18.0.0/16');
        $this->assertFalse($benchOverlap['success']);
        $this->assertStringContainsString('special-purpose', $benchOverlap['message']);

        $ietfOverlap = \WebCareProScanner\Cloudflare\CloudflareService::block_ip('192.0.0.0/24');
        $this->assertFalse($ietfOverlap['success']);
        $this->assertStringContainsString('special-purpose', $ietfOverlap['message']);

        // 5. Exact-IP ban of a cached FCrDNS-verified Amazonbot IP is rejected (using public test IP 93.184.216.34)
        set_transient('webcareproscan_bot_dns_v2_' . md5('93.184.216.34_amazonbot'), 'verified', 300);
        $amazonExact = \WebCareProScanner\Cloudflare\CloudflareService::block_ip('93.184.216.34');
        $this->assertFalse($amazonExact['success']);
        $this->assertStringContainsString('verified legitimate search or citation crawler', $amazonExact['message']);

        // 6. Ordinary exact-IP ban for a public non-crawler IP proceeds past safety guards
        $prevHandler = \WebCareProScanner\Cloudflare\CloudflareService::$mock_request_handler;
        \WebCareProScanner\Cloudflare\CloudflareService::$mock_request_handler = static fn(string $endpoint, string $method, ?array $body) => [
            'success' => true,
            'result'  => ['id' => 'cf_rule_999'],
        ];
        try {
            $nonCrawlerRes = \WebCareProScanner\Cloudflare\CloudflareService::block_ip('93.184.216.35', 'Brute force attacker');
            $this->assertTrue($nonCrawlerRes['success']);
            $this->assertSame('cf_rule_999', $nonCrawlerRes['rule_id']);
        } finally {
            \WebCareProScanner\Cloudflare\CloudflareService::$mock_request_handler = $prevHandler;
        }
    }
}
