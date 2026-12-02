<?php
declare(strict_types=1);

namespace WebCareProScanner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WebCareProScanner\Contracts\RequestContext;
use WebCareProScanner\Firewall\AdaptiveRateLimiter;
use WebCareProScanner\Firewall\Core\CommerceVelocityGuard;
use WebCareProScanner\Firewall\Core\RequestBodyReader;
use WebCareProScanner\Firewall\FirewallEngine;
use WebCareProScanner\Firewall\NextGen\ModernApiShield;
use WebCareProScanner\System\SettingsManager;

final class ModernApiAndCommerceParsingTest extends TestCase {

    private array $origServer = [];
    private array $origGet = [];
    private array $origPost = [];
    private array $origCookie = [];

    protected function setUp(): void {
        parent::setUp();
        $this->origServer = $_SERVER;
        $this->origGet    = $_GET;
        $this->origPost   = $_POST;
        $this->origCookie = $_COOKIE;

        $_SERVER  = ['HTTP_HOST' => 'example.com', 'REMOTE_ADDR' => '203.0.113.45'];
        $_GET     = [];
        $_POST    = [];
        $_COOKIE  = [];
        $_REQUEST = [];
        $GLOBALS['wp_mock_options'] = [];
        if (function_exists('webcare_purge_test_storage')) {
            webcare_purge_test_storage();
        }
        FirewallEngine::reset_client_ip_cache();
        FirewallEngine::is_authenticated_administrator(true);
        FirewallEngine::is_authenticated_editor_or_builder(true);
        FirewallEngine::$connecting_peer_ip = null;
        RequestBodyReader::reset();
        SettingsManager::reset_settings_cache();
    }

    protected function tearDown(): void {
        $_SERVER = $this->origServer;
        $_GET    = $this->origGet;
        $_POST   = $this->origPost;
        $_COOKIE = $this->origCookie;
        if (function_exists('webcare_purge_test_storage')) {
            webcare_purge_test_storage();
        }
        FirewallEngine::reset_client_ip_cache();
        FirewallEngine::is_authenticated_administrator(true);
        FirewallEngine::is_authenticated_editor_or_builder(true);
        RequestBodyReader::reset();
        SettingsManager::reset_settings_cache();
        parent::tearDown();
    }

    public function test_plus_json_media_types_are_parsed_by_request_context_and_modern_api_shield(): void {
        foreach ([
            'application/problem+json',
            'application/vnd.api+json; charset=utf-8',
            'application/ld+json',
            'application/merge-patch+json',
        ] as $mediaType) {
            $this->assertTrue(RequestContext::is_json_content_type($mediaType), "Failed matching {$mediaType}");

            $_SERVER['REQUEST_METHOD'] = 'POST';
            $_SERVER['REQUEST_URI']    = '/graphql';
            $_SERVER['CONTENT_TYPE']   = $mediaType;
            RequestBodyReader::reset();
            RequestBodyReader::$mock_raw_body = json_encode([
                'query'     => 'query { __schema { types { name } } }',
                'variables' => ['id' => 12],
            ]);

            $ctx = RequestContext::from_globals();
            $this->assertArrayHasKey('query', $ctx->jsonParams, "{$mediaType} must populate jsonParams.");
            $this->assertArrayHasKey('variables', $ctx->params, "{$mediaType} must populate params.");

            $queries = ModernApiShield::extract_graphql_queries($ctx);
            $this->assertIsArray($queries);
            $this->assertNotEmpty($queries);
            $this->assertTrue(ModernApiShield::contains_introspection($queries[0]));
        }

        $this->assertFalse(RequestContext::is_json_content_type('application/x-www-form-urlencoded'));
        $this->assertFalse(RequestContext::is_json_content_type('text/plain'));
        $this->assertFalse(RequestContext::is_json_content_type('multipart/form-data'));
    }

    public function test_store_api_batch_rejects_encoded_evasion_and_oversized_batches(): void {
        update_option('webcareproscan_settings', array_merge(SettingsManager::get_defaults(), [
            'waf_enabled'           => true,
            'waf_guest_rest_policy' => 'block',
            'waf_block_rest_user_enum' => true,
        ]));
        SettingsManager::reset_settings_cache();

        $makeReq = static function (string $route, string $method, array $jsonParams): object {
            return new class($route, $method, $jsonParams) extends \WP_REST_Request {
                public function __construct(private string $r, private string $m, private array $p) {
                    parent::__construct($m, $r);
                    $this->set_header('content-type', 'application/json');
                }
                public function get_route(): string { return $this->r; }
                public function get_method(): string { return $this->m; }
                public function get_json_params(): array { return $this->p; }
            };
        };

        // 1. Legitimate Store API cart batch -> permitted
        $validReq = $makeReq('/wc/store/v1/batch', 'POST', [
            'requests' => [
                ['method' => 'POST', 'path' => '/wc/store/v1/cart/update-item', 'body' => ['key' => 'abc', 'quantity' => 2]],
            ],
        ]);
        $this->assertNull(FirewallEngine::inspect_guest_rest_dispatch(null, new \stdClass(), $validReq));

        // 2a. Exact dot-segment traversal to /wp/v2/users inside Store API batch -> blocked 403
        $smuggledReq = $makeReq('/wc/store/v1/batch', 'POST', [
            'requests' => [
                ['method' => 'GET', 'path' => '/wc/store/v1/../../../wp/v2/users%2F1'],
            ],
        ]);
        $resSmuggled = FirewallEngine::inspect_guest_rest_dispatch(null, new \stdClass(), $smuggledReq);
        $this->assertInstanceOf(\WP_Error::class, $resSmuggled, 'Dot-segment & URL-encoded user enum inside Store API batch must be blocked.');

        // 2b. Partial dot-segment / %2f obfuscation in batch path -> blocked 403
        $obfuscatedReq = $makeReq('/wc/store/v1/batch', 'POST', [
            'requests' => [
                ['method' => 'GET', 'path' => '/wc/store/v1/%2e%2e/wp/v2/users'],
            ],
        ]);
        $resObfuscated = FirewallEngine::inspect_guest_rest_dispatch(null, new \stdClass(), $obfuscatedReq);
        $this->assertInstanceOf(\WP_Error::class, $resObfuscated, 'Percent-encoded dot-segment inside REST batch must be blocked.');

        // 3. Oversized batch (>50 sub-requests) -> blocked 403
        $tooMany = [];
        for ($i = 0; $i < 55; $i++) {
            $tooMany[] = ['method' => 'POST', 'path' => '/wc/store/v1/cart/update-item'];
        }
        $bulkReq = $makeReq('/wc/store/v1/batch', 'POST', ['requests' => $tooMany]);
        $resBulk = FirewallEngine::inspect_guest_rest_dispatch(null, new \stdClass(), $bulkReq);
        $this->assertInstanceOf(\WP_Error::class, $resBulk, 'Batch exceeding 50 sub-requests must be rejected.');
    }

    public function test_verified_shopper_sessions_on_shared_nat_are_isolated_from_cookieless_bots(): void {
        $sharedNatIp = '198.51.100.77';
        $_SERVER['REMOTE_ADDR'] = $sharedNatIp;
        update_option('webcareproscan_settings', array_merge(SettingsManager::get_defaults(), [
            'waf_enabled'                 => true,
            'waf_woo_scraping_protection' => true,
            'waf_woo_scraping_max_requests' => 5,
            'waf_woo_scraping_lockout_duration' => 15,
        ]));
        SettingsManager::reset_settings_cache();

        // Simulate User A as logged-in shopper (Customer ID 101)
        $userA = new \WP_User(101);
        $userA->roles = ['customer'];
        $GLOBALS['wp_mock_current_user'] = $userA;
        $GLOBALS['wp_mock_current_user_can'] = false;

        // Multi-tab browsing by verified shopper (8 hits > base 5 limit, well under 2x 120 headroom) must NOT lock out!
        for ($i = 0; $i < 8; $i++) {
            $this->assertFalse(
                CommerceVelocityGuard::check_and_track_catalog_scraping('ShopperTab'),
                'Verified multi-tab shopper behind NAT must not hit low baseline scraping threshold.'
            );
        }

        // Now simulate cookieless scraper from the same shared NAT IP -> tracked separately from verified shopper
        $GLOBALS['wp_mock_current_user'] = null;
        for ($i = 0; $i < 6; $i++) {
            CommerceVelocityGuard::check_and_track_catalog_scraping('Bot');
        }
        $botLocked = CommerceVelocityGuard::check_and_track_catalog_scraping('Bot');
        $this->assertInstanceOf(\WP_Error::class, $botLocked, 'Cookieless scraper exceeding base threshold must still lock.');

        // Switching back to verified Shopper A: Shopper A remains completely unaffected by cookieless bot lockout!
        $GLOBALS['wp_mock_current_user'] = $userA;
        $this->assertFalse(
            CommerceVelocityGuard::check_and_track_catalog_scraping('ShopperTab'),
            'Bot lockout on shared NAT IP must not lock out isolated verified shopper sessions.'
        );

        // Clean up atomic shards used in test
        AdaptiveRateLimiter::delete_counter_atomic('woo_scrape_vel', $sharedNatIp);
        AdaptiveRateLimiter::delete_atomic_ticket('woo_scrape_lock', $sharedNatIp);
        AdaptiveRateLimiter::delete_counter_atomic('woo_scrape_vel', 'shopper:' . $sharedNatIp . '|uid:101');
    }
}
