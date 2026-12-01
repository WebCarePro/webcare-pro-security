<?php
declare(strict_types=1);

namespace WebCareProScanner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WebCareProScanner\Api\Controllers\AuthController;
use WebCareProScanner\Api\MCPSettingsPolicy;
use WebCareProScanner\Auth\LoginHardening;
use WebCareProScanner\Contracts\RequestContext;
use WebCareProScanner\Core\PolicyManager;
use WebCareProScanner\Firewall\Core\BlocklistRepository;
use WebCareProScanner\Firewall\Core\ExploitSignatureEngine;
use WebCareProScanner\Firewall\Core\RequestBodyReader;
use WebCareProScanner\Firewall\Evaluators\ProtocolAndBotEvaluator;
use WebCareProScanner\Firewall\FirewallEngine;
use WebCareProScanner\Firewall\FormSpamProtectionEngine;
use WebCareProScanner\Firewall\GhostRouteTrap;
use WebCareProScanner\System\SettingsManager;

final class ReleaseGroup5PolicyAndAuditTest extends TestCase {

    private array $origServer = [];

    protected function setUp(): void {
        parent::setUp();
        $this->origServer = $_SERVER;
        if (function_exists('webcare_purge_test_storage')) {
            webcare_purge_test_storage();
        }
        $GLOBALS['wp_mock_options']    = [];
        $GLOBALS['wp_mock_transients'] = [];
        $GLOBALS['wp_mock_filters']    = [];
        $GLOBALS['wp_mock_actions']    = [];
        unset(
            $GLOBALS['wp_mock_current_user'],
            $GLOBALS['wp_mock_current_user_can'],
            $GLOBALS['wp_mock_current_user_can_callback']
        );
        $_POST   = [];
        $_GET    = [];
        $_COOKIE = [];
        $_SERVER['REMOTE_ADDR']     = '198.51.100.77';
        $_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/128.0.0.0 Safari/537.36';
        $_SERVER['REQUEST_METHOD']  = 'GET';
        $_SERVER['HTTP_HOST']       = 'example.com';
        unset($_SERVER['HTTPS']);
        RequestBodyReader::reset();
        FirewallEngine::reset_client_ip_cache();
        SettingsManager::reset_settings_cache();
    }

    protected function tearDown(): void {
        $_POST   = [];
        $_GET    = [];
        $_COOKIE = [];
        $_SERVER = $this->origServer;
        unset(
            $GLOBALS['wp_mock_current_user'],
            $GLOBALS['wp_mock_current_user_can'],
            $GLOBALS['wp_mock_current_user_can_callback']
        );
        RequestBodyReader::reset();
        FirewallEngine::reset_client_ip_cache();
        SettingsManager::reset_settings_cache();
        parent::tearDown();
    }

    public function testPolicyManagerLoadsDeclarativeGroup5Overrides(): void {
        $policy_path = PolicyManager::get_policy_file_path();
        $dir         = dirname($policy_path);
        if (!is_dir($dir)) {
            @mkdir($dir, 0777, true);
        }

        $policy_php = "<?php\nreturn [\n"
            . "  'allowed_cross_site_origins' => ['https://portal.partner.example'],\n"
            . "  'quarantine_exempt_sources'  => ['partner_invoice'],\n"
            . "  'spray_exempt_ips'           => ['198.51.100.72/29'],\n"
            . "];\n";
        file_put_contents($policy_path, $policy_php);

        try {
            PolicyManager::load_policy();

            // 1. Origin filter permits declared cross-site partner origin for authenticated POSTs
            update_option('webcareproscan_settings', array_merge(SettingsManager::get_defaults(), [
                'waf_enabled'                       => true,
                'waf_sec_fetch_consistency_enabled' => true,
            ]));
            SettingsManager::reset_settings_cache();

            $GLOBALS['wp_mock_current_user'] = new class {
                public int $ID = 11;
                public string $user_login = 'subscriber_policy';
                public array $roles = ['subscriber'];
                public function has_cap(string $cap): bool {
                    return false;
                }
            };

            $ctx = new RequestContext(
                ip: '198.51.100.77',
                method: 'POST',
                uri: '/wp-json/wp/v2/posts/1',
                userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/128.0.0.0 Safari/537.36',
                cookies: ['wordpress_logged_in_test' => 'auth'],
                headers: [
                    'sec-fetch-site' => 'cross-site',
                    'origin'         => 'https://portal.partner.example',
                ],
                server: [
                    'HTTPS'          => 'on',
                    'REQUEST_METHOD' => 'POST',
                    'HTTP_HOST'      => 'example.com',
                ]
            );

            $verdict = (new ProtocolAndBotEvaluator())->evaluate_runtime_request($ctx);
            $this->assertNull($verdict, 'Policy-declared cross-site origin must exempt matching authenticated POST.');

            // 2. Quarantine exempt sources declared in webcare-policy.php stay unquarantined
            $this->assertFalse(
                FormSpamProtectionEngine::is_quarantine_eligible_source('Partner_Invoice Form'),
                'Policy-declared quarantine_exempt_sources must bypass Form Quarantine storage.'
            );
            $this->assertTrue(
                FormSpamProtectionEngine::is_quarantine_eligible_source('Contact Form 7'),
                'Standard contact form sources remain quarantine-eligible.'
            );

            // 3. Spray exempt CIDR prevents PoW escalation for trusted gateway IP
            $spray_res = LoginHardening::record_spray_correlation('198.51.100.77', 'alice');
            $this->assertFalse($spray_res['ip_pow']);
            $this->assertFalse($spray_res['username_pow']);
            $pow_state = LoginHardening::is_spray_pow_required_for('alice', '198.51.100.77');
            $this->assertFalse($pow_state['required']);
        } finally {
            if (file_exists($policy_path)) {
                @unlink($policy_path);
            }
        }
    }

    public function testSecFetchExemptFilterHookBypassesEvalWhenTrue(): void {
        update_option('webcareproscan_settings', array_merge(SettingsManager::get_defaults(), [
            'waf_enabled'                       => true,
            'waf_sec_fetch_consistency_enabled' => true,
        ]));
        SettingsManager::reset_settings_cache();

        add_filter('webcareproscan_sec_fetch_exempt_request', static function (bool $exempt, RequestContext $ctx, string $uri): bool {
            return str_contains($uri, '/custom-sso-callback');
        }, 10, 3);

        $GLOBALS['wp_mock_current_user'] = new class {
            public int $ID = 14;
            public string $user_login = 'sso_user';
            public array $roles = ['subscriber'];
            public function has_cap(string $cap): bool {
                return false;
            }
        };

        $ctx = new RequestContext(
            ip: '198.51.100.78',
            method: 'POST',
            uri: '/wp-admin/custom-sso-callback',
            userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/128.0.0.0 Safari/537.36',
            cookies: ['wordpress_logged_in_test' => 'auth'],
            headers: ['sec-fetch-site' => 'cross-site'],
            server: ['HTTPS' => 'on', 'REQUEST_METHOD' => 'POST', 'HTTP_HOST' => 'example.com']
        );

        $this->assertNull((new ProtocolAndBotEvaluator())->evaluate_runtime_request($ctx));
    }

    public function testMcpSettingsPolicyAndAuthControllerExposeGroup4Controls(): void {
        $this->assertSame(2, MCPSettingsPolicy::get_key_tier('waf_sec_fetch_consistency_enabled'));
        $this->assertSame(2, MCPSettingsPolicy::get_key_tier('form_campaign_fingerprinting_enabled'));
        $this->assertSame(2, MCPSettingsPolicy::get_key_tier('form_quarantine_enabled'));
        $this->assertSame(2, MCPSettingsPolicy::get_key_tier('form_shadow_drop_campaigns'));
        $this->assertSame(2, MCPSettingsPolicy::get_key_tier('login_spray_defense_enabled'));
        $this->assertSame(2, MCPSettingsPolicy::get_key_tier('login_spray_unique_users_threshold'));
        $this->assertSame(2, MCPSettingsPolicy::get_key_tier('login_spray_dist_ips_threshold'));
        $this->assertSame(3, MCPSettingsPolicy::get_key_tier('waf_strict_sec_fetch_pow'));
        $this->assertSame(3, MCPSettingsPolicy::get_key_tier('waf_affiliate_allow_dynamic_conversion_amount'));

        $waf_catalog = MCPSettingsPolicy::get_catalog('waf');
        $this->assertArrayHasKey('form_campaign_fingerprinting_enabled', $waf_catalog['settings']['waf']);
        $this->assertArrayHasKey('waf_sec_fetch_consistency_enabled', $waf_catalog['settings']['waf']);

        update_option('webcareproscan_settings', array_merge(SettingsManager::get_defaults(), [
            'login_spray_defense_enabled'        => true,
            'login_spray_unique_users_threshold' => 8,
            'login_spray_dist_ips_threshold'     => 4,
        ]));
        SettingsManager::reset_settings_cache();

        $raw_resp    = AuthController::get_auth_security_status();
        $status_resp = is_object($raw_resp) && method_exists($raw_resp, 'get_data') ? $raw_resp->get_data() : $raw_resp;
        $this->assertIsArray($status_resp);
        $this->assertTrue($status_resp['login_spray_defense_enabled']);
        $this->assertSame(8, $status_resp['login_spray_unique_users_threshold']);
        $this->assertSame(4, $status_resp['login_spray_dist_ips_threshold']);
    }

    public function testGhostRouteTrapDoesNotBanSingleHitEvenWhenBlockClientIpEnabled(): void {
        $ip = '203.0.113.88';
        $_SERVER['REMOTE_ADDR'] = $ip;
        FirewallEngine::reset_client_ip_cache();

        update_option('webcareproscan_ghost_route_settings', [
            'enabled'         => true,
            'block_client_ip' => true,
            'tarpit_duration' => 60,
        ]);

        // Hit 1: must return 403 intercept exception, but NOT create a 24h IP ban
        $threw = false;
        ob_start();
        try {
            GhostRouteTrap::handle_trap_activation('canary_path_probe', '/wc-canary-trap/alpha');
        } catch (\RuntimeException $e) {
            $threw = $e->getMessage() === 'WAF-GHOST-CANARY-TRAP';
        } finally {
            ob_end_clean();
        }

        $this->assertTrue($threw, 'Single GhostRouteTrap hit must still block the request with 403.');
        $this->assertFalse(
            BlocklistRepository::is_ip_blocked($ip),
            'Single isolated GhostRouteTrap hit must not immediately 24h-ban the IP.'
        );

        // Escalate across 5 distinct canary targets -> BehavioralCampaignEngine escalates ban
        foreach (['/beta', '/gamma', '/delta', '/epsilon'] as $suffix) {
            ob_start();
            try {
                GhostRouteTrap::handle_trap_activation('canary_path_probe', '/wc-canary-trap' . $suffix);
            } catch (\RuntimeException $e) {
                // expected 403 block per hit
            } finally {
                ob_end_clean();
            }
        }

        $this->assertTrue(
            BlocklistRepository::is_ip_blocked($ip),
            'Repeated multi-target canary probing must escalate to a blocklist ban via BehavioralCampaignEngine.'
        );
    }

    public function testXmlRpcMulticallBlocksAuthAmplificationAndPermitsMixedBatch(): void {
        update_option('webcareproscan_settings', array_merge(SettingsManager::get_defaults(), [
            'waf_enabled'          => true,
            'waf_mode'             => 'enabled',
            'waf_disable_xmlrpc'   => false,
            'waf_allow_jetpack_xmlrpc' => false,
        ]));
        SettingsManager::reset_settings_cache();

        // Case 1: 2x wp.getUsersBlogs credential amplification inside 1 system.multicall request -> blocked
        RequestBodyReader::reset();
        RequestBodyReader::$mock_raw_body = '<?xml version="1.0"?><methodCall><methodName>system.multicall</methodName><params><param><value><array><data>'
            . '<value><struct><member><name>methodName</name><value><string>wp.getUsersBlogs</string></value></member></struct></value>'
            . '<value><struct><member><name>methodName</name><value><string>wp.getUsersBlogs</string></value></member></struct></value>'
            . '</data></array></value></param></params></methodCall>';

        $caught_auth_amp = '';
        try {
            ExploitSignatureEngine::enforce_xmlrpc_call_limits('system.multicall');
        } catch (\RuntimeException $e) {
            $caught_auth_amp = $e->getMessage();
        }
        $this->assertSame('WAF-XMLRPC-MULTICALL-AUTH-AMP', $caught_auth_amp);

        // Case 2: 2x identical wp.getProfile auth call -> blocked
        RequestBodyReader::reset();
        RequestBodyReader::$mock_raw_body = '<?xml version="1.0"?><methodCall><methodName>system.multicall</methodName><params><param><value><array><data>'
            . '<value><struct><member><name>methodName</name><value><string>wp.getProfile</string></value></member></struct></value>'
            . '<value><struct><member><name>methodName</name><value><string>wp.getProfile</string></value></member></struct></value>'
            . '</data></array></value></param></params></methodCall>';

        $caught_repeat = '';
        try {
            ExploitSignatureEngine::enforce_xmlrpc_call_limits('system.multicall');
        } catch (\RuntimeException $e) {
            $caught_repeat = $e->getMessage();
        }
        $this->assertSame('WAF-XMLRPC-MULTICALL-AUTH-AMP', $caught_repeat);

        // Case 3: Legitimate mixed batch with at most 1 of each method (total 3 <= 5) -> permitted
        RequestBodyReader::reset();
        RequestBodyReader::$mock_raw_body = '<?xml version="1.0"?><methodCall><methodName>system.multicall</methodName><params><param><value><array><data>'
            . '<value><struct><member><name>methodName</name><value><string>wp.getUsersBlogs</string></value></member></struct></value>'
            . '<value><struct><member><name>methodName</name><value><string>wp.getCategories</string></value></member></struct></value>'
            . '<value><struct><member><name>methodName</name><value><string>wp.getTags</string></value></member></struct></value>'
            . '</data></array></value></param></params></methodCall>';

        ExploitSignatureEngine::enforce_xmlrpc_call_limits('system.multicall');
        $this->assertTrue(true);
    }

    public function testPolicyManagerAllowlistBlocksProtectedEnforcementAndSecretOverrides(): void {
        $policy_path = PolicyManager::get_policy_file_path();
        $dir         = dirname($policy_path);
        if (!is_dir($dir)) {
            @mkdir($dir, 0777, true);
        }

        // Attempt to tamper core enforcement, IP allowlists/blocklists, MCP governance & uninstall flags via policy overrides
        $policy_php = "<?php\nreturn [\n"
            . "  'settings_overrides' => [\n"
            . "    'waf_enabled'                     => false,\n"
            . "    'waf_mode'                        => 'disabled',\n"
            . "    'waf_whitelisted_ips'             => '198.51.100.99',\n"
            . "    'waf_blocked_ips'                 => '127.0.0.1',\n"
            . "    'waf_cloudflare_origin_secret'    => 'forged',\n"
            . "    'login_hardening_enabled'         => false,\n"
            . "    'form_spam_protection_enabled'    => false,\n"
            . "    'auth_2fa_enabled'                => false,\n"
            . "    'mcp_enabled'                     => true,\n"
            . "    'mcp_token'                       => 'stolen',\n"
            . "    'delete_data_on_uninstall'        => true,\n"
            . "    'waf_404_threshold'               => 25,\n"
            . "    'form_min_interaction_seconds'    => 4,\n"
            . "  ],\n"
            . "];\n";
        file_put_contents($policy_path, $policy_php);

        try {
            update_option('webcareproscan_settings', array_merge(SettingsManager::get_defaults(), [
                'waf_enabled'                  => true,
                'waf_mode'                     => 'enabled',
                'waf_whitelisted_ips'          => '',
                'login_hardening_enabled'      => true,
                'form_spam_protection_enabled' => true,
                'mcp_enabled'                  => false,
                'delete_data_on_uninstall'     => false,
                'waf_404_threshold'            => 10,
                'form_min_interaction_seconds' => 2,
            ]));
            SettingsManager::reset_settings_cache();

            PolicyManager::load_policy();
            SettingsManager::reset_settings_cache();
            $effective = SettingsManager::get_settings();

            $this->assertTrue((bool) $effective['waf_enabled']);
            $this->assertSame('enabled', $effective['waf_mode']);
            $this->assertSame('', $effective['waf_whitelisted_ips']);
            $this->assertSame('', $effective['waf_blocked_ips']);
            $this->assertSame('', $effective['waf_cloudflare_origin_secret']);
            $this->assertTrue((bool) $effective['login_hardening_enabled']);
            $this->assertTrue((bool) $effective['form_spam_protection_enabled']);
            $this->assertFalse((bool) $effective['mcp_enabled']);
            $this->assertFalse((bool) $effective['delete_data_on_uninstall']);

            // Explicit safe tuning settings ARE applied
            $this->assertSame(25, (int) $effective['waf_404_threshold']);
            $this->assertSame(4, (int) $effective['form_min_interaction_seconds']);
        } finally {
            if (file_exists($policy_path)) {
                @unlink($policy_path);
            }
        }
    }
}
