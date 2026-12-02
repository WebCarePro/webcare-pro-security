<?php
declare(strict_types=1);

namespace WebCareProScanner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WebCareProScanner\Contracts\RequestContext;
use WebCareProScanner\Contracts\WafAction;
use WebCareProScanner\Contracts\WafVerdict;
use WebCareProScanner\Core\CompiledStackManifest;
use WebCareProScanner\Firewall\Core\BlocklistRepository;
use WebCareProScanner\Firewall\Core\ClientIpResolver;
use WebCareProScanner\Firewall\Core\RequestPipeline;
use WebCareProScanner\Firewall\MicroWafCompiler;
use WebCareProScanner\System\SettingsManager;
use WebCareProScanner\System\SystemDoctor;

final class ClientIpResolverProxySecurityTest extends TestCase {

    private array $origServer = [];
    private array $origGet = [];
    private array $origPost = [];

    protected function setUp(): void {
        parent::setUp();
        $this->origServer = $_SERVER;
        $this->origGet = $_GET;
        $this->origPost = $_POST;
        $_SERVER = ['HTTP_HOST' => 'example.com'];
        $_GET = [];
        $_POST = [];
        $GLOBALS['wp_mock_options'] = [];
        $GLOBALS['wp_mock_transients'] = [];
        $GLOBALS['wp_mock_current_user'] = null;
        $GLOBALS['wp_mock_current_user_can'] = false;
        ClientIpResolver::reset_cache();
        SettingsManager::reset_settings_cache();
        if (function_exists('webcare_purge_test_storage')) {
            webcare_purge_test_storage();
        }
    }

    protected function tearDown(): void {
        $_SERVER = $this->origServer;
        $_GET = $this->origGet;
        $_POST = $this->origPost;
        $GLOBALS['wp_mock_current_user'] = null;
        $GLOBALS['wp_mock_current_user_can'] = false;
        ClientIpResolver::reset_cache();
        SettingsManager::reset_settings_cache();
        if (function_exists('webcare_purge_test_storage')) {
            webcare_purge_test_storage();
        }
        parent::tearDown();
    }

    public function test_unconfigured_loopback_proxy_with_forwarding_headers_never_exempts_sqli(): void {
        $_SERVER['REMOTE_ADDR'] = '127.0.0.1';
        $_SERVER['HTTP_X_FORWARDED_FOR'] = '203.0.113.80';
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_SERVER['REQUEST_URI'] = '/?id=1%20UNION%20SELECT%201,user()--';
        $_GET['id'] = '1 UNION SELECT 1,user()--';

        $settings = [
            'waf_enabled'             => true,
            'waf_mode'                => 'enabled',
            'waf_block_sqli'          => true,
            'waf_trusted_proxy_cidrs' => '',
        ];
        update_option('webcareproscan_settings', $settings, false);
        SettingsManager::reset_settings_cache();
        CompiledStackManifest::compile();

        $resolved = ClientIpResolver::get_client_ip();
        $contract = ClientIpResolver::get_trust_contract();

        $this->assertSame('127.0.0.1', $resolved);
        $this->assertSame('unconfigured_proxy', $contract['proxy_trust_state']);
        $this->assertFalse(ClientIpResolver::is_client_identity_verified());
        $this->assertTrue(ClientIpResolver::is_unconfigured_proxy_peer('127.0.0.1'));
        $this->assertFalse(ClientIpResolver::is_server_origin_or_loopback('127.0.0.1'));

        // Pipeline must still inspect and block SQLi instead of granting loopback immunity
        $verdict = RequestPipeline::evaluate_pipeline(RequestContext::from_globals(), $settings);
        $this->assertInstanceOf(WafVerdict::class, $verdict);
        $this->assertSame('block', $verdict->get_action_value());
    }

    public function test_forged_http_host_cannot_promote_docker_bridge_to_loopback_origin(): void {
        $_SERVER['REMOTE_ADDR'] = '172.17.0.1';
        $_SERVER['HTTP_HOST'] = 'evil.localhost';
        $_SERVER['HTTP_X_REAL_IP'] = '198.51.100.77';

        ClientIpResolver::reset_cache();
        $this->assertFalse(
            ClientIpResolver::is_server_origin_or_loopback('172.17.0.1'),
            'Forged HTTP_HOST must never grant loopback exemption to Docker bridge peer.'
        );

        // Without forwarding headers too, unowned 172.17.0.1 is not assumed local origin
        unset($_SERVER['HTTP_X_REAL_IP']);
        ClientIpResolver::reset_cache();
        $this->assertFalse(ClientIpResolver::is_server_origin_or_loopback('172.17.0.1'));
    }

    public function test_x_real_ip_honored_only_from_configured_trusted_proxy_and_blocks_loopback_spoof(): void {
        $settings = [
            'waf_enabled'             => true,
            'waf_mode'                => 'enabled',
            'waf_trusted_proxy_cidrs' => '10.20.0.0/16',
        ];
        update_option('webcareproscan_settings', $settings, false);
        SettingsManager::reset_settings_cache();

        // 1. Untrusted peer cannot spoof X-Real-IP
        $_SERVER['REMOTE_ADDR'] = '198.51.100.200';
        $_SERVER['HTTP_X_REAL_IP'] = '203.0.113.55';
        ClientIpResolver::reset_cache();
        $this->assertSame('198.51.100.200', ClientIpResolver::get_client_ip());

        // 2. Trusted Nginx upstream resolves X-Real-IP cleanly
        $_SERVER['REMOTE_ADDR'] = '10.20.1.5';
        $_SERVER['HTTP_X_REAL_IP'] = '203.0.113.55';
        ClientIpResolver::reset_cache();
        $this->assertSame('203.0.113.55', ClientIpResolver::get_client_ip());
        $this->assertSame('trusted_proxy', ClientIpResolver::get_trust_contract()['proxy_trust_state']);

        // 3. Trusted proxy cannot promote spoofed X-Real-IP: 127.0.0.1
        $_SERVER['HTTP_X_REAL_IP'] = '127.0.0.1';
        ClientIpResolver::reset_cache();
        $this->assertSame('10.20.1.5', ClientIpResolver::get_client_ip());
    }

    public function test_self_ban_guard_still_protects_loopback_during_proxied_request(): void {
        $_SERVER['REMOTE_ADDR'] = '127.0.0.1';
        $_SERVER['HTTP_X_FORWARDED_FOR'] = '203.0.113.99';
        ClientIpResolver::reset_cache();

        $this->assertTrue(ClientIpResolver::is_local_or_host_interface_ip('127.0.0.1'));
        $this->assertFalse(BlocklistRepository::add_blocked_ip('127.0.0.1', 'test', 3600));
        $this->assertFalse(
            \WebCareProScanner\Firewall\Core\AllowlistManager::is_ip_whitelisted('127.0.0.1', '127.0.0.1'),
            'Allowlist must refuse explicit 127.0.0.1 entry while request is arriving via unconfigured proxy.'
        );
    }

    public function test_system_doctor_warns_on_unconfigured_private_docker_proxy_peer(): void {
        $_SERVER['REMOTE_ADDR'] = '172.18.0.2';
        $_SERVER['HTTP_X_REAL_IP'] = '203.0.113.45';
        update_option('webcareproscan_settings', SettingsManager::get_defaults(), false);
        SettingsManager::reset_settings_cache();
        ClientIpResolver::reset_cache();

        $check = SystemDoctor::run_single_check('proxy_ip_integrity');
        $this->assertSame('warn', $check['check']['status'] ?? null);
    }

    public function test_preload_runtime_parity_x_real_ip_on_trusted_nginx_proxy(): void {
        $settings = [
            'waf_enabled'             => true,
            'waf_mode'                => 'enabled',
            'waf_trusted_proxy_cidrs' => '10.30.0.0/16',
            'waf_blocked_ips'         => '203.0.113.77',
        ];
        update_option('webcareproscan_settings', $settings, false);
        SettingsManager::reset_settings_cache();
        MicroWafCompiler::compile();
        $compiledFile = MicroWafCompiler::get_compiled_file_path();

        $code = file_get_contents($compiledFile);
        $this->assertIsString($code);
        $this->assertStringContainsString('HTTP_X_REAL_IP', $code);
        $this->assertStringContainsString('unconfigured_proxy', $code);

        // Execute compiled preload script in isolated CLI subprocess to verify X-Real-IP blocking behind trusted proxy
        $runner = <<<'PHP'
$_SERVER['REMOTE_ADDR'] = '10.30.1.9';
$_SERVER['HTTP_X_REAL_IP'] = '203.0.113.77';
$_SERVER['REQUEST_METHOD'] = 'GET';
$_SERVER['REQUEST_URI'] = '/';
$_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0';
function webcare_micro_waf_block($ip, $rule_id, $reason, $log) {
    echo json_encode(['blocked' => true, 'ip' => $ip, 'rule_id' => $rule_id]);
    exit(0);
}
require $argv[1];
echo json_encode(['blocked' => false, 'ip' => $ip ?? null]);
PHP;
        $tmpRunner = tempnam(sys_get_temp_dir(), 'wcp_xri_');
        file_put_contents($tmpRunner, "<?php\n" . $runner);
        try {
            $out = [];
            $ret = 0;
            exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($tmpRunner) . ' ' . escapeshellarg($compiledFile), $out, $ret);
            $decoded = json_decode(implode("\n", $out), true);
            $this->assertSame(0, $ret);
            $this->assertTrue($decoded['blocked'] ?? false);
            $this->assertSame('203.0.113.77', $decoded['ip'] ?? null);
        } finally {
            @unlink($tmpRunner);
        }
    }
}
