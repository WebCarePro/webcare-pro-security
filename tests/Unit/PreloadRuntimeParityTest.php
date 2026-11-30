<?php
declare(strict_types=1);

namespace WebCareProScanner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WebCareProScanner\Contracts\RequestContext;
use WebCareProScanner\Contracts\WafVerdict;
use WebCareProScanner\Core\CompiledStackManifest;
use WebCareProScanner\Firewall\Core\ClientIpResolver;
use WebCareProScanner\Firewall\Core\RequestPipeline;
use WebCareProScanner\Firewall\CustomRules\ModularFirewallSynthesizer;
use WebCareProScanner\Firewall\MicroWafCompiler;
use WebCareProScanner\Firewall\RescueAssistantManager;
use WebCareProScanner\System\SettingsManager;

final class PreloadRuntimeParityTest extends TestCase {

    private array $origServer;
    private array $origGet;
    private array $origPost;
    private array $origCookie;
    private array $origRequest;
    private array $origFiles;
    private array $tempFiles = [];

    #[\Override]
    protected function setUp(): void {
        parent::setUp();
        $this->origServer  = $_SERVER;
        $this->origGet     = $_GET;
        $this->origPost    = $_POST;
        $this->origCookie  = $_COOKIE;
        $this->origRequest = $_REQUEST;
        $this->origFiles   = $_FILES;

        unset(
            $_SERVER['CONTENT_TYPE'],
            $_SERVER['HTTP_CONTENT_TYPE'],
            $_SERVER['CONTENT_LENGTH'],
            $_SERVER['HTTP_CONTENT_LENGTH'],
            $_SERVER['HTTP_TRANSFER_ENCODING'],
            $_SERVER['HTTP_CF_CONNECTING_IP'],
            $_SERVER['HTTP_X_FORWARDED_FOR'],
            $_SERVER['HTTP_X_REAL_IP']
        );

        $GLOBALS['wp_mock_options']          = [];
        $GLOBALS['wp_mock_transients']       = [];
        $GLOBALS['wp_mock_current_user']     = null;
        $GLOBALS['wp_mock_current_user_can'] = false;

        if (function_exists('webcare_purge_test_storage')) {
            webcare_purge_test_storage();
        }
        ClientIpResolver::reset_cache();
        SettingsManager::reset_settings_cache();
        delete_option(ModularFirewallSynthesizer::OPTION_RULES);
        @unlink(\WebCareProScanner\Firewall\Core\WafVaultManager::get_safe_mode_marker_path());
    }

    #[\Override]
    protected function tearDown(): void {
        $_SERVER  = $this->origServer;
        $_GET     = $this->origGet;
        $_POST    = $this->origPost;
        $_COOKIE  = $this->origCookie;
        $_REQUEST = $this->origRequest;
        $_FILES   = $this->origFiles;

        $GLOBALS['wp_mock_current_user']     = null;
        $GLOBALS['wp_mock_current_user_can'] = false;
        RescueAssistantManager::resume_strict_firewall();
        delete_option(ModularFirewallSynthesizer::OPTION_RULES);
        ClientIpResolver::reset_cache();
        SettingsManager::reset_settings_cache();

        foreach ($this->tempFiles as $tmpFile) {
            if (file_exists($tmpFile)) {
                @unlink($tmpFile);
            }
        }
        $this->tempFiles = [];

        if (function_exists('webcare_purge_test_storage')) {
            webcare_purge_test_storage();
        }
        parent::tearDown();
    }

    /**
     * Execute the compiled micro-waf-compiled.php script inside an isolated PHP child process
     * so define() constants and exit() calls behave identically to auto_prepend_file.
     *
     * @param array<string, mixed> $envSpec
     * @return array{blocked: bool, rule_id: string, ip: string, reason: string, raw_output: string}
     */
    private function runPreloadInSubprocess(string $compiledFile, array $envSpec): array {
        $payloadSpec = $envSpec;
        $baseServer  = $_SERVER;
        unset(
            $baseServer['CONTENT_TYPE'],
            $baseServer['HTTP_CONTENT_TYPE'],
            $baseServer['CONTENT_LENGTH'],
            $baseServer['HTTP_CONTENT_LENGTH']
        );
        $payloadSpec['server'] = array_merge($baseServer, is_array($envSpec['server'] ?? null) ? $envSpec['server'] : []);
        $payloadB64 = base64_encode((string) json_encode($payloadSpec));
        $fileExport = var_export($compiledFile, true);
        $rawBodyB64 = base64_encode((string) ($envSpec['raw_body'] ?? ''));

        $runner = <<<PHP
<?php
error_reporting(E_ALL);
set_error_handler(static function (int \$severity, string \$message, string \$file, int \$line): bool {
    fwrite(STDERR, "PHP_ERR [{\$severity}] {\$message} in {\$file}:{\$line}\\n");
    return false;
});
\$spec = json_decode(base64_decode('{$payloadB64}'), true);
\$_SERVER = array_merge(\$_SERVER, is_array(\$spec['server'] ?? null) ? \$spec['server'] : []);
\$_GET    = is_array(\$spec['get'] ?? null) ? \$spec['get'] : [];
\$_POST   = is_array(\$spec['post'] ?? null) ? \$spec['post'] : [];
\$_COOKIE = is_array(\$spec['cookie'] ?? null) ? \$spec['cookie'] : [];
\$_FILES  = is_array(\$spec['files'] ?? null) ? \$spec['files'] : [];
\$_REQUEST = array_merge(\$_GET, \$_POST);
function webcare_micro_waf_block(string \$ip, string \$rule_id, string \$desc, string \$fail2ban_log): void {
    echo json_encode(['blocked' => true, 'rule_id' => \$rule_id, 'ip' => \$ip, 'reason' => \$desc]);
    exit(0);
}
require {$fileExport};
echo json_encode(['blocked' => false, 'rule_id' => '', 'ip' => '', 'reason' => '']);
PHP;

        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];
        $proc = proc_open([PHP_BINARY, '-d', 'display_errors=1'], $descriptors, $pipes);
        $this->assertIsResource($proc, 'Subprocess PHP execution failed to spawn.');

        fwrite($pipes[0], $runner);
        fclose($pipes[0]);
        $stdout = (string) stream_get_contents($pipes[1]);
        $stderr = (string) stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exitCode = proc_close($proc);

        $this->assertSame(0, $exitCode, "Preload subprocess exited {$exitCode}. STDERR: {$stderr} STDOUT: {$stdout}");
        $this->assertSame('', trim($stderr), "Preload script emitted PHP warnings/notices: {$stderr}");

        $decoded = json_decode(trim($stdout), true);
        $this->assertIsArray($decoded, "Invalid JSON from preload runner: {$stdout}");
        $decoded['raw_output'] = $stdout;
        return $decoded;
    }

    /**
     * Evaluate the exact same synthetic request through runtime RequestPipeline::evaluate_pipeline().
     *
     * @param array<string, mixed> $envSpec
     */
    private function runRuntimeEvaluation(array $envSpec, array $settings): ?WafVerdict {
        $cleanOrigServer = $this->origServer;
        unset(
            $cleanOrigServer['CONTENT_TYPE'],
            $cleanOrigServer['HTTP_CONTENT_TYPE'],
            $cleanOrigServer['CONTENT_LENGTH'],
            $cleanOrigServer['HTTP_CONTENT_LENGTH']
        );
        $_SERVER  = array_merge($cleanOrigServer, is_array($envSpec['server'] ?? null) ? $envSpec['server'] : []);
        $_GET     = is_array($envSpec['get'] ?? null) ? $envSpec['get'] : [];
        $_POST    = is_array($envSpec['post'] ?? null) ? $envSpec['post'] : [];
        $_COOKIE  = is_array($envSpec['cookie'] ?? null) ? $envSpec['cookie'] : [];
        $_FILES   = is_array($envSpec['files'] ?? null) ? $envSpec['files'] : [];
        $_REQUEST = array_merge($_GET, $_POST);

        ClientIpResolver::reset_cache();
        SettingsManager::reset_settings_cache();
        $GLOBALS['wp_mock_options']['webcareproscan_settings'] = $settings;
        $compiledManifest = CompiledStackManifest::compile();
        $this->assertTrue($compiledManifest['success'] ?? false, 'Stack manifest compile must succeed for parity evaluation.');

        $ctx = RequestContext::from_globals();
        return RequestPipeline::evaluate_pipeline($ctx, SettingsManager::get_settings());
    }

    public function testRestRouteQueryVsPrettyRestRouteParity(): void {
        $settings = [
            'waf_enabled' => true,
            'waf_mode'    => 'enabled',
        ];
        update_option('webcareproscan_settings', $settings, false);

        $rules = [
            [
                'id'           => 'MOD-PARITY-REST-DANGER',
                'category'     => 'rest_guard',
                'target_uri'   => '/custom-parity/v1/danger',
                'http_methods' => ['POST', 'DELETE'],
                'current_mode' => 'enforce',
                'action_type'  => 'block',
            ],
        ];
        update_option(ModularFirewallSynthesizer::OPTION_RULES, $rules, false);

        $compile = MicroWafCompiler::compile();
        $this->assertTrue($compile['success'] ?? false);
        $compiledFile = MicroWafCompiler::get_compiled_file_path();

        foreach ([
            ['REQUEST_URI' => '/wp-json/custom-parity/v1/danger', 'QUERY_STRING' => '', 'get' => []],
            ['REQUEST_URI' => '/?rest_route=%2fcustom-parity%2fv1%2fdanger', 'QUERY_STRING' => 'rest_route=%2fcustom-parity%2fv1%2fdanger', 'get' => ['rest_route' => '/custom-parity/v1/danger']],
        ] as $variant) {
            $env = [
                'server' => [
                    'REMOTE_ADDR'    => '198.51.100.10',
                    'REQUEST_METHOD' => 'POST',
                    'REQUEST_URI'    => $variant['REQUEST_URI'],
                    'QUERY_STRING'   => $variant['QUERY_STRING'],
                    'PHP_SELF'       => '/index.php',
                    'HTTP_USER_AGENT'=> 'Mozilla/5.0 ParityTest',
                    'HTTP_REFERER'   => 'https://example.com/',
                ],
                'get'    => $variant['get'],
                'post'   => ['foo' => 'bar'],
                'cookie' => [],
                'files'  => [],
            ];

            $preload = $this->runPreloadInSubprocess($compiledFile, $env);
            $runtime = $this->runRuntimeEvaluation($env, $settings);

            $this->assertTrue($preload['blocked'], "Preload failed to block REST route variant {$variant['REQUEST_URI']}");
            $this->assertInstanceOf(WafVerdict::class, $runtime, "Runtime failed to block REST route variant {$variant['REQUEST_URI']}");
            $this->assertSame('block', $runtime->get_action_value());
        }
    }

    public function testMethodOverrideHeadersAndParamParity(): void {
        $settings = [
            'waf_enabled' => true,
            'waf_mode'    => 'enabled',
        ];
        update_option('webcareproscan_settings', $settings, false);

        $rules = [
            [
                'id'           => 'VIS-ALLOW-GET-ONLY',
                'is_custom'    => true,
                'category'     => 'custom',
                'action_type'  => 'allow',
                'current_mode' => 'enforce',
                'group_logic'  => 'AND',
                'conditions'   => [
                    [
                        'logic' => 'AND',
                        'rules' => [
                            ['field' => 'http.request.method', 'op' => 'eq', 'value' => 'GET'],
                            ['field' => 'http.request.uri.path', 'op' => 'starts_with', 'value' => '/wp-json/override-parity/'],
                        ],
                    ],
                ],
            ],
            [
                'id'           => 'VIS-BLOCK-DELETE-API',
                'is_custom'    => true,
                'category'     => 'custom',
                'action_type'  => 'block',
                'current_mode' => 'enforce',
                'group_logic'  => 'AND',
                'conditions'   => [
                    [
                        'logic' => 'AND',
                        'rules' => [
                            ['field' => 'http.request.method', 'op' => 'eq', 'value' => 'DELETE'],
                            ['field' => 'http.request.uri.path', 'op' => 'starts_with', 'value' => '/wp-json/override-parity/'],
                        ],
                    ],
                ],
            ],
        ];
        update_option(ModularFirewallSynthesizer::OPTION_RULES, $rules, false);

        $compile = MicroWafCompiler::compile();
        $this->assertTrue($compile['success'] ?? false);
        $compiledFile = MicroWafCompiler::get_compiled_file_path();

        // 1. All 4 method-override vectors smuggle DELETE over POST and must be blocked by BOTH preload & runtime
        $smuggleCases = [
            ['header' => ['HTTP_X_HTTP_METHOD_OVERRIDE' => 'DELETE'], 'get' => []],
            ['header' => ['HTTP_X_METHOD_OVERRIDE' => 'DELETE'], 'get' => []],
            ['header' => ['HTTP_X_HTTP_METHOD' => 'DELETE'], 'get' => []],
            ['header' => [], 'get' => ['_method' => 'DELETE']],
        ];

        foreach ($smuggleCases as $case) {
            $env = [
                'server' => array_merge([
                    'REMOTE_ADDR'    => '198.51.100.11',
                    'REQUEST_METHOD' => 'POST',
                    'REQUEST_URI'    => '/wp-json/override-parity/v1/resource',
                    'QUERY_STRING'   => empty($case['get']) ? '' : '_method=DELETE',
                    'PHP_SELF'       => '/index.php',
                    'HTTP_USER_AGENT'=> 'Mozilla/5.0 ParityTest',
                    'HTTP_REFERER'   => 'https://example.com/',
                ], $case['header']),
                'get'    => $case['get'],
                'post'   => ['x' => '1'],
                'cookie' => [],
                'files'  => [],
            ];

            $preload = $this->runPreloadInSubprocess($compiledFile, $env);
            $runtime = $this->runRuntimeEvaluation($env, $settings);

            $this->assertTrue($preload['blocked'], 'Preload must catch DELETE method override smuggling.');
            $this->assertSame('VIS-BLOCK-DELETE-API', $preload['rule_id']);
            $this->assertInstanceOf(WafVerdict::class, $runtime, 'Runtime must catch DELETE method override smuggling.');
            $this->assertSame('VIS-BLOCK-DELETE-API', $runtime->ruleId);
        }

        // 2. Spoofing GET override on POST must NOT match Allow-GET visual rule (if combined with forbidden block or not_in GET)
        $rulesSpoof = [
            [
                'id'           => 'VIS-ALLOW-STRICT-GET',
                'is_custom'    => true,
                'category'     => 'custom',
                'action_type'  => 'allow',
                'current_mode' => 'enforce',
                'group_logic'  => 'AND',
                'conditions'   => [
                    [
                        'logic' => 'AND',
                        'rules' => [
                            ['field' => 'http.request.method', 'op' => 'eq', 'value' => 'GET'],
                            ['field' => 'http.request.uri.path', 'op' => 'eq', 'value' => '/override-allow-target'],
                        ],
                    ],
                ],
            ],
            [
                'id'           => 'MOD-BLOCK-POST-TARGET',
                'category'     => 'custom',
                'is_custom'    => true,
                'target_uri'   => '/override-allow-target',
                'http_methods' => ['POST'],
                'action_type'  => 'block',
                'immediate_block' => true,
                'current_mode' => 'enforce',
            ],
        ];
        update_option(ModularFirewallSynthesizer::OPTION_RULES, $rulesSpoof, false);
        MicroWafCompiler::compile();

        $spoofEnv = [
            'server' => [
                'REMOTE_ADDR'               => '198.51.100.12',
                'REQUEST_METHOD'            => 'POST',
                'HTTP_X_HTTP_METHOD_OVERRIDE'=> 'GET',
                'REQUEST_URI'               => '/override-allow-target',
                'QUERY_STRING'              => '',
                'PHP_SELF'                  => '/index.php',
                'HTTP_USER_AGENT'           => 'Mozilla/5.0 ParityTest',
                'HTTP_REFERER'              => 'https://example.com/',
            ],
            'get'    => [],
            'post'   => ['p' => 'v'],
            'cookie' => [],
            'files'  => [],
        ];

        $preloadSpoof = $this->runPreloadInSubprocess($compiledFile, $spoofEnv);
        $runtimeSpoof = $this->runRuntimeEvaluation($spoofEnv, $settings);

        $this->assertTrue($preloadSpoof['blocked'], 'Preload must still block POST even when client sends X-HTTP-Method-Override: GET.');
        $this->assertInstanceOf(WafVerdict::class, $runtimeSpoof, 'Runtime must still block POST even when client sends X-HTTP-Method-Override: GET.');
    }

    public function testCustomAllowNeverBypassesMandatoryExploitSignaturesParity(): void {
        $settings = [
            'waf_enabled'         => true,
            'waf_mode'            => 'enabled',
            'waf_block_sqli'      => true,
            'waf_block_traversal' => true,
            'waf_block_php_injection' => true,
        ];
        update_option('webcareproscan_settings', $settings, false);

        $rules = [
            [
                'id'           => 'VIS-ALLOW-CONTACT-ALL',
                'is_custom'    => true,
                'category'     => 'custom',
                'action_type'  => 'allow',
                'current_mode' => 'enforce',
                'group_logic'  => 'AND',
                'conditions'   => [
                    [
                        'logic' => 'AND',
                        'rules' => [
                            ['field' => 'http.request.uri.path', 'op' => 'eq', 'value' => '/contact'],
                        ],
                    ],
                ],
            ],
        ];
        update_option(ModularFirewallSynthesizer::OPTION_RULES, $rules, false);
        MicroWafCompiler::compile();
        $compiledFile = MicroWafCompiler::get_compiled_file_path();

        $attackQueries = [
            ['q' => 'id=1%20UNION%20SELECT%201,user()--', 'get' => ['id' => '1 UNION SELECT 1,user()--']],
            ['q' => 'file=../../etc/passwd', 'get' => ['file' => '../../etc/passwd']],
            ['q' => "cmd=system('id')", 'get' => ['cmd' => "system('id')"]],
        ];

        foreach ($attackQueries as $aq) {
            $env = [
                'server' => [
                    'REMOTE_ADDR'    => '198.51.100.13',
                    'REQUEST_METHOD' => 'GET',
                    'REQUEST_URI'    => '/contact?' . $aq['q'],
                    'QUERY_STRING'   => $aq['q'],
                    'PHP_SELF'       => '/index.php',
                    'HTTP_USER_AGENT'=> 'Mozilla/5.0 ParityTest',
                ],
                'get'    => $aq['get'],
                'post'   => [],
                'cookie' => [],
                'files'  => [],
            ];

            $preload = $this->runPreloadInSubprocess($compiledFile, $env);
            $runtime = $this->runRuntimeEvaluation($env, $settings);

            $this->assertTrue($preload['blocked'], "Preload must block mandatory exploit despite custom Allow rule ({$aq['q']}).");
            $this->assertInstanceOf(WafVerdict::class, $runtime, "Runtime must block mandatory exploit despite custom Allow rule ({$aq['q']}).");
        }
    }

    public function testUntrustedProxySpoofedHeadersIgnoredParity(): void {
        $attackerPeer = '198.51.100.44';
        $settings = [
            'waf_enabled'                     => true,
            'waf_mode'                        => 'enabled',
            'cloudflare_enabled'              => false,
            'waf_cloudflare_proxy_trust_mode' => 'disabled',
            'waf_trusted_proxies'             => '',
            'waf_whitelisted_ips'             => "127.0.0.1\n8.8.8.8",
            'waf_blocked_ips'                 => $attackerPeer,
        ];
        update_option('webcareproscan_settings', $settings, false);
        MicroWafCompiler::compile();
        $compiledFile = MicroWafCompiler::get_compiled_file_path();

        $env = [
            'server' => [
                'REMOTE_ADDR'             => $attackerPeer,
                'HTTP_X_FORWARDED_FOR'    => '127.0.0.1, 8.8.8.8',
                'HTTP_X_REAL_IP'          => '8.8.8.8',
                'HTTP_CF_CONNECTING_IP'   => '8.8.8.8',
                'REQUEST_METHOD'          => 'GET',
                'REQUEST_URI'             => '/',
                'QUERY_STRING'            => '',
                'PHP_SELF'                => '/index.php',
                'HTTP_USER_AGENT'         => 'Mozilla/5.0 ParityTest',
            ],
            'get'    => [],
            'post'   => [],
            'cookie' => [],
            'files'  => [],
        ];

        $preload = $this->runPreloadInSubprocess($compiledFile, $env);
        $runtime = $this->runRuntimeEvaluation($env, $settings);

        $this->assertTrue($preload['blocked'], 'Preload must ignore spoofed XFF/CF headers from untrusted peer.');
        $this->assertSame($attackerPeer, $preload['ip']);
        $this->assertInstanceOf(WafVerdict::class, $runtime, 'Runtime must ignore spoofed XFF/CF headers from untrusted peer.');
    }

    public function testSvgAndSvgzPolyglotUploadBlockingParity(): void {
        $settings = [
            'waf_enabled'                 => true,
            'waf_mode'                    => 'enabled',
            'waf_block_malicious_uploads' => true,
        ];
        update_option('webcareproscan_settings', $settings, false);
        MicroWafCompiler::compile();
        $compiledFile = MicroWafCompiler::get_compiled_file_path();

        $evilSvg = tempnam(sys_get_temp_dir(), 'wcp_svg_') . '.svg';
        file_put_contents($evilSvg, '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>');
        $this->tempFiles[] = $evilSvg;

        $evilSvgz = tempnam(sys_get_temp_dir(), 'wcp_svgz_') . '.svgz';
        file_put_contents($evilSvgz, gzencode('<svg xmlns="http://www.w3.org/2000/svg"><?php system($_GET["c"]); ?></svg>'));
        $this->tempFiles[] = $evilSvgz;

        foreach ([
            ['name' => 'avatar.svg', 'tmp' => $evilSvg, 'type' => 'image/svg+xml'],
            ['name' => 'vector.svgz', 'tmp' => $evilSvgz, 'type' => 'image/svg+xml'],
        ] as $upload) {
            $env = [
                'server' => [
                    'REMOTE_ADDR'    => '198.51.100.55',
                    'REQUEST_METHOD' => 'POST',
                    'REQUEST_URI'    => '/wp-admin/admin-ajax.php?action=custom_guest_form',
                    'QUERY_STRING'   => 'action=custom_guest_form',
                    'PHP_SELF'       => '/wp-admin/admin-ajax.php',
                    'HTTP_USER_AGENT'=> 'Mozilla/5.0 ParityTest',
                    'HTTP_REFERER'   => 'https://example.com/',
                ],
                'get'    => ['action' => 'custom_guest_form'],
                'post'   => [],
                'cookie' => [],
                'files'  => [
                    'upload' => [
                        'name'     => $upload['name'],
                        'type'     => $upload['type'],
                        'tmp_name' => $upload['tmp'],
                        'error'    => 0,
                        'size'     => (int) filesize($upload['tmp']),
                    ],
                ],
            ];

            $preload = $this->runPreloadInSubprocess($compiledFile, $env);
            $runtime = $this->runRuntimeEvaluation($env, $settings);

            $this->assertTrue($preload['blocked'], "Preload must block malicious {$upload['name']} upload.");
            $this->assertInstanceOf(WafVerdict::class, $runtime, "Runtime must block malicious {$upload['name']} upload.");
        }
    }

    public function testCrawlerMutationOnLoginAndCheckoutParity(): void {
        $settings = [
            'waf_enabled' => true,
            'waf_mode'    => 'enabled',
        ];
        update_option('webcareproscan_settings', $settings, false);
        MicroWafCompiler::compile();
        $compiledFile = MicroWafCompiler::get_compiled_file_path();

        $cases = [
            ['ua' => 'AhrefsBot/7.0', 'uri' => '/wp-login.php', 'query' => '', 'get' => []],
            ['ua' => 'Googlebot/2.1 (+http://www.google.com/bot.html)', 'uri' => '/?wc-ajax=checkout', 'query' => 'wc-ajax=checkout', 'get' => ['wc-ajax' => 'checkout']],
        ];

        foreach ($cases as $c) {
            $env = [
                'server' => [
                    'REMOTE_ADDR'    => '198.51.100.88',
                    'REQUEST_METHOD' => 'POST',
                    'REQUEST_URI'    => $c['uri'],
                    'QUERY_STRING'   => $c['query'],
                    'PHP_SELF'       => '/index.php',
                    'HTTP_USER_AGENT'=> $c['ua'],
                    'HTTP_REFERER'   => 'https://example.com/',
                    'CONTENT_TYPE'   => 'application/x-www-form-urlencoded',
                    'CONTENT_LENGTH' => '6',
                ],
                'get'    => $c['get'],
                'post'   => ['test' => '1'],
                'cookie' => [],
                'files'  => [],
            ];

            $preload = $this->runPreloadInSubprocess($compiledFile, $env);
            $runtime = $this->runRuntimeEvaluation($env, $settings);

            $this->assertTrue($preload['blocked'], "Preload must block crawler POST mutation ({$c['ua']} on {$c['uri']}).");
            $this->assertSame('BOT-CRAWLER-MUTATION-BLOCKED', $preload['rule_id']);
            $this->assertInstanceOf(WafVerdict::class, $runtime, "Runtime must block crawler POST mutation ({$c['ua']} on {$c['uri']}).");
            $this->assertSame('BOT-CRAWLER-MUTATION-BLOCKED', $runtime->ruleId);
        }
    }

    public function testPreloadBodyInspectionCannotBeSkippedByGetMethodOverride(): void {
        $settings = [
            'waf_enabled' => true,
            'waf_mode'    => 'enabled',
        ];
        update_option('webcareproscan_settings', $settings, false);
        MicroWafCompiler::compile();
        $compiledFile = MicroWafCompiler::get_compiled_file_path();

        $env = [
            'server' => [
                'REMOTE_ADDR'                => '198.51.100.91',
                'REQUEST_METHOD'             => 'POST',
                'HTTP_X_HTTP_METHOD_OVERRIDE'=> 'GET',
                'REQUEST_URI'                => '/wp-admin/admin-ajax.php?action=some_action',
                'QUERY_STRING'               => 'action=some_action',
                'PHP_SELF'                   => '/wp-admin/admin-ajax.php',
                'CONTENT_TYPE'               => 'application/json',
                'HTTP_USER_AGENT'            => 'Mozilla/5.0 ParityTest',
            ],
            'get'    => ['action' => 'some_action'],
            'post'   => ['payload' => '1 UNION SELECT 1,user_pass,3 FROM wp_users--'],
            'cookie' => [],
            'files'  => [],
        ];

        $preload = $this->runPreloadInSubprocess($compiledFile, $env);
        $this->assertTrue($preload['blocked'], 'Preload must still inspect body when wire method is POST even if X-HTTP-Method-Override: GET is sent.');
        $this->assertSame('SQLI-CORE', $preload['rule_id']);
    }

    public function testPreloadSvgOversizeAndExcessFileCountFailSafely(): void {
        $settings = [
            'waf_enabled'                 => true,
            'waf_mode'                    => 'enabled',
            'waf_block_malicious_uploads' => true,
        ];
        update_option('webcareproscan_settings', $settings, false);
        MicroWafCompiler::compile();
        $compiledFile = MicroWafCompiler::get_compiled_file_path();

        // 1. Oversized SVG (> 2 MiB) must fail explicitly instead of silently truncating
        $hugeSvg = tempnam(sys_get_temp_dir(), 'wcp_huge_') . '.svg';
        file_put_contents($hugeSvg, '<svg xmlns="http://www.w3.org/2000/svg">' . str_repeat(' ', 2097200) . '<script>alert(1)</script></svg>');
        $this->tempFiles[] = $hugeSvg;

        $oversizeEnv = [
            'server' => [
                'REMOTE_ADDR'    => '198.51.100.92',
                'REQUEST_METHOD' => 'POST',
                'REQUEST_URI'    => '/wp-admin/admin-ajax.php?action=upload_svg',
                'QUERY_STRING'   => 'action=upload_svg',
                'PHP_SELF'       => '/wp-admin/admin-ajax.php',
                'HTTP_USER_AGENT'=> 'Mozilla/5.0 ParityTest',
            ],
            'get'    => ['action' => 'upload_svg'],
            'post'   => [],
            'cookie' => [],
            'files'  => [
                'file' => [
                    'name'     => 'oversize.svg',
                    'type'     => 'image/svg+xml',
                    'tmp_name' => $hugeSvg,
                    'error'    => 0,
                    'size'     => (int) filesize($hugeSvg),
                ],
            ],
        ];
        $oversizeRes = $this->runPreloadInSubprocess($compiledFile, $oversizeEnv);
        $this->assertTrue($oversizeRes['blocked']);
        $this->assertSame('WAF-SVG-SIZE-LIMIT-EXCEEDED', $oversizeRes['rule_id']);

        // 2. Excess multipart files (> 50) must fail explicitly instead of skipping remaining files
        $manyFiles = [];
        for ($i = 0; $i <= 51; $i++) {
            $manyFiles['f_' . $i] = [
                'name'     => "item_{$i}.txt",
                'type'     => 'text/plain',
                'tmp_name' => '',
                'error'    => 0,
                'size'     => 10,
            ];
        }
        $overflowEnv = $oversizeEnv;
        $overflowEnv['files'] = $manyFiles;
        $overflowRes = $this->runPreloadInSubprocess($compiledFile, $overflowEnv);
        $this->assertTrue($overflowRes['blocked']);
        $this->assertSame('WAF-MULTIPART-FILE-COUNT-EXCEEDED', $overflowRes['rule_id']);
    }
}
