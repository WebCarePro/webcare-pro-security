<?php
declare(strict_types=1);

namespace WebCareProScanner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WebCareProScanner\Firewall\MicroWafCompiler;

class MicroWafCompilerTest extends TestCase {

    protected function setUp(): void {
        parent::setUp();
        $GLOBALS['wp_mock_options'] = [];
        $dir = MicroWafCompiler::get_compiled_dir();
        if (is_dir($dir)) {
            foreach (glob($dir . '/*') ?: [] as $file) {
                @unlink($file);
            }
            @rmdir($dir);
        }
    }

    public function testAssertStrictlyDataTokensAcceptsPureDataArrays(): void {
        $validCode = "<?php\n// Auto-generated\nreturn array(\n  'version' => '2.18.0',\n  'enabled' => true,\n  'count' => 42,\n  'ratio' => 1.5,\n  'empty' => null,\n);\n";

        $this->assertTrue(
            MicroWafCompiler::assert_strictly_data_tokens($validCode),
            'Pure PHP literal arrays and scalar constants must pass AST token validation.'
        );
    }

    public function testAssertStrictlyDataTokensBlocksFunctionCallsAndVariables(): void {
        $maliciousPayloads = [
            "<?php return array('cmd' => system('id'));",
            "<?php return array('exec' => \$_GET['x']);",
            "<?php eval('echo 1;'); return array();",
            "<?php return array('fn' => phpinfo());",
            "<?php return array('backtick' => `whoami`);",
            "<?php return array('const' => ABSPATH);",
        ];

        foreach ($maliciousPayloads as $payload) {
            $this->assertFalse(
                MicroWafCompiler::assert_strictly_data_tokens($payload),
                "AST validator failed to reject dangerous payload: {$payload}"
            );
        }
    }

    public function testCompileCreatesHardenedDirectoryIndexAndHtaccess(): void {
        $result = MicroWafCompiler::compile();

        $this->assertTrue($result['success'], 'MicroWafCompiler::compile() should succeed.');

        $dir = MicroWafCompiler::get_compiled_dir();
        $indexFile = $dir . '/index.php';
        $htaccessFile = $dir . '/.htaccess';
        $compiledFile = MicroWafCompiler::get_compiled_file_path();

        $this->assertFileExists($indexFile, 'Directory must contain silent index.php.');
        $this->assertFileExists($htaccessFile, 'Directory must contain .htaccess access restriction.');
        $this->assertFileExists($compiledFile, 'Compiled micro-waf script must exist.');

        $htaccessContent = file_get_contents($htaccessFile);
        $this->assertStringContainsString('Deny from all', (string) $htaccessContent);
        $this->assertStringContainsString('Require all denied', (string) $htaccessContent);
    }

    public function testCompileCafDataArtifactWritesValidHmacAndSignature(): void {
        $ok = MicroWafCompiler::compile_caf_data_artifact();
        $this->assertTrue($ok, 'CAF data artifact compilation must succeed.');

        $cafFile = MicroWafCompiler::get_caf_compiled_file_path();
        $sigFile = MicroWafCompiler::get_caf_compiled_sig_path();

        $this->assertFileExists($cafFile, 'CAF compiled rules file must exist.');
        $this->assertFileExists($sigFile, 'Detached HMAC signature file must exist.');

        $code = (string) file_get_contents($cafFile);
        $sig  = (string) include $sigFile;

        $expectedHmac = hash_hmac('sha256', $code, MicroWafCompiler::get_caf_auth_key());
        $this->assertSame($expectedHmac, $sig, 'Detached .sig.php file must match HMAC-SHA256 of compiled CAF artifact.');
        $this->assertSame($expectedHmac, get_option(MicroWafCompiler::OPTION_CAF_HMAC), 'Stored option HMAC must match.');

        $loadedData = include $cafFile;
        $this->assertIsArray($loadedData);
        $this->assertArrayHasKey('active_rest_namespaces', $loadedData);
        $this->assertContains('webcare-pro-security/v1', $loadedData['active_rest_namespaces']);
    }

    public function testCompiledStandaloneScriptSyntaxIsValid(): void {
        MicroWafCompiler::compile();
        $compiledFile = MicroWafCompiler::get_compiled_file_path();

        $content = (string) file_get_contents($compiledFile);
        $this->assertStringStartsWith('<?php', $content);
        $this->assertStringContainsString('WEBCAREPRO_PRELOAD_WAF_ACTIVE', $content);
        $this->assertStringContainsString('SQLI-CORE', $content);
        $this->assertStringContainsString('RCE-EXEC', $content);
        $this->assertStringContainsString('LFI-PATH', $content);
    }

    /**
     * Requirement: Compiled Micro-WAF gates HTTP_CF_CONNECTING_IP behind explicit cloudflare_enabled setting.
     */
    public function testCompiledMicroWafGatesCfConnectingIpBehindCloudflareEnabled(): void {
        // 1. Compile with cloudflare_enabled = false
        $GLOBALS['wp_mock_options']['webcareproscan_settings'] = [
            'waf_enabled'        => true,
            'cloudflare_enabled' => false,
        ];
        MicroWafCompiler::compile();
        $compiledFile = MicroWafCompiler::get_compiled_file_path();
        $content = (string) file_get_contents($compiledFile);

        $this->assertStringContainsString('$cf_enabled = false;', $content);
        $this->assertStringContainsString('if ($cf_enabled && $is_cf_ip && isset($_SERVER[\'HTTP_CF_CONNECTING_IP\'])', $content);

        // 2. Compile with cloudflare_enabled = true
        $GLOBALS['wp_mock_options']['webcareproscan_settings'] = [
            'waf_enabled'        => true,
            'cloudflare_enabled' => true,
        ];
        MicroWafCompiler::compile();
        $contentTrue = (string) file_get_contents($compiledFile);
        $this->assertStringContainsString('$cf_enabled = true;', $contentTrue);
    }

    public function testDetectServerTargetAndInstallPreloadForNginxWithReadOnlyFallback(): void {
        $origServerSoftware = $_SERVER['SERVER_SOFTWARE'] ?? null;
        $userIniPath = ABSPATH . '.user.ini';
        if (file_exists($userIniPath)) {
            @chmod($userIniPath, 0644);
            @unlink($userIniPath);
        }

        try {
            $_SERVER['SERVER_SOFTWARE'] = 'nginx/1.24.0';

            // 1. Target detection identifies Nginx and exposes copy-ready fastcgi / PHP-FPM / security snippets
            $targetInfo = MicroWafCompiler::detect_server_target();
            $this->assertTrue($targetInfo['is_nginx'] ?? false);
            $this->assertSame('nginx', $targetInfo['server_type'] ?? '');
            $this->assertSame('user_ini', $targetInfo['target'] ?? '');
            $this->assertStringContainsString('fastcgi_param PHP_VALUE "auto_prepend_file=', $targetInfo['nginx_fastcgi_snippet'] ?? '');
            $this->assertStringContainsString('php_admin_value[auto_prepend_file]', $targetInfo['php_fpm_pool_snippet'] ?? '');
            $this->assertStringContainsString('wp-content/webcare-waf/', $targetInfo['nginx_security_snippet'] ?? '');

            // 2. When .user.ini is writable & enabled, install_preload() writes directive and returns Nginx guard guidance
            $reqInstall = new \WP_REST_Request('POST', '/webcare-pro-security/v1/firewall/micro-waf/install');
            $resp = \WebCareProScanner\Api\Controllers\FirewallController::install_micro_waf_preload($reqInstall);
            $data = is_object($resp) && method_exists($resp, 'get_data') ? $resp->get_data() : $resp;

            if (!empty($targetInfo['user_ini_enabled'])) {
                $this->assertTrue($data['success'] ?? false);
                $this->assertTrue($data['is_nginx'] ?? false);
                $this->assertTrue($data['nginx_guard_required'] ?? false);
                $this->assertFileExists($userIniPath);
                $iniBody = (string) file_get_contents($userIniPath);
                $this->assertStringContainsString('### BEGIN WEBCARE_MICRO_WAF', $iniBody);
                $this->assertStringContainsString(MicroWafCompiler::COMPILED_FILE_NAME, $iniBody);

                // 3. Read-only .user.ini fails gracefully without PHP warnings and returns Nginx manual snippets + compiled script
                @chmod($userIniPath, 0444);
                clearstatcache(true, $userIniPath);
                $roResp = \WebCareProScanner\Api\Controllers\FirewallController::install_micro_waf_preload($reqInstall);
                $roData = is_object($roResp) && method_exists($roResp, 'get_data') ? $roResp->get_data() : $roResp;

                $this->assertFalse($roData['success'] ?? true);
                $this->assertTrue($roData['compiled'] ?? false);
                $this->assertTrue($roData['manual_required'] ?? false);
                $this->assertSame('target_not_writable', $roData['reason_code'] ?? '');
                $this->assertStringContainsString('fastcgi_param PHP_VALUE', $roData['nginx_fastcgi_snippet'] ?? '');

                @chmod($userIniPath, 0644);
                MicroWafCompiler::uninstall_preload();
                $afterUninstall = file_exists($userIniPath) ? (string) file_get_contents($userIniPath) : '';
                $this->assertStringNotContainsString('### BEGIN WEBCARE_MICRO_WAF', $afterUninstall);
            } else {
                // Disabled user_ini.filename returns clean manual_required + Nginx fastcgi snippet
                $this->assertFalse($data['success'] ?? true);
                $this->assertTrue($data['compiled'] ?? false);
                $this->assertTrue($data['manual_required'] ?? false);
                $this->assertSame('user_ini_disabled', $data['reason_code'] ?? '');
            }
        } finally {
            if (file_exists($userIniPath)) {
                @chmod($userIniPath, 0644);
                @unlink($userIniPath);
            }
            if ($origServerSoftware === null) {
                unset($_SERVER['SERVER_SOFTWARE']);
            } else {
                $_SERVER['SERVER_SOFTWARE'] = $origServerSoftware;
            }
        }
    }

    public function testUninstallPreloadAndFullUninstallPreventAutoPrepend500AndPurgeAllVaultDirs(): void {
        $origServerSoftware = $_SERVER['SERVER_SOFTWARE'] ?? null;
        $origWpdb           = $GLOBALS['wpdb'] ?? null;
        $userIniPath        = ABSPATH . '.user.ini';
        $htaccessPath       = ABSPATH . '.htaccess';
        $uploadsInfo        = wp_upload_dir();
        $uploadsBase        = untrailingslashit((string) $uploadsInfo['basedir']);
        $compiledFile       = MicroWafCompiler::get_compiled_file_path();
        $wafDir             = dirname($compiledFile);

        $mockWpdb = new \wpdb();
        $mockWpdb->users    = 'wp_users';
        $mockWpdb->usermeta = 'wp_usermeta';
        $mockWpdb->options  = 'wp_options';
        $mockWpdb->sitemeta = 'wp_sitemeta';
        $mockWpdb->blogs    = 'wp_blogs';
        $GLOBALS['wpdb']    = $mockWpdb;

        try {
            $_SERVER['SERVER_SOFTWARE'] = 'nginx/1.30.8';
            $GLOBALS['wp_mock_options']['webcareproscan_settings'] = [
                'waf_enabled'               => true,
                'delete_data_on_uninstall'  => true,
                'uninstall_drop_tables'     => true,
                'uninstall_delete_options'  => true,
                'uninstall_delete_crons'    => true,
                'uninstall_delete_uploads'  => true,
            ];

            MicroWafCompiler::compile();
            $this->assertFileExists($compiledFile);

            // Simulate .user.ini preload + read-only 0444 locked .htaccess containing both Micro-WAF and Server Security blocks
            file_put_contents($userIniPath, "\n### BEGIN WEBCARE_MICRO_WAF\nauto_prepend_file = \"{$compiledFile}\"\n### END WEBCARE_MICRO_WAF\n");
            file_put_contents($htaccessPath, "# BEGIN WordPress\n# END WordPress\n\n### BEGIN WEBCARE_MICRO_WAF\n<IfModule mod_php8.c>\n    php_value auto_prepend_file \"{$compiledFile}\"\n</IfModule>\n### END WEBCARE_MICRO_WAF\n\n# BEGIN WEBCARE_SECURITY_SERVER_RULES\n<Files wp-config.php>\n    Require all denied\n</Files>\n# END WEBCARE_SECURITY_SERVER_RULES\n");
            @chmod($htaccessPath, 0444);

            // Seed auxiliary upload directories and WAF vault logs that uninstaller must purge
            foreach (['webcare-pro-security', 'webcare-vault', 'webcare-pro-quarantine', 'webcare-quarantine'] as $sub) {
                wp_mkdir_p($uploadsBase . '/' . $sub);
                file_put_contents($uploadsBase . '/' . $sub . '/sample.dat', 'test');
            }
            wp_mkdir_p($wafDir . '/vault/logs');
            file_put_contents($wafDir . '/vault/logs/2026-11-29-waf-logs.json', '{}');

            if (!defined('WP_UNINSTALL_PLUGIN')) {
                define('WP_UNINSTALL_PLUGIN', 'webcare-pro-security/webcare-pro-security.php');
            }
            require dirname(__DIR__, 2) . '/uninstall.php';

            // 1. Both .user.ini and locked 0444 .htaccess must be cleanly stripped
            $this->assertFileDoesNotExist($userIniPath);
            $htaccessAfter = (string) file_get_contents($htaccessPath);
            $this->assertStringContainsString('# BEGIN WordPress', $htaccessAfter);
            $this->assertStringNotContainsString('WEBCARE_MICRO_WAF', $htaccessAfter);
            $this->assertStringNotContainsString('WEBCARE_SECURITY_SERVER_RULES', $htaccessAfter);

            // 2. All uploads plugin directories must be completely purged
            foreach (['webcare-pro-security', 'webcare-vault', 'webcare-pro-quarantine', 'webcare-quarantine'] as $sub) {
                $this->assertDirectoryDoesNotExist($uploadsBase . '/' . $sub);
            }
            $this->assertDirectoryDoesNotExist($wafDir . '/vault');

            // 3. micro-waf-compiled.php must remain ONLY as harmless pass-through stub so cached .user.ini TTL or Nginx fastcgi_param never 500s
            $this->assertFileExists($compiledFile);
            $this->assertTrue(MicroWafCompiler::is_noop_stub($compiledFile));
            $this->assertFalse(MicroWafCompiler::get_status()['is_compiled']);
            $stubInclude = (static function (string $file) {
                return require $file;
            })($compiledFile);
            $this->assertNotFalse($stubInclude);

            // 4. Subsequent re-compile restores full compiled firewall (clearing stub marker)
            $GLOBALS['wp_mock_options']['webcareproscan_settings']['waf_enabled'] = true;
            $recompiled = MicroWafCompiler::compile();
            $this->assertTrue($recompiled['success'] ?? false);
            $this->assertFalse(MicroWafCompiler::is_noop_stub($compiledFile));
            $this->assertTrue(MicroWafCompiler::get_status()['is_compiled']);
        } finally {
            $GLOBALS['wpdb'] = $origWpdb;
            if (file_exists($userIniPath)) {
                @chmod($userIniPath, 0644);
                @unlink($userIniPath);
            }
            if (file_exists($htaccessPath)) {
                @chmod($htaccessPath, 0644);
                @unlink($htaccessPath);
            }
            if ($origServerSoftware === null) {
                unset($_SERVER['SERVER_SOFTWARE']);
            } else {
                $_SERVER['SERVER_SOFTWARE'] = $origServerSoftware;
            }
        }
    }

    public function testSelfDeactivationDoesNotRecompileStubAndPreservesTtlGraceThroughDelayedUninstall(): void {
        $origActions  = $GLOBALS['wp_mock_actions'] ?? [];
        $origWpdb     = $GLOBALS['wpdb'] ?? null;
        $userIniPath  = ABSPATH . '.user.ini';
        $compiledFile = MicroWafCompiler::get_compiled_file_path();
        $wafDir       = dirname($compiledFile);
        $manifestPath = \WebCareProScanner\Core\CompiledStackManifest::get_manifest_path();

        $mockWpdb = new \wpdb();
        $mockWpdb->users    = 'wp_users';
        $mockWpdb->usermeta = 'wp_usermeta';
        $mockWpdb->options  = 'wp_options';
        $mockWpdb->sitemeta = 'wp_sitemeta';
        $mockWpdb->blogs    = 'wp_blogs';
        $GLOBALS['wpdb']    = $mockWpdb;

        try {
            $GLOBALS['wp_mock_options']['webcareproscan_settings'] = [
                'waf_enabled'              => true,
                'waf_mode'                 => 'monitor',
                'delete_data_on_uninstall' => true,
            ];

            // 1. Arm Preload Micro-WAF with .user.ini and compiled stack manifest
            MicroWafCompiler::compile();
            \WebCareProScanner\Core\CompiledStackManifest::compile();
            file_put_contents($userIniPath, "### BEGIN WEBCARE_MICRO_WAF\nauto_prepend_file = \"{$compiledFile}\"\n### END WEBCARE_MICRO_WAF\n");
            $this->assertFileExists($manifestPath);
            $this->assertFalse(MicroWafCompiler::is_noop_stub($compiledFile));

            // 2. Simulate plugin deactivation: uninstall_preload neutralizes file + stamps TTL grace
            $deactivateResult = MicroWafCompiler::uninstall_preload();
            $this->assertTrue($deactivateResult['has_prepend_grace'] ?? false);
            $this->assertFileDoesNotExist($userIniPath);
            $this->assertTrue(MicroWafCompiler::is_noop_stub($compiledFile));
            $this->assertTrue(MicroWafCompiler::has_active_prepend_grace($compiledFile));

            // 3. Fire deactivated_plugin & deleted_plugin for self-plugin AND save settings: stub must stay untouched
            $GLOBALS['wp_mock_actions'] = [];
            \WebCareProScanner\Firewall\CAF\AdaptiveFirewallAdvisor::register_lifecycle_hooks();
            \WebCareProScanner\Core\CompiledStackManifest::register_lifecycle_hooks();
            \WebCareProScanner\Firewall\HtaccessShield::init();

            @unlink($manifestPath);
            do_action('deactivated_plugin', 'webcare-pro-security/webcare-pro-security.php', false);
            $this->assertTrue(MicroWafCompiler::is_noop_stub($compiledFile), 'Self-deactivation hook must not overwrite neutralized NOOP stub.');
            $this->assertFileDoesNotExist($manifestPath, 'Self-deactivation must not recompile site-manifest.php.');

            // Even if settings change after neutralization without re-arming, NOOP stub stays intact
            \WebCareProScanner\System\SettingsManager::save_settings(['waf_mode' => 'block']);
            $this->assertTrue(MicroWafCompiler::is_noop_stub($compiledFile), 'Settings save must not resurrect neutralized NOOP stub.');

            // 4. Subsequent delayed uninstall.php (when .user.ini was already removed at deactivate) still retains NOOP stub during grace TTL
            if (!defined('WP_UNINSTALL_PLUGIN')) {
                define('WP_UNINSTALL_PLUGIN', 'webcare-pro-security/webcare-pro-security.php');
            }
            require dirname(__DIR__, 2) . '/uninstall.php';
            $this->assertFileExists($compiledFile, 'Delayed uninstall within user_ini.cache_ttl must preserve NOOP stub.');
            $this->assertTrue(MicroWafCompiler::is_noop_stub($compiledFile));

            // Fire post-uninstall WordPress deleted_plugin hook for self-plugin: must NOT recreate site-manifest.php or webcare-waf files
            do_action('deleted_plugin', 'webcare-pro-security/webcare-pro-security.php', true);
            $this->assertFileDoesNotExist($manifestPath, 'Self-deletion hook must not recreate site-manifest.php after uninstall purge.');

            // 5. Conversely, when grace has expired and server runtime is NOT prepending, uninstall removes entire webcare-waf directory
            file_put_contents($compiledFile, "<?php\n// WEBCARE_MICRO_WAF_NOOP_STUB\n// WEBCARE_PREPEND_GRACE_UNTIL:1\nreturn;\n");
            $GLOBALS['wp_mock_options']['webcareproscan_settings'] = ['delete_data_on_uninstall' => true];
            require dirname(__DIR__, 2) . '/uninstall.php';
            $this->assertDirectoryDoesNotExist($wafDir, 'Expired grace with no active auto_prepend_file must purge webcare-waf cleanly.');
        } finally {
            $GLOBALS['wp_mock_actions'] = $origActions;
            $GLOBALS['wpdb']            = $origWpdb;
            if (file_exists($userIniPath)) {
                @unlink($userIniPath);
            }
        }
    }

    public function testCompiledArtifactsAreHardenedAndStatusNeverExposesSecrets(): void {
        $GLOBALS['wp_mock_options']['webcareproscan_settings'] = [
            'waf_enabled' => true,
            'waf_mode'    => 'enabled',
        ];
        $res = MicroWafCompiler::compile();
        $this->assertTrue($res['success'] ?? false);

        $compiledFile = MicroWafCompiler::get_compiled_file_path();
        $cafFile      = MicroWafCompiler::get_caf_compiled_file_path();
        $sigFile      = MicroWafCompiler::get_caf_compiled_sig_path();

        $compiledBody = (string) file_get_contents($compiledFile);
        $this->assertStringContainsString('SCRIPT_FILENAME', $compiledBody, 'Compiled preload script must self-guard against direct HTTP execution.');

        if (DIRECTORY_SEPARATOR !== '\\') {
            $this->assertSame(0600, fileperms($compiledFile) & 0777);
            $this->assertSame(0600, fileperms($cafFile) & 0777);
            $this->assertSame(0600, fileperms($sigFile) & 0777);
        }

        $status = MicroWafCompiler::get_status();
        $this->assertArrayNotHasKey('bypass_token', $status, 'GET status must never expose raw bypass secret.');
        $this->assertArrayNotHasKey('signed_bypass_token', $status, 'GET status must never auto-mint signed bypass token.');
        $this->assertTrue($status['bypass_configured'] ?? false);
        $this->assertArrayHasKey('above_docroot_wp_config_snippet', $status);
        $this->assertStringContainsString('WEBCARE_WAF_STORAGE_DIR', (string) ($status['above_docroot_wp_config_snippet'] ?? ''));

        // Explicit admin-triggered ephemeral bypass URL minting + rotation invalidation
        $minted = MicroWafCompiler::generate_ephemeral_bypass_url('198.51.100.77', 900);
        $this->assertTrue($minted['success'] ?? false);
        $token = (string) ($minted['signed_token'] ?? '');
        $this->assertNotEmpty($token);
        $this->assertStringContainsString('webcare_waf_bypass=' . $token, (string) ($minted['bypass_url'] ?? ''));
        $this->assertTrue(\WebCareProScanner\Firewall\FirewallEngine::verify_waf_bypass_token($token, '198.51.100.77'));
        $this->assertFalse(\WebCareProScanner\Firewall\FirewallEngine::verify_waf_bypass_token($token, '203.0.113.9'));

        // Rotate secrets: previous bypass token and preload auth cookie key must immediately become invalid
        $oldKey = MicroWafCompiler::get_preload_auth_key();
        $rotated = MicroWafCompiler::rotate_bypass_secrets();
        $this->assertTrue($rotated['success'] ?? false);
        $this->assertFalse(\WebCareProScanner\Firewall\FirewallEngine::verify_waf_bypass_token($token, '198.51.100.77'));
        $this->assertNotSame($oldKey, MicroWafCompiler::get_preload_auth_key());

        $fresh = MicroWafCompiler::generate_ephemeral_bypass_url('198.51.100.77', 900);
        $this->assertTrue(\WebCareProScanner\Firewall\FirewallEngine::verify_waf_bypass_token((string) $fresh['signed_token'], '198.51.100.77'));
        $this->assertTrue(method_exists(MicroWafCompiler::class, 'resolve_runtime_file_owner'));
    }

    public function testSystemDoctorDetectsExposedMicroWafHttp200AndRotatesCleanly(): void {
        $origCan = $GLOBALS['wp_mock_current_user_can'] ?? null;
        $GLOBALS['wp_mock_current_user_can'] = true;

        MicroWafCompiler::compile();
        $docrootLegacyDir  = wp_normalize_path((defined('WP_CONTENT_DIR') ? WP_CONTENT_DIR : ABSPATH . 'wp-content') . '/webcare-waf');
        $docrootLegacyFile = $docrootLegacyDir . '/micro-waf-compiled.php';
        wp_mkdir_p($docrootLegacyDir);
        file_put_contents($docrootLegacyFile, "<?php\n// Exposed docroot artifact\ndefine('WEBCAREPRO_PRELOAD_WAF_ACTIVE', true);\n");
        $beforeRotate = (string) get_option('webcareproscan_micro_waf_bypass_token', '');

        $mockCode = 200;
        $origHttpCb = $GLOBALS['wp_mock_http_callback'] ?? null;
        $GLOBALS['wp_mock_http_callback'] = static function (string $url, array $args) use (&$mockCode): array {
            if (str_contains($url, 'micro-waf-compiled.php')) {
                return [
                    'headers'  => [],
                    'body'     => '<?php // exposed',
                    'response' => ['code' => $mockCode, 'message' => $mockCode === 200 ? 'OK' : 'Forbidden'],
                    'cookies'  => [],
                    'filename' => null,
                ];
            }
            return [
                'headers'  => [],
                'body'     => '',
                'response' => ['code' => 404, 'message' => 'Not Found'],
                'cookies'  => [],
                'filename' => null,
            ];
        };

        try {
            $exposed = \WebCareProScanner\System\SystemDoctor::run_single_check('micro_waf_exposure');
            $this->assertSame('fail', $exposed['check']['status'] ?? null);
            $this->assertSame('critical', $exposed['check']['severity'] ?? null);
            $this->assertSame('rotate_micro_waf_secrets', $exposed['check']['fix_action'] ?? null);

            $fix = \WebCareProScanner\System\SystemDoctor::apply_fix('rotate_micro_waf_secrets');
            $this->assertTrue($fix['success'] ?? false);
            $this->assertNotSame($beforeRotate, (string) get_option('webcareproscan_micro_waf_bypass_token', ''));

            $mockCode = 403;
            $protected = \WebCareProScanner\System\SystemDoctor::run_single_check('micro_waf_exposure');
            $this->assertSame('pass', $protected['check']['status'] ?? null);
        } finally {
            @unlink($docrootLegacyFile);
            if ($origHttpCb === null) {
                unset($GLOBALS['wp_mock_http_callback']);
            } else {
                $GLOBALS['wp_mock_http_callback'] = $origHttpCb;
            }
            if ($origCan === null) {
                unset($GLOBALS['wp_mock_current_user_can']);
            } else {
                $GLOBALS['wp_mock_current_user_can'] = $origCan;
            }
        }
    }
}
