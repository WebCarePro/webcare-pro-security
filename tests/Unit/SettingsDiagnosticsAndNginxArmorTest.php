<?php
declare(strict_types=1);

namespace WebCareProScanner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WebCareProScanner\Api\Controllers\SystemController;
use WebCareProScanner\Firewall\ServerSecurityEngine;
use WebCareProScanner\System\SettingsManager;
use WebCareProScanner\System\SystemDoctor;

final class SettingsDiagnosticsAndNginxArmorTest extends TestCase {

    private mixed $orig_wpdb = null;
    private mixed $orig_server_software = null;

    protected function setUp(): void {
        parent::setUp();
        global $wpdb;
        $this->orig_wpdb = $wpdb ?? null;
        $this->orig_server_software = $_SERVER['SERVER_SOFTWARE'] ?? null;

        delete_option(SettingsManager::OPTION_KEY);
        delete_option(SettingsManager::OPTION_SNAPSHOTS_KEY);
        delete_option(SettingsManager::OPTION_MUTATION_LOCK);
        delete_option(SettingsManager::OPTION_REVISION_KEY);
        delete_option(ServerSecurityEngine::OPTION_KEY);
        SettingsManager::reset_storage_engine_cache();

        $mockDb = new \wpdb();
        $mockDb->options = 'wp_options';
        $mockDb->mock_options_engine = 'InnoDB';
        $GLOBALS['wpdb'] = $mockDb;
    }

    protected function tearDown(): void {
        if ($this->orig_server_software === null) {
            unset($_SERVER['SERVER_SOFTWARE']);
        } else {
            $_SERVER['SERVER_SOFTWARE'] = $this->orig_server_software;
        }
        $GLOBALS['wpdb'] = $this->orig_wpdb;
        delete_option(SettingsManager::OPTION_KEY);
        delete_option(SettingsManager::OPTION_SNAPSHOTS_KEY);
        delete_option(SettingsManager::OPTION_MUTATION_LOCK);
        delete_option(SettingsManager::OPTION_REVISION_KEY);
        delete_option(ServerSecurityEngine::OPTION_KEY);
        SettingsManager::reset_storage_engine_cache();

        // Clean generated config files in mock uploads if present
        $info = ServerSecurityEngine::get_file_info();
        foreach ([$info['nginx_path'] ?? '', $info['nginx_http_path'] ?? ''] as $f) {
            if ($f !== '' && file_exists($f)) {
                @unlink($f);
            }
        }
        if (file_exists(ABSPATH . '.htaccess')) {
            @unlink(ABSPATH . '.htaccess');
        }
        parent::tearDown();
    }

    public function testSaveSettingsRecordsStructuredDiagnosticAndRestErrorOnNonInnodbTable(): void {
        global $wpdb;
        $wpdb->mock_options_engine = 'MyISAM';
        SettingsManager::reset_storage_engine_cache();

        $saved = SettingsManager::save_settings(['cloudflare_enabled' => true]);
        $this->assertFalse($saved);

        $err = SettingsManager::get_last_save_error();
        $this->assertIsArray($err);
        $this->assertSame('non_innodb_options_table', $err['code']);
        $this->assertStringContainsString('MyISAM', $err['message']);
        $this->assertStringContainsString('InnoDB', $err['message']);
        $this->assertSame('MyISAM', $err['context']['engine'] ?? null);

        // Verify SystemController::save_settings() returns the real diagnostic error instead of blaming webhooks
        $req = new \WP_REST_Request('POST', '/webcare-pro-security/v1/settings');
        $req->set_body(json_encode(['cloudflare_enabled' => true], JSON_THROW_ON_ERROR));
        $restRes = SystemController::save_settings($req);

        $this->assertInstanceOf(\WP_Error::class, $restRes);
        $this->assertSame('non_innodb_options_table', $restRes->get_error_code());
        $this->assertStringContainsString('MyISAM', $restRes->get_error_message());
        $this->assertStringNotContainsString('encrypt webhook secret', $restRes->get_error_message());
    }

    public function testAcquireMutationLockReclaimsMalformedAndZeroExpiryLockRows(): void {
        foreach (['corrupt_without_pipe', 'stale_owner|0'] as $malformed) {
            update_option(SettingsManager::OPTION_MUTATION_LOCK, $malformed, false);
            $token = SettingsManager::acquire_mutation_lock();
            $this->assertIsString($token, "Expected malformed lock '{$malformed}' to be reclaimed cleanly.");
            $this->assertNotSame('', $token);
            SettingsManager::release_mutation_lock($token);
        }
    }

    public function testSaveSettingsPersistsTrustedProxiesAndExcludedExtensionsAndFiltersPaths(): void {
        $saved = SettingsManager::save_settings([
            'trusted_proxy_ips'        => "10.0.0.1\n192.168.1.0/24",
            'excluded_paths'           => "visual-sizer\nwp-content/cache/",
            'scan_excluded_extensions' => 'mp4, mov, zip',
        ]);

        $this->assertIsArray($saved);
        $this->assertSame("10.0.0.1\n192.168.1.0/24", $saved['trusted_proxy_ips']);
        $this->assertSame("visual-sizer\nwp-content/cache/", $saved['excluded_paths']);
        $this->assertSame('mp4, mov, zip', $saved['scan_excluded_extensions']);

        $this->assertTrue(SettingsManager::is_path_excluded('/var/www/html/wp-content/plugins/visual-sizer/plugin.php'));
        $this->assertFalse(SettingsManager::is_path_excluded('/var/www/html/wp-content/plugins/my-visual-sizer-pro/plugin.php'));
        $this->assertTrue(SettingsManager::is_path_excluded('/var/www/html/wp-content/uploads/demo-video.MP4'));
        $this->assertFalse(SettingsManager::is_path_excluded('/var/www/html/wp-content/plugins/woocommerce/woocommerce.php'));
    }

    public function testSystemDoctorFlagsNonInnodbOptionsEngine(): void {
        global $wpdb;
        $wpdb->mock_options_engine = 'MyISAM';
        SettingsManager::reset_storage_engine_cache();

        $report = SystemDoctor::run_diagnostics();
        $checksById = [];
        foreach (($report['checks'] ?? []) as $check) {
            if (!empty($check['id'])) {
                $checksById[$check['id']] = $check;
            }
        }

        $this->assertArrayHasKey('db_options_engine', $checksById);
        $this->assertSame('fail', $checksById['db_options_engine']['status']);
        $this->assertSame('MyISAM', $checksById['db_options_engine']['current']);
    }

    public function testNginxConfigSeparatesHttpLimitZonesFromServerBlockAndSecuresUploads(): void {
        $opts = ServerSecurityEngine::get_default_options();
        $opts['rate_limit_login'] = true;
        $opts['rate_limit_global'] = true;
        $opts['block_uploads_php'] = true;
        $opts['protect_webcare_data_dir'] = true;

        $serverConf = ServerSecurityEngine::generate_nginx_config($opts);
        $httpConf = ServerSecurityEngine::generate_nginx_http_config($opts);

        $this->assertStringNotContainsString(
            'limit_req_zone',
            $serverConf,
            'server {} nginx config must NEVER emit limit_req_zone or nginx -t will fail.'
        );
        $this->assertStringContainsString('location ^~ /wp-content/uploads/', $serverConf);
        $this->assertStringContainsString('location ^~ /wp-content/webcare-waf/', $serverConf);

        $this->assertStringContainsString('limit_req_zone $binary_remote_addr zone=webcare_wp_login', $httpConf);
        $this->assertStringContainsString('limit_req_zone $binary_remote_addr zone=webcare_global', $httpConf);
    }

    public function testSaveConfigFileWritesSplitNginxConfigsAndBlocksHtaccessDeployOnNginx(): void {
        $_SERVER['SERVER_SOFTWARE'] = 'nginx/1.26.2';

        $saveRes = ServerSecurityEngine::save_config_file('nginx', [
            'rate_limit_login'  => true,
            'block_uploads_php' => true,
        ]);
        $this->assertTrue($saveRes['success']);
        $this->assertFileExists($saveRes['file_path']);
        $this->assertFileExists($saveRes['nginx_http_path']);
        $this->assertStringContainsString('include ', $saveRes['nginx_http_include_code']);

        // Ensure deploy_to_htaccess refuses to misreport root .htaccess success on Nginx
        if (file_exists(ABSPATH . '.htaccess')) {
            @unlink(ABSPATH . '.htaccess');
        }
        $htaccessRes = ServerSecurityEngine::deploy_to_htaccess([]);
        $this->assertFalse($htaccessRes['success']);
        $this->assertTrue($htaccessRes['is_nginx'] ?? false);
        $this->assertSame('nginx_no_htaccess', $htaccessRes['code'] ?? '');
        $this->assertFileDoesNotExist(ABSPATH . '.htaccess');
    }
}
