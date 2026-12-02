<?php
declare(strict_types=1);

namespace WebCareProScanner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WebCareProScanner\Backup\DatabaseBackup;
use WebCareProScanner\Database\DatabaseRemediationManager;
use WebCareProScanner\Firewall\Core\WafVaultManager;
use WebCareProScanner\Firewall\MicroWafCompiler;
use WebCareProScanner\Firewall\ServerSecurityEngine;
use WebCareProScanner\WordPress\UserRemediationManager;

final class NginxApacheStorageHardeningTest extends TestCase {

    private array $origServer = [];
    private mixed $origWpdb = null;
    private mixed $origHttpCb = null;

    protected function setUp(): void {
        parent::setUp();
        $this->origServer = $_SERVER;
        $this->origWpdb   = $GLOBALS['wpdb'] ?? null;
        $this->origHttpCb = $GLOBALS['wp_mock_http_callback'] ?? null;

        $mockDb = new \wpdb();
        $mockDb->prefix = 'wp_';
        $mockDb->options = 'wp_options';
        $GLOBALS['wpdb'] = $mockDb;
    }

    protected function tearDown(): void {
        $_SERVER = $this->origServer;
        $GLOBALS['wpdb'] = $this->origWpdb;
        $GLOBALS['wp_mock_http_callback'] = $this->origHttpCb;
        parent::tearDown();
    }

    public function testStorageResolvesOutsideUploadsAndOutsideDocrootWhenParentWritable(): void {
        $sseDir = wp_normalize_path(ServerSecurityEngine::get_storage_dir());
        $dbBak  = new DatabaseBackup();
        $dbDir  = wp_normalize_path($dbBak->get_backup_dir());
        $dbRem  = new DatabaseRemediationManager();
        $usrRem = new UserRemediationManager();

        $refDb  = (new \ReflectionProperty($dbRem, 'backup_dir'))->getValue($dbRem);
        $refUsr = (new \ReflectionProperty($usrRem, 'backup_dir'))->getValue($usrRem);

        foreach ([$sseDir, $dbDir, wp_normalize_path($refDb), wp_normalize_path($refUsr)] as $dir) {
            $this->assertStringNotContainsString('/uploads/', $dir, "Storage {$dir} must NEVER reside inside wp-content/uploads/.");
            $this->assertTrue(WafVaultManager::is_path_outside_docroot($dir), "Storage {$dir} should resolve outside ABSPATH when parent dir is writable.");
        }
    }

    public function testDatabaseBackupFailsClosedInsideDocrootOnUnverifiedNginxOrHttp200Probe(): void {
        $_SERVER['DOCUMENT_ROOT'] = dirname(rtrim((string) ABSPATH, '/\\'));
        $_SERVER['SERVER_SOFTWARE'] = 'nginx/1.26.2';

        $dbBak = new DatabaseBackup();
        $dir   = wp_normalize_path($dbBak->get_backup_dir());
        $this->assertFalse(WafVaultManager::is_path_outside_docroot($dir));

        // 1. Unverified Nginx webroot -> must fail closed BEFORE creating any .sql/.sql.gz dump
        $resNginx = $dbBak->start_session([]);
        $this->assertFalse($resNginx['success'] ?? true);
        $this->assertSame('backup_storage_web_exposed', $resNginx['error'] ?? null);

        // 2. Simulated HTTP 200 canary exposure -> must fail closed
        $GLOBALS['wp_mock_http_callback'] = static fn(): array => ['response' => ['code' => 200], 'body' => '-- WebCare Isolation Check'];
        $res200 = $dbBak->start_session([]);
        $this->assertFalse($res200['success'] ?? true);
        $this->assertSame('backup_storage_web_exposed', $res200['error'] ?? null);
        $this->assertSame('http_200_exposed', $res200['reason'] ?? null);

        // 3. Simulated HTTP 403 verification on Nginx webroot allows isolation check cleanly
        $GLOBALS['wp_mock_http_callback'] = static fn(): array => ['response' => ['code' => 403], 'body' => 'Forbidden'];
        $iso403 = WafVaultManager::verify_directory_web_isolation($dir);
        $this->assertTrue($iso403['protected']);
        $this->assertSame(403, $iso403['http_status']);
    }

    public function testNginxSnippetsUsePrefixPriorityAndPrecisionSensitiveRules(): void {
        $snippets = MicroWafCompiler::build_nginx_snippets('/var/webcare-waf/micro-waf-compiled.php');
        $sec = $snippets['nginx_security_snippet'];
        $this->assertStringContainsString('location ^~ /wp-content/webcare-waf/', $sec);
        $this->assertStringContainsString('location ~* /\.(?:user\.ini|htaccess|htpasswd)$', $sec);

        $opts = ServerSecurityEngine::get_default_options();
        $conf = ServerSecurityEngine::generate_nginx_config($opts);
        $this->assertStringContainsString('location ^~ /wp-content/uploads/', $conf);
        $this->assertStringContainsString('location ^~ /wp-content/blogs.dir/', $conf);
        $this->assertStringContainsString('location ^~ /wp-content/cache/', $conf);
        $this->assertStringContainsString('\.sql(?:\.gz)?', $conf);
        $this->assertStringNotContainsString('|\.gz|', $conf, 'Broad global .gz deny rule must not block legitimate media/archive downloads.');
        $this->assertStringContainsString('add_header', $conf);
    }
}
