<?php

declare(strict_types=1);

namespace WebCareProScanner\Tests\Unit;

use PHPUnit\Framework\TestCase;

final class SingleSiteMultisiteGateTest extends TestCase
{
    public function test_plugin_header_does_not_declare_network_true(): void
    {
        $header = (string) file_get_contents(dirname(__DIR__, 2) . '/webcare-pro-security.php', false, null, 0, 1024);
        $this->assertDoesNotMatchRegularExpression('/^\s*\*\s*Network:\s*true\b/mi', $header);
    }

    public function test_multisite_bootstrap_fails_closed_registers_notices_and_blocks_activation(): void
    {
        $pluginFile = str_replace('\\', '/', dirname(__DIR__, 2) . '/webcare-pro-security.php');
        $script = <<<'PHP'
<?php
define('ABSPATH', __DIR__ . '/');
$GLOBALS['wp_version'] = '7.0';
$GLOBALS['__test_actions'] = [];
$GLOBALS['__test_caps'] = [];
$GLOBALS['__test_deactivated'] = null;
$GLOBALS['__test_died'] = null;

function is_multisite(): bool { return true; }
function did_action(string $hook): int { return 1; }
function esc_html__(string $text, string $domain = 'default'): string { return $text; }
function esc_html(string $text): string { return $text; }
function __(string $text, string $domain = 'default'): string { return $text; }
function plugin_basename(string $file): string { return 'webcare-pro-security/webcare-pro-security.php'; }
function register_deactivation_hook(string $file, callable $cb): void {}
function register_activation_hook(string $file, callable $cb): void {
    $GLOBALS['__test_actions']['activate'][] = $cb;
}
function add_action(string $hook, callable $cb, int $priority = 10, int $accepted_args = 1): void {
    $GLOBALS['__test_actions'][$hook][] = $cb;
}
function current_user_can(string $cap): bool {
    return !empty($GLOBALS['__test_caps'][$cap]);
}
function deactivate_plugins(string $plugin, bool $silent = false, $network_wide = null): void {
    $GLOBALS['__test_deactivated'] = [$plugin, $silent, $network_wide];
}
function wp_die(string $msg = '', string $title = '', array $args = []): void {
    $GLOBALS['__test_died'] = $msg;
}

require __PLUGIN_FILE__;

ob_start();
foreach ($GLOBALS['__test_actions']['admin_notices'] ?? [] as $cb) {
    $cb();
}
$unprivNotice = ob_get_clean();

$GLOBALS['__test_caps']['manage_network_plugins'] = true;
ob_start();
foreach ($GLOBALS['__test_actions']['network_admin_notices'] ?? [] as $cb) {
    $cb();
}
$netAdminNotice = ob_get_clean();

foreach ($GLOBALS['__test_actions']['activate'] ?? [] as $cb) {
    $cb(true);
}

echo json_encode([
    'defined_version' => defined('WEBCAREPROSCAN_VERSION'),
    'admin_notice_count' => count($GLOBALS['__test_actions']['admin_notices'] ?? []),
    'network_notice_count' => count($GLOBALS['__test_actions']['network_admin_notices'] ?? []),
    'unpriv_notice' => $unprivNotice,
    'net_admin_notice' => $netAdminNotice,
    'deactivated' => $GLOBALS['__test_deactivated'],
    'died' => $GLOBALS['__test_died'],
]);
PHP;
        $script = str_replace('__PLUGIN_FILE__', var_export($pluginFile, true), $script);
        $tmpScript = sys_get_temp_dir() . '/wcp-ms-test-' . bin2hex(random_bytes(4)) . '.php';
        file_put_contents($tmpScript, $script);

        try {
            $output = shell_exec('php ' . escapeshellarg($tmpScript));
            $this->assertIsString($output);
            $result = json_decode($output, true);
            $this->assertIsArray($result);

            $this->assertFalse($result['defined_version']);
            $this->assertSame(1, $result['admin_notice_count']);
            $this->assertSame(1, $result['network_notice_count']);
            $this->assertSame('', $result['unpriv_notice']);
            $this->assertStringContainsString('notice-error', $result['net_admin_notice']);
            $this->assertStringContainsString('single-site only', $result['net_admin_notice']);
            $this->assertSame(['webcare-pro-security/webcare-pro-security.php', true, true], $result['deactivated']);
            $this->assertStringContainsString('does not support WordPress Multisite', (string) $result['died']);
        } finally {
            @unlink($tmpScript);
        }
    }

    public function test_deactivation_cleans_htaccess_and_user_ini_after_multisite_conversion_without_autoloader(): void
    {
        $pluginFile = str_replace('\\', '/', dirname(__DIR__, 2) . '/webcare-pro-security.php');
        $tmpRoot = sys_get_temp_dir() . '/wcp-deact-' . bin2hex(random_bytes(4));
        $wafDir = $tmpRoot . '/wp-content/webcare-waf';
        mkdir($wafDir, 0777, true);

        $htaccessPath = $tmpRoot . '/.htaccess';
        $userIniPath = $tmpRoot . '/.user.ini';
        $preloadPath = $wafDir . '/micro-waf-compiled.php';
        $chainedPath = $tmpRoot . '/wordfence-waf.php';

        file_put_contents($preloadPath, "<?php\n// active micro-waf\n");
        file_put_contents($chainedPath, "<?php\n// external waf\n");
        file_put_contents(
            $htaccessPath,
            "# BEGIN WordPress\nRewriteEngine On\n# END WordPress\n\n"
            . "# BEGIN WEBCARE_SECURITY_SERVER_RULES\n<IfModule mod_headers.c>\nHeader set X-Test 1\n</IfModule>\n# END WEBCARE_SECURITY_SERVER_RULES\n"
        );
        file_put_contents(
            $userIniPath,
            "memory_limit = 256M\n"
            . "### BEGIN WEBCARE_MICRO_WAF\nauto_prepend_file = '{$preloadPath}'\n### END WEBCARE_MICRO_WAF\n"
        );

        $script = <<<'PHP'
<?php
define('ABSPATH', __ROOT_DIR__ . '/');
define('WP_CONTENT_DIR', __ROOT_DIR__ . '/wp-content');
define('WEBCARE_WAF_STORAGE_DIR', __ROOT_DIR__ . '/wp-content/webcare-waf');
$GLOBALS['wp_version'] = '7.0';
$GLOBALS['__test_deact_cb'] = null;
$GLOBALS['__test_chained_file'] = __CHAINED_FILE__;

function is_multisite(): bool { return true; }
function did_action(string $hook): int { return 1; }
function esc_html__(string $text, string $domain = 'default'): string { return $text; }
function esc_html(string $text): string { return $text; }
function __(string $text, string $domain = 'default'): string { return $text; }
function plugin_basename(string $file): string { return 'webcare-pro-security/webcare-pro-security.php'; }
function trailingslashit(string $value): string { return rtrim($value, '/\\') . '/'; }
function wp_normalize_path(string $path): string { return str_replace('\\', '/', $path); }
function wp_is_writable(string $path): bool { return is_writable($path); }
function get_option(string $opt, $default = false) {
    if ($opt === 'webcareproscan_micro_waf_chained_file') {
        return $GLOBALS['__test_chained_file'];
    }
    return $default;
}
function update_option(string $opt, $val, $autoload = null): bool { return true; }
function delete_option(string $opt): bool { return true; }
function wp_next_scheduled(string $hook) { return false; }
function wp_clear_scheduled_hook(string $hook): void {}
function wp_get_current_user() { return (object) ['user_login' => 'admin', 'user_email' => 'admin@example.com']; }
function sanitize_text_field(string $str): string { return trim($str); }
function wp_unslash($val) { return $val; }
function current_user_can(string $cap): bool { return true; }
function add_action(string $hook, callable $cb, int $priority = 10, int $accepted_args = 1): void {}
function register_activation_hook(string $file, callable $cb): void {}
function register_deactivation_hook(string $file, callable $cb): void {
    $GLOBALS['__test_deact_cb'] = $cb;
}

require __PLUGIN_FILE__;

if (is_callable($GLOBALS['__test_deact_cb'])) {
    ($GLOBALS['__test_deact_cb'])();
}
PHP;
        $script = str_replace(
            ['__PLUGIN_FILE__', '__ROOT_DIR__', '__CHAINED_FILE__'],
            [
                var_export($pluginFile, true),
                var_export(str_replace('\\', '/', $tmpRoot), true),
                var_export(str_replace('\\', '/', $chainedPath), true),
            ],
            $script
        );
        $tmpScript = $tmpRoot . '/run.php';
        file_put_contents($tmpScript, $script);

        try {
            shell_exec('php ' . escapeshellarg($tmpScript));
            $htAfter = (string) file_get_contents($htaccessPath);
            $iniAfter = (string) file_get_contents($userIniPath);
            $preloadAfter = (string) file_get_contents($preloadPath);

            $this->assertStringContainsString('# BEGIN WordPress', $htAfter);
            $this->assertStringNotContainsString('WEBCARE_SECURITY_SERVER_RULES', $htAfter);
            $this->assertStringContainsString('memory_limit = 256M', $iniAfter);
            $this->assertStringNotContainsString('WEBCARE_MICRO_WAF', $iniAfter);
            $this->assertStringNotContainsString('micro-waf-compiled.php', $iniAfter);
            $this->assertStringContainsString("auto_prepend_file = '" . str_replace('\\', '/', $chainedPath) . "'", $iniAfter);
            $this->assertStringContainsString('WebCare Pro Micro-WAF', $preloadAfter);
            $this->assertStringNotContainsString('active micro-waf', $preloadAfter);
        } finally {
            @unlink($tmpScript);
            @unlink($htaccessPath);
            @unlink($userIniPath);
            @unlink($preloadPath);
            @unlink($chainedPath);
            @rmdir($wafDir);
            @rmdir($tmpRoot . '/wp-content');
            @rmdir($tmpRoot);
        }
    }
}
