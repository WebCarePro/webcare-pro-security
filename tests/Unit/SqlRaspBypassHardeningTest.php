<?php
declare(strict_types=1);

namespace WebCareProScanner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine;

final class SqlRaspBypassHardeningTest extends TestCase {

    private array $origServer = [];
    private mixed $origWpdb = null;
    private bool $hasOrigWpdb = false;
    private array $tempFiles = [];

    protected function setUp(): void {
        parent::setUp();
        $this->origServer = $_SERVER;
        $this->hasOrigWpdb = array_key_exists('wpdb', $GLOBALS);
        $this->origWpdb = $GLOBALS['wpdb'] ?? null;
        $GLOBALS['wp_mock_current_user'] = null;
        $GLOBALS['wp_mock_current_user_can'] = false;
        RuntimeSqlRaspEngine::reset_runtime_auth_state();
        $mockWpdb = new \wpdb();
        $mockWpdb->prefix   = 'wp_';
        $mockWpdb->users    = 'wp_users';
        $mockWpdb->usermeta = 'wp_usermeta';
        $mockWpdb->options  = 'wp_options';
        $mockWpdb->posts    = 'wp_posts';
        $GLOBALS['wpdb'] = $mockWpdb;
    }

    protected function tearDown(): void {
        $_SERVER = $this->origServer;
        if ($this->hasOrigWpdb) {
            $GLOBALS['wpdb'] = $this->origWpdb;
        } else {
            unset($GLOBALS['wpdb']);
        }
        $GLOBALS['wp_mock_current_user'] = null;
        $GLOBALS['wp_mock_current_user_can'] = false;
        RuntimeSqlRaspEngine::reset_runtime_auth_state();
        foreach ($this->tempFiles as $file) {
            if (is_file($file)) {
                @unlink($file);
            }
        }
        $this->tempFiles = [];
        parent::tearDown();
    }

    private function createTempFile(string $path): string {
        $dir = dirname($path);
        if (!is_dir($dir)) {
            @mkdir($dir, 0777, true);
        }
        if (!file_exists($path)) {
            file_put_contents($path, "<?php\n");
            $this->tempFiles[] = $path;
        }
        return $path;
    }

    public function test_options_table_insert_replace_and_delete_critical_mutations_are_blocked(): void {
        // 1. INSERT ... ON DUPLICATE KEY UPDATE enabling open registration
        $insertReg = "INSERT INTO `wp_options` (`option_name`, `option_value`, `autoload`) VALUES ('users_can_register', '1', 'yes') ON DUPLICATE KEY UPDATE `option_value` = '1'";
        $this->assertSame('UNAUTH_CRITICAL_OPTION_SQL_MUTATION', RuntimeSqlRaspEngine::detect_sql_anomaly($insertReg));

        // 2. REPLACE INTO setting default_role = administrator
        $replaceRole = "REPLACE INTO `wp_options` (`option_name`, `option_value`) VALUES ('default_role', 'administrator')";
        $this->assertSame('UNAUTH_CRITICAL_OPTION_SQL_MUTATION', RuntimeSqlRaspEngine::detect_sql_anomaly($replaceRole));

        // 3. DELETE targeting active_plugins or mass wp_options wipe
        $deletePlugins = "DELETE FROM `wp_options` WHERE `option_name` = 'active_plugins'";
        $this->assertSame('UNAUTH_CRITICAL_OPTION_SQL_MUTATION', RuntimeSqlRaspEngine::detect_sql_anomaly($deletePlugins));

        $massDelete = 'DELETE FROM wp_options';
        $this->assertSame('UNAUTH_CRITICAL_OPTION_SQL_MUTATION', RuntimeSqlRaspEngine::detect_sql_anomaly($massDelete));

        // 4. INSERT ... SET mutating siteurl / new_admin_email / active theme
        $insertSet = "INSERT INTO wp_options SET option_name = 'new_admin_email', option_value = 'evil@attacker.example'";
        $this->assertSame('UNAUTH_CRITICAL_OPTION_SQL_MUTATION', RuntimeSqlRaspEngine::detect_sql_anomaly($insertSet));

        // 5. Benign transient INSERT ... ON DUPLICATE KEY UPDATE with "home"/"siteurl" inside serialized value MUST pass
        $benignInsert = "INSERT INTO `wp_options` (`option_name`, `option_value`, `autoload`) VALUES ('_transient_wc_nav_cache', 'a:2:{s:4:\"home\";s:19:\"https://example.com\";s:7:\"siteurl\";s:19:\"https://example.com\";}', 'off') ON DUPLICATE KEY UPDATE `option_value` = VALUES(`option_value`)";
        $this->assertNull(RuntimeSqlRaspEngine::detect_sql_anomaly($benignInsert));

        // 6. Legitimate Core expired transient DELETE cleanup MUST pass
        $transientCleanup = "DELETE FROM `wp_options` WHERE `option_name` LIKE '\\_transient\\_%'";
        $this->assertNull(RuntimeSqlRaspEngine::detect_sql_anomaly($transientCleanup));
    }

    public function test_usermeta_privilege_and_auth_mutations_blocked_while_commerce_billing_meta_allowed(): void {
        // 1. Direct UPDATE / INSERT elevating wp_capabilities or wp_user_level MUST block
        $capUpdate = "UPDATE `wp_usermeta` SET `meta_value` = 'a:1:{s:13:\"administrator\";b:1;}' WHERE `user_id` = 42 AND `meta_key` = 'wp_capabilities'";
        $this->assertSame('UNAUTH_USERMETA_PRIVILEGE_MUTATION', RuntimeSqlRaspEngine::detect_sql_anomaly($capUpdate));

        $capInsert = "INSERT INTO `wp_usermeta` (`user_id`, `meta_key`, `meta_value`) VALUES (42, 'wp_capabilities', 'a:1:{s:13:\"administrator\";b:1;}')";
        $this->assertSame('UNAUTH_USERMETA_PRIVILEGE_MUTATION', RuntimeSqlRaspEngine::detect_sql_anomaly($capInsert));

        $levelInsert = "INSERT INTO `wp_usermeta` (`user_id`, `meta_key`, `meta_value`) VALUES (42, 'wp_user_level', '10')";
        $this->assertSame('UNAUTH_USERMETA_PRIVILEGE_MUTATION', RuntimeSqlRaspEngine::detect_sql_anomaly($levelInsert));

        // 2. Unauthenticated direct writes to session_tokens / application_passwords MUST block
        $sessionInsert = "INSERT INTO `wp_usermeta` (`user_id`, `meta_key`, `meta_value`) VALUES (42, 'session_tokens', 'a:1:{s:8:\"forged\";a:0:{}}')";
        $this->assertSame('UNAUTH_USERMETA_PRIVILEGE_MUTATION', RuntimeSqlRaspEngine::detect_sql_anomaly($sessionInsert));

        // 3. Direct umeta_id update without Core wp-includes/meta.php stack frame MUST block
        $umetaBypass = "UPDATE `wp_usermeta` SET `meta_value` = 'a:1:{s:13:\"administrator\";b:1;}' WHERE `umeta_id` = 1";
        $this->assertSame('UNAUTH_USERMETA_PRIVILEGE_MUTATION', RuntimeSqlRaspEngine::detect_sql_anomaly($umetaBypass));

        // 4. Legitimate WooCommerce customer billing/shipping/activity metadata MUST pass
        $wcBillingInsert = "INSERT INTO `wp_usermeta` (`user_id`, `meta_key`, `meta_value`) VALUES (42, 'billing_first_name', 'Alice')";
        $this->assertNull(RuntimeSqlRaspEngine::detect_sql_anomaly($wcBillingInsert));

        $wcActivityUpdate = "UPDATE `wp_usermeta` SET `meta_value` = '1796165000' WHERE `user_id` = 42 AND `meta_key` = 'wc_last_active'";
        $this->assertNull(RuntimeSqlRaspEngine::detect_sql_anomaly($wcActivityUpdate));
    }

    public function test_usermeta_core_metadata_id_update_provenance_for_shopper_and_blocking_rogue_caps(): void {
        $abRoot = rtrim(str_replace('\\', '/', (string) ABSPATH), '/');
        $metaPhp = $this->createTempFile($abRoot . '/wp-includes/meta.php');

        $uid = 5150;
        $user = new \WP_User($uid, 'newshopper');
        $user->user_registered = gmdate('Y-m-d H:i:s');
        $user->roles = ['customer'];
        $GLOBALS['wp_mock_users'][$uid] = $user;

        try {
            // 1. Core update_metadata('user', 5150, 'billing_city', 'Austin') updating via umeta_id -> ALLOWED
            $umetaSql = "UPDATE `wp_usermeta` SET `meta_value` = 'Austin' WHERE `umeta_id` = 777";
            $billingFrames = [
                [
                    'file'     => $metaPhp,
                    'function' => 'update_metadata',
                    'args'     => ['user', $uid, 'billing_city', 'Austin'],
                ],
            ];
            $this->assertTrue(RuntimeSqlRaspEngine::is_legitimate_usermeta_table_mutation($umetaSql, 'UPDATE', [], $billingFrames));

            // 2. Core update_metadata setting freshly registered customer's non-privileged 'customer' capability -> ALLOWED
            $customerCapSql = "UPDATE `wp_usermeta` SET `meta_value` = 'a:1:{s:8:\"customer\";b:1;}' WHERE `umeta_id` = 778";
            $custCapFrames = [
                [
                    'file'     => $metaPhp,
                    'function' => 'update_metadata',
                    'args'     => ['user', $uid, 'wp_capabilities', ['customer' => true]],
                ],
            ];
            $this->assertTrue(RuntimeSqlRaspEngine::is_legitimate_usermeta_table_mutation($customerCapSql, 'UPDATE', [], $custCapFrames));

            // 3. Even via Core meta.php, unauthenticated elevation to 'administrator' MUST REMAIN BLOCKED
            $adminCapSql = "UPDATE `wp_usermeta` SET `meta_value` = 'a:1:{s:13:\"administrator\";b:1;}' WHERE `umeta_id` = 779";
            $adminCapFrames = [
                [
                    'file'     => $metaPhp,
                    'function' => 'update_metadata',
                    'args'     => ['user', $uid, 'wp_capabilities', ['administrator' => true]],
                ],
            ];
            $this->assertFalse(RuntimeSqlRaspEngine::is_legitimate_usermeta_table_mutation($adminCapSql, 'UPDATE', [], $adminCapFrames));
        } finally {
            unset($GLOBALS['wp_mock_users'][$uid]);
        }
    }
}
