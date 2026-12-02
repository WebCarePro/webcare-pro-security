<?php
declare(strict_types=1);

namespace WebCareProScanner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WebCareProScanner\Firewall\BotReconDefense;
use WebCareProScanner\Firewall\LearningModeEngine;
use WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine;
use WebCareProScanner\System\SettingsManager;

final class SqlRaspBypassHardeningTest extends TestCase {

    private array $origServer = [];
    private mixed $origWpdb = null;
    private bool $hasOrigWpdb = false;
    private array $origMockOptions = [];
    private array $origMockTransients = [];
    private array $tempFiles = [];

    protected function setUp(): void {
        parent::setUp();
        $this->origServer = $_SERVER;
        $this->origMockOptions = $GLOBALS['wp_mock_options'] ?? [];
        $this->origMockTransients = $GLOBALS['wp_mock_transients'] ?? [];
        $this->hasOrigWpdb = array_key_exists('wpdb', $GLOBALS);
        $this->origWpdb = $GLOBALS['wpdb'] ?? null;
        $GLOBALS['wp_mock_current_user'] = null;
        $GLOBALS['wp_mock_current_user_can'] = false;
        RuntimeSqlRaspEngine::reset_runtime_auth_state();
        RuntimeSqlRaspEngine::reset_query_shape_cache();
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
        $GLOBALS['wp_mock_options'] = $this->origMockOptions;
        $GLOBALS['wp_mock_transients'] = $this->origMockTransients;
        if ($this->hasOrigWpdb) {
            $GLOBALS['wpdb'] = $this->origWpdb;
        } else {
            unset($GLOBALS['wpdb']);
        }
        $GLOBALS['wp_mock_current_user'] = null;
        $GLOBALS['wp_mock_current_user_can'] = false;
        RuntimeSqlRaspEngine::reset_runtime_auth_state();
        RuntimeSqlRaspEngine::reset_query_shape_cache();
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

    public function test_usermeta_core_delete_metadata_umeta_id_in_and_real_backtrace_pair(): void {
        $abRoot         = rtrim(str_replace('\\', '/', (string) ABSPATH), '/');
        $metaPhp        = $this->createTempFile($abRoot . '/wp-includes/meta.php');
        $userPhp        = $this->createTempFile($abRoot . '/wp-includes/user.php');
        $cartSessionPhp = $this->createTempFile(rtrim(str_replace('\\', '/', (string) WP_PLUGIN_DIR), '/') . '/woocommerce/includes/class-wc-cart-session.php');

        $customerId = 15370;
        $customer = new \WP_User($customerId, 'shopper_test');
        $customer->roles = ['customer'];
        $GLOBALS['wp_mock_users'][$customerId] = $customer;
        $GLOBALS['wp_mock_current_user'] = $customer;
        $GLOBALS['wp_mock_current_user_can'] = false;

        try {
            // 1. Exact Core `delete_metadata()` query shape triggered by WooCommerce WC_Cart_Session for an authenticated customer
            // using real PHP `debug_backtrace()` layout (frame #i = wpdb->query at meta.php, frame #i+1 = delete_metadata at user.php)
            $deleteSingleSql = 'DELETE FROM wp_usermeta WHERE umeta_id IN( 203 )';
            $deleteMultiSql  = 'DELETE FROM wp_usermeta WHERE umeta_id IN( 203, 204 )';
            $realRuntimeFrames = [
                [
                    'file'     => $metaPhp,
                    'class'    => 'wpdb',
                    'type'     => '->',
                    'function' => 'query',
                    'args'     => [$deleteSingleSql],
                ],
                [
                    'file'     => $userPhp,
                    'function' => 'delete_metadata',
                    'args'     => ['user', $customerId, '_woocommerce_persistent_cart_1'],
                ],
                [
                    'file'     => $cartSessionPhp,
                    'function' => 'delete_user_meta',
                    'args'     => [$customerId, '_woocommerce_persistent_cart_1'],
                ],
            ];
            $this->assertTrue(RuntimeSqlRaspEngine::is_legitimate_usermeta_table_mutation($deleteSingleSql, 'DELETE', [], $realRuntimeFrames));
            $this->assertTrue(RuntimeSqlRaspEngine::is_legitimate_usermeta_table_mutation($deleteMultiSql, 'DELETE', [], $realRuntimeFrames));

            // 2. Direct unverified DELETE WHERE umeta_id IN (...) without Core wp-includes/meta.php caller MUST BLOCK
            $this->assertFalse(RuntimeSqlRaspEngine::is_legitimate_usermeta_table_mutation($deleteSingleSql, 'DELETE', [], []));
            $this->assertSame('UNAUTH_USERMETA_PRIVILEGE_MUTATION', RuntimeSqlRaspEngine::detect_sql_anomaly($deleteMultiSql));

            // 3. Using `umeta_id IN (...)` with UPDATE (not DELETE) MUST remain blocked even with Core frames
            $updateInSql = "UPDATE `wp_usermeta` SET `meta_value` = 'foo' WHERE `umeta_id` IN( 203 )";
            $this->assertFalse(RuntimeSqlRaspEngine::is_legitimate_usermeta_table_mutation($updateInSql, 'UPDATE', [], $realRuntimeFrames));

            // 4. Even via real Core `delete_metadata()`, deleting wp_capabilities / wp_user_level MUST remain blocked
            $capDeleteFrames = [
                [
                    'file'     => $metaPhp,
                    'class'    => 'wpdb',
                    'type'     => '->',
                    'function' => 'query',
                    'args'     => [$deleteSingleSql],
                ],
                [
                    'file'     => $userPhp,
                    'function' => 'delete_metadata',
                    'args'     => ['user', $customerId, 'wp_capabilities'],
                ],
            ];
            $this->assertFalse(RuntimeSqlRaspEngine::is_legitimate_usermeta_table_mutation($deleteSingleSql, 'DELETE', [], $capDeleteFrames));

            // 5. Even via real Core `delete_metadata()`, deleting another user's `session_tokens` MUST remain blocked
            $otherSessionFrames = [
                [
                    'file'     => $metaPhp,
                    'class'    => 'wpdb',
                    'type'     => '->',
                    'function' => 'query',
                    'args'     => [$deleteSingleSql],
                ],
                [
                    'file'     => $userPhp,
                    'function' => 'delete_metadata',
                    'args'     => ['user', $customerId + 99, 'session_tokens'],
                ],
            ];
            $this->assertFalse(RuntimeSqlRaspEngine::is_legitimate_usermeta_table_mutation($deleteSingleSql, 'DELETE', [], $otherSessionFrames));

            // 6. Core `delete_metadata_by_mid()` with unresolvable meta_key MUST fail closed
            $byMidFrames = [
                [
                    'file'     => $metaPhp,
                    'class'    => 'wpdb',
                    'type'     => '->',
                    'function' => 'delete',
                    'args'     => ['wp_usermeta', ['umeta_id' => 203]],
                ],
                [
                    'file'     => $cartSessionPhp,
                    'function' => 'delete_metadata_by_mid',
                    'args'     => ['user', 203],
                ],
            ];
            $this->assertFalse(RuntimeSqlRaspEngine::is_legitimate_usermeta_table_mutation('DELETE FROM wp_usermeta WHERE umeta_id = 203', 'DELETE', [], $byMidFrames));
        } finally {
            unset($GLOBALS['wp_mock_users'][$customerId]);
        }
    }

    public function test_internal_option_queries_and_runtime_guards_pass_while_external_tampering_blocks(): void {
        $_SERVER['REMOTE_ADDR']    = '203.0.113.50';
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_SERVER['REQUEST_URI']    = '/wp-json/wc/store/v1/products?search=volt';
        $_SERVER['HTTP_USER_AGENT'] = 'curl/8.14.1';

        $neutralized = [];
        $executed    = [];
        $spyWpdb = new class($neutralized, $executed) extends \wpdb {
            /** @var array<int, string> */
            private array $neutralizedLog;
            /** @var array<int, string> */
            private array $executedLog;

            public function __construct(array &$neutralizedLog, array &$executedLog) {
                $this->neutralizedLog = &$neutralizedLog;
                $this->executedLog    = &$executedLog;
            }

            public function query(string $query) {
                $filtered = RuntimeSqlRaspEngine::inspect_guest_sql_query($query);
                $this->executedLog[] = $filtered;
                if ($filtered === 'SELECT NULL WHERE 1=0') {
                    $this->neutralizedLog[] = $query;
                }
                return parent::query($filtered);
            }
        };
        $spyWpdb->prefix   = 'wp_';
        $spyWpdb->users    = 'wp_users';
        $spyWpdb->usermeta = 'wp_usermeta';
        $spyWpdb->options  = 'wp_options';
        $spyWpdb->posts    = 'wp_posts';
        $GLOBALS['wpdb']   = $spyWpdb;

        // 1. Simulate real WP Core add_option/update_option SQL inside BotReconDefense + LearningModeEngine + SettingsManager
        $dnsLockInsert = "INSERT INTO `wp_options` (`option_name`, `option_value`, `autoload`) VALUES ('webcareproscan_bot_dns_queue_lock', '9999999999:tok', 'no') ON DUPLICATE KEY UPDATE `option_name` = VALUES(`option_name`), `option_value` = VALUES(`option_value`), `autoload` = VALUES(`autoload`)";
        $learningUpdate = "UPDATE `wp_options` SET `option_value` = 'a:0:{}', `autoload` = 'off' WHERE `option_name` = 'webcareproscan_learning_route_profiles'";

        // Outside internal guard -> MUST still block fail-closed!
        $this->assertSame('UNAUTH_CRITICAL_OPTION_SQL_MUTATION', RuntimeSqlRaspEngine::detect_sql_anomaly($dnsLockInsert));
        $this->assertSame('UNAUTH_CRITICAL_OPTION_SQL_MUTATION', RuntimeSqlRaspEngine::detect_sql_anomaly($learningUpdate));
        $this->assertSame('SELECT NULL WHERE 1=0', RuntimeSqlRaspEngine::inspect_guest_sql_query($dnsLockInsert));
        $this->assertSame('SELECT NULL WHERE 1=0', RuntimeSqlRaspEngine::inspect_guest_sql_query($learningUpdate));

        $neutralized = [];
        $executed    = [];

        // Inside run_internal_query() / internal option helpers -> MUST pass unmodified!
        RuntimeSqlRaspEngine::run_internal_query(static function () use ($spyWpdb, $dnsLockInsert, $learningUpdate): void {
            $spyWpdb->query($dnsLockInsert);
            $spyWpdb->query($learningUpdate);
        });
        $this->assertEmpty($neutralized);
        $this->assertCount(2, $executed);
        $this->assertSame($dnsLockInsert, $executed[0]);
        $this->assertSame($learningUpdate, $executed[1]);

        // Even after an exception inside run_internal_query(), finally must restore depth so external SQLi blocks again!
        try {
            RuntimeSqlRaspEngine::run_internal_query(static function (): void {
                throw new \RuntimeException('simulated internal write failure');
            });
        } catch (\RuntimeException) {
            // expected
        }
        $this->assertSame('UNAUTH_CRITICAL_OPTION_SQL_MUTATION', RuntimeSqlRaspEngine::detect_sql_anomaly($dnsLockInsert));
        $this->assertSame('UNAUTH_CRITICAL_OPTION_SQL_MUTATION', RuntimeSqlRaspEngine::detect_sql_anomaly("INSERT INTO `wp_options` (`option_name`, `option_value`, `autoload`) VALUES ('webcareproscan_settings', '{}', 'yes')"));

        // 2. Real production BotReconDefense lock + LearningModeEngine + SettingsManager lock operations under live RASP spy
        $neutralized = [];
        BotReconDefense::is_genuine_search_engine('198.51.100.77', 'Mozilla/5.0 (compatible; Baiduspider/2.0)');
        LearningModeEngine::profile_benign_request();
        $lockToken = SettingsManager::acquire_mutation_lock(15);
        $this->assertNotNull($lockToken);
        $this->assertTrue(SettingsManager::renew_mutation_lock($lockToken, 15));
        SettingsManager::release_mutation_lock($lockToken);
        $this->assertEmpty($neutralized, 'Internal BotReconDefense/LearningMode/SettingsManager option queries must not trigger RASP.');

        // 3. Internal convenience option helpers work cleanly
        $this->assertTrue(RuntimeSqlRaspEngine::add_internal_option('webcareproscan_test_opt', 'v1', false));
        $this->assertTrue(RuntimeSqlRaspEngine::update_internal_option('webcareproscan_test_opt', 'v2', false));
        $this->assertSame('v2', $GLOBALS['wp_mock_options']['webcareproscan_test_opt'] ?? null);
        $this->assertTrue(RuntimeSqlRaspEngine::delete_internal_option('webcareproscan_test_opt'));
    }
}
