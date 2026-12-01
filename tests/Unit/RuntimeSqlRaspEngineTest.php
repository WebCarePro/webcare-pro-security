<?php
declare(strict_types=1);

namespace WebCareProScanner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine;

class RuntimeSqlRaspEngineTest extends TestCase {

    /** @var string[] */
    private array $tempPathsToClean = [];

    protected function setUp(): void {
        parent::setUp();
        RuntimeSqlRaspEngine::reset_runtime_auth_state();
        $pluginRoot = defined('WP_PLUGIN_DIR') ? rtrim(str_replace('\\', '/', WP_PLUGIN_DIR), '/') : '';
        if ($pluginRoot !== '' && !is_dir($pluginRoot)) {
            mkdir($pluginRoot, 0777, true);
        }
    }

    protected function tearDown(): void {
        foreach (array_reverse($this->tempPathsToClean) as $path) {
            $this->removeTempPath($path);
        }
        $this->tempPathsToClean = [];
        parent::tearDown();
    }

    private function removeTempPath(string $path): void {
        if (is_link($path)) {
            @unlink($path) || @rmdir($path);
            return;
        }
        if (DIRECTORY_SEPARATOR === '\\') {
            $winPath = (string) preg_replace('#[\\\\/]+#', '\\', $path);
            // If it is a junction / directory (including dangling junctions), rmdir removes the junction safely
            @exec('rmdir ' . escapeshellarg($winPath) . ' >nul 2>&1');
            clearstatcache(true, $path);
            if (!file_exists($path) && !is_dir($path)) {
                return;
            }
        }
        if (is_file($path)) {
            @unlink($path);
        } elseif (is_dir($path)) {
            @rmdir($path);
        }
    }

    private function createTempFile(string $fullPath): string {
        $dir = dirname($fullPath);
        if (!is_dir($dir)) {
            $partsToTrack = [];
            $cur = $dir;
            while ($cur !== '' && !is_dir($cur) && $cur !== dirname($cur)) {
                $partsToTrack[] = $cur;
                $cur = dirname($cur);
            }
            mkdir($dir, 0777, true);
            foreach (array_reverse($partsToTrack) as $createdDir) {
                $this->tempPathsToClean[] = $createdDir;
            }
        }
        file_put_contents($fullPath, "<?php\n");
        $this->tempPathsToClean[] = $fullPath;
        return $fullPath;
    }

    private function createDirectorySymlink(string $targetDir, string $linkPath): bool {
        $this->removeTempPath($linkPath);
        if (!is_dir($targetDir)) {
            mkdir($targetDir, 0777, true);
            $this->tempPathsToClean[] = $targetDir;
        }
        if (@symlink($targetDir, $linkPath)) {
            $this->tempPathsToClean[] = $linkPath;
            return true;
        }
        if (DIRECTORY_SEPARATOR === '\\') {
            $winLink   = (string) preg_replace('#[\\\\/]+#', '\\', $linkPath);
            $winTarget = (string) preg_replace('#[\\\\/]+#', '\\', $targetDir);
            $cmd = 'mklink /J ' . escapeshellarg($winLink) . ' ' . escapeshellarg($winTarget) . ' >nul 2>&1';
            exec($cmd, $out, $code);
            clearstatcache(true, $linkPath);
            if ($code === 0 && is_dir($linkPath)) {
                $this->tempPathsToClean[] = $linkPath;
                return true;
            }
        }
        return false;
    }

    public function testCommentKeywordSplittingEvasionIsBlocked(): void {
        // Attackers split keywords with comments to evade naive regex
        $query = "SELECT * FROM wp_posts WHERE id = 1 UN/**/ION SEL/**/ECT user_login, user_pass FROM wp_users";
        $anomaly = RuntimeSqlRaspEngine::detect_sql_anomaly($query);

        $this->assertSame('UNION_SELECT_CREDENTIAL_TABLE', $anomaly, 'Comment-split UNION SELECT targeting credentials must be blocked.');
    }

    public function testMysqlConditionalCommentUnwrapping(): void {
        // MySQL conditional comments /*!50000 SELECT */ executed in MySQL must be unwrapped and inspected
        $query = "SELECT * FROM wp_posts WHERE id = 1 /*!50000 UNION SELECT */ user_login, user_pass FROM wp_users";
        $anomaly = RuntimeSqlRaspEngine::detect_sql_anomaly($query);

        $this->assertSame('UNION_SELECT_CREDENTIAL_TABLE', $anomaly, 'MySQL conditional comment injection must be unwrapped and detected.');
    }

    public function testStackedQueryExecutionIsBlocked(): void {
        $query = "SELECT * FROM wp_posts WHERE id = 1; DROP TABLE wp_users";
        $anomaly = RuntimeSqlRaspEngine::detect_sql_anomaly($query);

        $this->assertSame('STACKED_QUERY_ATTEMPT', $anomaly, 'Stacked multi-query DROP TABLE must be detected.');
    }

    public function testErrorBasedExtractionIsBlocked(): void {
        $query = "SELECT * FROM wp_posts WHERE id = 1 AND EXTRACTVALUE(1, CONCAT(0x7e, (SELECT user_pass FROM wp_users LIMIT 1)))";
        $anomaly = RuntimeSqlRaspEngine::detect_sql_anomaly($query);

        $this->assertSame('ERROR_BASED_SQLI_PRIMITIVE', $anomaly, 'EXTRACTVALUE error-based injection must be detected.');
    }

    public function testInternalQueryDepthBypassesSafelyWithoutSubstrings(): void {
        // Inside run_internal_query, queries bypass RASP checks
        $result = RuntimeSqlRaspEngine::run_internal_query(function () {
            $internalQuery = "SELECT * FROM wp_posts WHERE id = 1 UNION SELECT user_login, user_pass FROM wp_users";
            return RuntimeSqlRaspEngine::detect_sql_anomaly($internalQuery);
        });

        $this->assertNull($result, 'Queries executed inside run_internal_query must bypass RASP checks.');
    }

    public function testUsersInsertFromUnrelatedPluginIsRejected(): void {
        $pluginRoot = rtrim(str_replace('\\', '/', (string) WP_PLUGIN_DIR), '/');
        $rogueFile  = $this->createTempFile($pluginRoot . '/some-unrelated-plugin/rogue.php');
        $sql = "INSERT INTO `wp_users` (`user_login`, `user_pass`, `user_email`) VALUES ('rogue', 'hash', 'rogue@example.com')";
        $frames = [
            ['file' => $rogueFile, 'function' => 'do_something'],
            ['file' => $rogueFile, 'function' => 'wp_insert_user', 'args' => [['role' => 'subscriber']]],
        ];

        $this->assertFalse(RuntimeSqlRaspEngine::is_legitimate_users_table_mutation($sql, $frames));
    }

    public function testUsersInsertFromGravityFormsWithoutRegistrationFrameIsRejected(): void {
        $pluginRoot = rtrim(str_replace('\\', '/', (string) WP_PLUGIN_DIR), '/');
        $gfFile     = $this->createTempFile($pluginRoot . '/gravityformsuserregistration/class-gf-user-registration.php');
        $sql = "INSERT INTO `wp_users` (`user_login`, `user_pass`, `user_email`) VALUES ('student1', 'hash', 's@example.com')";
        $frames = [
            ['file' => $gfFile, 'function' => 'arbitrary_helper'],
        ];

        $this->assertFalse(RuntimeSqlRaspEngine::is_legitimate_users_table_mutation($sql, $frames));
    }

    public function testUsersInsertWithPrivilegedRoleArgumentIsRejected(): void {
        $coreUserFile = $this->createTempFile(rtrim(str_replace('\\', '/', (string) ABSPATH), '/') . '/wp-includes/user.php');
        $sql = "INSERT INTO `wp_users` (`user_login`, `user_pass`, `user_email`) VALUES ('pwn', 'hash', 'pwn@example.com')";
        $frames = [
            ['file' => $coreUserFile, 'function' => 'wp_insert_user', 'args' => [['user_login' => 'pwn', 'role' => 'administrator']]],
        ];

        $this->assertFalse(RuntimeSqlRaspEngine::is_legitimate_users_table_mutation($sql, $frames));
    }

    public function testUsersInsertWithNestedPrivilegedRoleArgumentIsRejected(): void {
        $pluginRoot = rtrim(str_replace('\\', '/', (string) WP_PLUGIN_DIR), '/');
        $gfFile     = $this->createTempFile($pluginRoot . '/gravityformsuserregistration/class-gf-user-registration.php');
        $sql = "INSERT INTO `wp_users` (`user_login`, `user_pass`, `user_email`) VALUES ('pwn2', 'hash', 'pwn2@example.com')";
        $frames = [
            [
                'file' => $gfFile,
                'class' => 'GF_User_Registration',
                'function' => 'create_user',
                'args' => [['feed' => ['meta' => ['role' => 'administrator']]]],
            ],
        ];

        $this->assertFalse(RuntimeSqlRaspEngine::is_legitimate_users_table_mutation($sql, $frames));
    }

    public function testUsersInsertFromVerifiedGravityFormsRegistrationFlowIsAllowed(): void {
        $pluginRoot   = rtrim(str_replace('\\', '/', (string) WP_PLUGIN_DIR), '/');
        $gfFile       = $this->createTempFile($pluginRoot . '/gravityformsuserregistration/class-gf-user-registration.php');
        $coreUserFile = $this->createTempFile(rtrim(str_replace('\\', '/', (string) ABSPATH), '/') . '/wp-includes/user.php');
        $sql = "INSERT INTO `wp_users` (`user_login`, `user_pass`, `user_email`) VALUES ('student1', 'hash', 's@example.com')";
        $frames = [
            [
                'file' => $gfFile,
                'class' => 'GF_User_Registration',
                'function' => 'create_user',
                'args' => [['role' => 'subscriber']],
            ],
            [
                'file' => $coreUserFile,
                'function' => 'wp_insert_user',
                'args' => [['user_login' => 'student1', 'role' => 'subscriber']],
            ],
        ];

        $this->assertTrue(RuntimeSqlRaspEngine::is_legitimate_users_table_mutation($sql, $frames));
    }

    public function testUsersInsertViaSymlinkedPluginDirectoryOutsideRootIsRejected(): void {
        $pluginRoot = rtrim(str_replace('\\', '/', (string) WP_PLUGIN_DIR), '/');
        $outsideDir = sys_get_temp_dir() . '/wcp_outside_plugin_' . bin2hex(random_bytes(4));
        $outsideFile = $this->createTempFile($outsideDir . '/evil-reg.php');
        $symlinkPluginDir = $pluginRoot . '/wpforms-user-registration';

        // Clean any pre-existing test link/dir before linking
        if (is_link($symlinkPluginDir) || is_dir($symlinkPluginDir)) {
            @rmdir($symlinkPluginDir);
        }
        $linked = $this->createDirectorySymlink($outsideDir, $symlinkPluginDir);
        $this->assertTrue($linked, 'Filesystem symlink/junction must be created to test realpath escape defense.');

        $sql = "INSERT INTO `wp_users` (`user_login`, `user_pass`, `user_email`) VALUES ('sym', 'hash', 'sym@example.com')";
        $frames = [
            [
                'file' => $symlinkPluginDir . '/evil-reg.php',
                'class' => 'WPForms_User_Registration',
                'function' => 'register_user',
                'args' => [['role' => 'subscriber']],
            ],
        ];

        $this->assertFileExists($outsideFile);
        $this->assertFalse(RuntimeSqlRaspEngine::is_legitimate_users_table_mutation($sql, $frames));
    }

    public function testUsersInsertRejectsUnresolvableNonExistentPluginPath(): void {
        $pluginRoot = rtrim(str_replace('\\', '/', (string) WP_PLUGIN_DIR), '/');
        $sql = "INSERT INTO `wp_users` (`user_login`, `user_pass`, `user_email`) VALUES ('ghost', 'hash', 'ghost@example.com')";
        $frames = [
            [
                'file' => $pluginRoot . '/gravityformsuserregistration/does-not-exist.php',
                'class' => 'GF_User_Registration',
                'function' => 'create_user',
                'args' => [['role' => 'subscriber']],
            ],
        ];

        $this->assertFalse(RuntimeSqlRaspEngine::is_legitimate_users_table_mutation($sql, $frames));
    }

    public function testSecurityScannerCallerProvenanceRequiresVerifiedRealpathDescendant(): void {
        $pluginRoot = rtrim(str_replace('\\', '/', (string) WP_PLUGIN_DIR), '/');
        $wfFile     = $this->createTempFile($pluginRoot . '/wordfence/lib/wfUpdateCheck.php');

        $this->assertTrue(RuntimeSqlRaspEngine::is_legitimate_security_or_core_caller([
            ['file' => $wfFile],
        ]));
        $this->assertFalse(RuntimeSqlRaspEngine::is_legitimate_security_or_core_caller([
            ['file' => $pluginRoot . '/wordfence/lib/nonexistent.php'],
        ]));
        $this->assertFalse(RuntimeSqlRaspEngine::is_legitimate_security_or_core_caller([
            ['file' => '/tmp/evil/plugins/wordfence/lib/wfUpdateCheck.php'],
        ]));
    }

    public function testSafeMetadataExistenceVariantsAllowSafeChecksWhileBlockingProbes(): void {
        $existsCheck = "SELECT EXISTS (SELECT 1 FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 's3xDB_affiliate_wp_affiliates')";
        $this->assertNull(RuntimeSqlRaspEngine::detect_sql_anomaly($existsCheck));

        $subqueryDbCheck = "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = (SELECT DATABASE()) AND table_name = 's3xDB_affiliate_wp_referrals'";
        $this->assertNull(RuntimeSqlRaspEngine::detect_sql_anomaly($subqueryDbCheck));

        $escapedLikeCheck = "SELECT TABLE_NAME FROM information_schema.tables AS t WHERE t.table_schema = 'stealthformen_db' AND t.table_name LIKE 's3xDB\\_affiliate\\_wp\\_visits' LIMIT 1";
        $this->assertNull(RuntimeSqlRaspEngine::detect_sql_anomaly($escapedLikeCheck));

        $singleColCheck = "SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 's3xDB_affiliate_wp_affiliates' AND COLUMN_NAME = 'status'";
        $this->assertNull(RuntimeSqlRaspEngine::detect_sql_anomaly($singleColCheck));

        // Wildcard LIKE enumeration must still be blocked by static AST inspection
        $wildcardLikeProbe = "SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME LIKE 's3xDB_%'";
        $this->assertSame('INFORMATION_SCHEMA_PROBE', RuntimeSqlRaspEngine::detect_sql_anomaly($wildcardLikeProbe));

        // Sensitive core table column probe must still be blocked even with COLUMN_NAME specified
        $sensitiveColProbe = "SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'wp_users' AND COLUMN_NAME = 'user_pass'";
        $this->assertSame('INFORMATION_SCHEMA_PROBE', RuntimeSqlRaspEngine::detect_sql_anomaly($sensitiveColProbe));
    }

    public function testVerifiedRuntimeSchemaMetadataQueryAllowsInstalledPluginAndBlocksTaint(): void {
        $pluginRoot  = rtrim(str_replace('\\', '/', (string) WP_PLUGIN_DIR), '/');
        $affwpTrait  = $this->createTempFile($pluginRoot . '/affiliate-wp/includes/utils/traits/trait-db.php');
        $affwpQuery  = "SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = 'stealthformen_db' AND TABLE_NAME = 's3xDB_affiliate_wp_affiliates'";
        $tableDump   = "SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE()";
        $cleanInputs = [
            'params'   => ['wc-ajax' => 'ppc-sdk-v6-client-token', 'srsltid' => 'AY6E963W0uBCD6'],
            'surfaces' => ['/?wc-ajax=ppc-sdk-v6-client-token', 'https://stealthformen.com/cart/'],
        ];

        $this->assertTrue(
            RuntimeSqlRaspEngine::is_verified_runtime_schema_metadata_query($affwpQuery, [['file' => $affwpTrait]], $cleanInputs),
            'Hardcoded schema check from verified installed plugin with untainted guest inputs must be allowed.'
        );
        $this->assertTrue(
            RuntimeSqlRaspEngine::is_verified_runtime_schema_metadata_query($tableDump, [['file' => $affwpTrait]], $cleanInputs)
        );

        // Request-tainted table name or schema marker must be rejected
        $taintedTable = ['params' => ['tbl' => 's3xDB_affiliate_wp_affiliates'], 'surfaces' => ['/?tbl=s3xDB_affiliate_wp_affiliates']];
        $this->assertFalse(
            RuntimeSqlRaspEngine::is_verified_runtime_schema_metadata_query($affwpQuery, [['file' => $affwpTrait]], $taintedTable)
        );

        $taintedSchema = ['params' => ['q' => "1' UNION SELECT table_name FROM information_schema.tables"], 'surfaces' => []];
        $this->assertFalse(
            RuntimeSqlRaspEngine::is_verified_runtime_schema_metadata_query($affwpQuery, [['file' => $affwpTrait]], $taintedSchema)
        );

        // Sensitive core table query must fail closed even from an installed plugin frame
        $sensitiveCore = "SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'wp_users'";
        $this->assertFalse(
            RuntimeSqlRaspEngine::is_verified_runtime_schema_metadata_query($sensitiveCore, [['file' => $affwpTrait]], $cleanInputs)
        );

        // Comment-obfuscated keyword splitting or UNION injection must always be rejected
        $commentSplit = "SELECT COLUMN_NAME FROM INFOR/**/MATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = 'db' AND TABLE_NAME = 's3xDB_affiliate_wp_affiliates'";
        $this->assertFalse(
            RuntimeSqlRaspEngine::is_verified_runtime_schema_metadata_query($commentSplit, [['file' => $affwpTrait]], $cleanInputs)
        );

        // Eval, generic admin-ajax frame, or uploads path must be rejected
        $this->assertFalse(
            RuntimeSqlRaspEngine::is_verified_runtime_schema_metadata_query($affwpQuery, [['file' => $affwpTrait . "(12) : eval()'d code"]], $cleanInputs)
        );
        $outsideRoot = sys_get_temp_dir() . '/webcare-evil-plugin-' . bin2hex(random_bytes(3));
        $symlinkPath = $pluginRoot . '/webcare-symlink-escape';
        if ($this->createDirectorySymlink($outsideRoot, $symlinkPath)) {
            $escapedFile = $this->createTempFile($outsideRoot . '/db.php');
            $this->assertFalse(
                RuntimeSqlRaspEngine::is_verified_runtime_schema_metadata_query($affwpQuery, [['file' => $symlinkPath . '/db.php']], $cleanInputs)
            );
            unset($escapedFile);
        }
    }

    public function testCriticalOptionsMutationInspectsTargetInsteadOfSerializedValues(): void {
        // Benign update_option('cron' / transient) whose serialized value contains "home" / "siteurl" / "active_plugins"
        $benignOptionUpdate = "UPDATE `wp_options` SET `option_value` = 'a:3:{s:4:\"home\";s:26:\"https://stealthformen.com/\";s:7:\"siteurl\";s:26:\"https://stealthformen.com/\";s:14:\"active_plugins\";a:0:{}}', `autoload` = 'off' WHERE `option_name` = '_transient_wc_nav_cache'";
        $this->assertNull(
            RuntimeSqlRaspEngine::detect_sql_anomaly($benignOptionUpdate),
            'Benign wp_options update with "home"/"siteurl" inside option_value must not trigger UNAUTH_CRITICAL_OPTION_SQL_MUTATION.'
        );

        $benignAutoloadBatch = "UPDATE `wp_options` SET `autoload` = 'off' WHERE `option_name` IN ('_transient_a', 'theme_mods_stealth')";
        $this->assertNull(RuntimeSqlRaspEngine::detect_sql_anomaly($benignAutoloadBatch));

        // Actual critical option mutations must remain blocked
        $siteurlAttack = "UPDATE `wp_options` SET `option_value` = 'https://evil.example' WHERE `option_name` = 'siteurl'";
        $this->assertSame('UNAUTH_CRITICAL_OPTION_SQL_MUTATION', RuntimeSqlRaspEngine::detect_sql_anomaly($siteurlAttack));

        $regAttack = "UPDATE wp_options SET option_value = '1' WHERE /*!50000 option_name = 'users_can_register' */";
        $this->assertSame('UNAUTH_CRITICAL_OPTION_SQL_MUTATION', RuntimeSqlRaspEngine::detect_sql_anomaly($regAttack));

        $idAttack = "UPDATE wp_options SET option_value = 'https://evil.example' WHERE option_id = 1";
        $this->assertSame('UNAUTH_CRITICAL_OPTION_SQL_MUTATION', RuntimeSqlRaspEngine::detect_sql_anomaly($idAttack));

        $concatAttack = "UPDATE wp_options SET option_value = 'https://evil.example' WHERE option_name = CONCAT('ho', 'me')";
        $this->assertSame('UNAUTH_CRITICAL_OPTION_SQL_MUTATION', RuntimeSqlRaspEngine::detect_sql_anomaly($concatAttack));

        $setRenameAttack = "UPDATE wp_options SET option_name = 'active_plugins', option_value = 'a:0:{}' WHERE option_name = 'cron'";
        $this->assertSame('UNAUTH_CRITICAL_OPTION_SQL_MUTATION', RuntimeSqlRaspEngine::detect_sql_anomaly($setRenameAttack));
    }

    public function testLiveProductionMetadataVariantsAndOptionsUnionQueries(): void {
        $pluginRoot  = rtrim(str_replace('\\', '/', (string) WP_PLUGIN_DIR), '/');
        $affwpTrait  = $this->createTempFile($pluginRoot . '/affiliate-wp/includes/utils/traits/trait-db.php');
        $cleanInputs = ['params' => [], 'surfaces' => ['/entrar/']];

        // Trailing semicolon and explicit TABLE_TYPE OR / inequality filters from verified AffiliateWP trait
        $trailingSemi = "SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 's3xDB_affiliate_wp_affiliates';";
        $this->assertTrue(RuntimeSqlRaspEngine::is_verified_runtime_schema_metadata_query($trailingSemi, [['file' => $affwpTrait]], $cleanInputs));

        $typeOrQuery = "SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = 'stealthformen_db' AND TABLE_NAME = 's3xDB_affiliate_wp_campaigns' AND (TABLE_TYPE = 'BASE TABLE' OR TABLE_TYPE = 'VIEW') AND TABLE_TYPE != 'SYSTEM VIEW'";
        $this->assertTrue(RuntimeSqlRaspEngine::is_verified_runtime_schema_metadata_query($typeOrQuery, [['file' => $affwpTrait]], $cleanInputs));

        // Tautological boolean OR must still be rejected even from an installed plugin file
        $tautologyProbe = "SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() OR 1=1";
        $this->assertFalse(RuntimeSqlRaspEngine::is_verified_runtime_schema_metadata_query($tautologyProbe, [['file' => $affwpTrait]], $cleanInputs));

        // Uncanny Automator options UNION query across custom *_options and wp_options tables
        $uapFile    = $this->createTempFile($pluginRoot . '/uncanny-automator/src/core/classes/automator-options/class-automator-options-query.php');
        $uapUnion   = "SELECT option_name, option_value FROM s3xDB_uap_options WHERE option_name = 'automator_settings' UNION ALL SELECT option_name, option_value FROM wp_options WHERE option_name = 'automator_legacy'";
        $this->assertTrue(RuntimeSqlRaspEngine::is_verified_plugin_options_union_query($uapUnion, [['file' => $uapFile]], $cleanInputs));

        // Malicious UNION injection joining wp_posts or touching wp_users or tainted request input MUST be rejected
        $sqliPostsUnion = "SELECT post_title, post_content FROM wp_posts WHERE ID = 1 UNION SELECT option_name, option_value FROM wp_options WHERE option_name = 'siteurl'";
        $this->assertFalse(RuntimeSqlRaspEngine::is_verified_plugin_options_union_query($sqliPostsUnion, [['file' => $uapFile]], $cleanInputs));

        $sqliUsersUnion = "SELECT option_name, option_value FROM wp_uap_options UNION SELECT user_login, user_pass FROM wp_users";
        $this->assertFalse(RuntimeSqlRaspEngine::is_verified_plugin_options_union_query($sqliUsersUnion, [['file' => $uapFile]], $cleanInputs));

        $taintedUnion = ['params' => ['q' => "1 UNION ALL SELECT option_name, option_value FROM wp_options"], 'surfaces' => []];
        $this->assertFalse(RuntimeSqlRaspEngine::is_verified_plugin_options_union_query($uapUnion, [['file' => $uapFile]], $taintedUnion));
    }

    public function testPostLoginSignonActivationKeyClearIsAllowedOnlyForVerifiedCoreSignon(): void {
        $abRoot          = rtrim(str_replace('\\', '/', (string) ABSPATH), '/');
        $pluginRoot      = rtrim(str_replace('\\', '/', (string) WP_PLUGIN_DIR), '/');
        $coreUserFile    = $this->createTempFile($abRoot . '/wp-includes/user.php');
        $corePluggable   = $this->createTempFile($abRoot . '/wp-includes/pluggable.php');
        $wcFormHandler   = $this->createTempFile($pluginRoot . '/woocommerce/includes/class-wc-form-handler.php');
        $roguePluginFile = $this->createTempFile($pluginRoot . '/evil-plugin/exploit.php');

        $uid = 4242;
        $GLOBALS['wp_mock_users'][$uid] = new \WP_User($uid, 'shopper42');
        $GLOBALS['wp_mock_current_user'] = null;

        try {
            $clearSql = "UPDATE `s3xDB_users` SET `user_activation_key` = '' WHERE `ID` = {$uid}";
            $wpSignonFrames = [
                ['file' => $coreUserFile, 'function' => 'wp_signon'],
                ['file' => $wcFormHandler, 'function' => 'process_login'],
            ];

            // 1. Without in-request Core verification, wp_signon activation-key clear MUST fail closed
            $this->assertFalse(
                RuntimeSqlRaspEngine::is_legitimate_users_table_mutation($clearSql, $wpSignonFrames),
                'Unverified wp_signon activation-key clearing must be rejected before authentication completes.'
            );

            // 2. Bind canonical set_auth_cookie observation from wp-includes/pluggable.php
            file_put_contents(
                $corePluggable,
                "<?php\nfunction wcp_test_emit_signon_cookie(int \$uid): void {\n    \\WebCareProScanner\\Firewall\\NextGen\\RuntimeSqlRaspEngine::observe_verified_signon_cookie('tok', time() + 3600, time() + 3600, \$uid, 'auth', 'sess');\n}\n"
            );
            require_once $corePluggable;
            \wcp_test_emit_signon_cookie($uid);

            $this->assertTrue(
                RuntimeSqlRaspEngine::is_legitimate_users_table_mutation($clearSql, $wpSignonFrames),
                'Verified Core wp_signon clearing user_activation_key = \'\' after wp_set_auth_cookie must pass RASP.'
            );

            // 3. Adversarial checks: non-empty key overwrite or rogue non-Core caller MUST remain blocked
            $hijackKeySql = "UPDATE `s3xDB_users` SET `user_activation_key` = '1796000000:evilhash' WHERE `ID` = {$uid}";
            $this->assertFalse(
                RuntimeSqlRaspEngine::is_legitimate_users_table_mutation($hijackKeySql, $wpSignonFrames),
                'Writing a non-empty user_activation_key during signon clearing must never be permitted.'
            );

            $rogueFrames = [
                ['file' => $roguePluginFile, 'function' => 'arbitrary_update'],
            ];
            $this->assertFalse(
                RuntimeSqlRaspEngine::is_legitimate_users_table_mutation($clearSql, $rogueFrames),
                'Third-party plugins clearing user_activation_key directly without wp_signon must remain blocked.'
            );
        } finally {
            unset($GLOBALS['wp_mock_users'][$uid]);
            RuntimeSqlRaspEngine::reset_runtime_auth_state();
        }
    }

    public function testWooCommerceCheckoutUnchangedCredentialSelfProfileUpdateAndEmailVerification(): void {
        $abRoot       = rtrim(str_replace('\\', '/', (string) ABSPATH), '/');
        $pluginRoot   = rtrim(str_replace('\\', '/', (string) WP_PLUGIN_DIR), '/');
        $coreUserFile = $this->createTempFile($abRoot . '/wp-includes/user.php');
        $wcStoreFile  = $this->createTempFile($pluginRoot . '/woocommerce/includes/data-stores/class-wc-customer-data-store.php');
        $wcVerifyFile = $this->createTempFile($pluginRoot . '/woocommerce/src/Internal/CustomerEmailVerification/VerificationController.php');
        $rogueFile    = $this->createTempFile($pluginRoot . '/rogue-addon/exploit.php');

        $customerUid = 5101;
        $otherUid    = 5102;
        $adminUid    = 5103;

        $customerUser = new \WP_User($customerUid, 'customer5101');
        $customerUser->user_pass           = '$wp$2y$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ0123';
        $customerUser->user_activation_key = '';
        $customerUser->roles               = ['customer'];

        $otherUser = new \WP_User($otherUid, 'customer5102');
        $otherUser->user_pass           = '$wp$2y$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ0123';
        $otherUser->user_activation_key = '1796000000:pendingverifytoken';
        $otherUser->roles               = ['customer'];

        $adminUser = new \WP_User($adminUid, 'admin5103');
        $adminUser->user_pass           = '$wp$2y$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ9999';
        $adminUser->user_activation_key = '1796000000:admintoken';
        $adminUser->roles               = ['administrator'];

        $GLOBALS['wp_mock_users'][$customerUid] = $customerUser;
        $GLOBALS['wp_mock_users'][$otherUid]    = $otherUser;
        $GLOBALS['wp_mock_users'][$adminUid]    = $adminUser;

        $origRequest = $_REQUEST ?? [];

        try {
            \wp_set_current_user($customerUid);

            $wcCheckoutFrames = [
                ['file' => $coreUserFile, 'function' => 'wp_insert_user'],
                ['file' => $wcStoreFile, 'function' => 'update', 'class' => 'WC_Customer_Data_Store'],
            ];
            $directWcStoreFrames = [
                ['file' => $wcStoreFile, 'function' => 'update', 'class' => 'WC_Customer_Data_Store'],
            ];

            // 1. Logged-in customer updating own profile during checkout where wp_insert_user includes unchanged user_pass & user_activation_key
            $checkoutSelfUpdateSql = sprintf(
                "UPDATE `wp_users` SET `user_pass` = '%s', `user_nicename` = 'customer5101', `user_email` = 'customer5101@example.com', `user_activation_key` = '', `display_name` = 'Alex Shopper' WHERE `ID` = %d",
                $customerUser->user_pass,
                $customerUid
            );
            $this->assertTrue(
                RuntimeSqlRaspEngine::is_legitimate_users_table_mutation($checkoutSelfUpdateSql, $wcCheckoutFrames),
                'wp_update_user self-profile update with unchanged user_pass and user_activation_key must pass.'
            );
            $this->assertTrue(
                RuntimeSqlRaspEngine::is_legitimate_users_table_mutation($checkoutSelfUpdateSql, $directWcStoreFrames),
                'Direct WC_Customer_Data_Store::update() self-profile update with unchanged credentials must pass.'
            );

            // 2. Altered user_pass without verified auth transition MUST remain blocked
            $tamperedPassSql = sprintf(
                "UPDATE `wp_users` SET `user_pass` = '%s', `display_name` = 'Alex Shopper' WHERE `ID` = %d",
                '$wp$2y$10$TAMPEREDPASSWORDHASH00000000000000000000000000000000',
                $customerUid
            );
            $this->assertFalse(
                RuntimeSqlRaspEngine::is_legitimate_users_table_mutation($tamperedPassSql, $wcCheckoutFrames),
                'Changing user_pass without a verified password/2FA/WebAuthn transition must fail closed.'
            );

            // 3. Cross-user customer mutation MUST remain blocked even if user_pass matches target's hash
            $crossUserSql = sprintf(
                "UPDATE `wp_users` SET `user_pass` = '%s', `display_name` = 'Hijacked' WHERE `ID` = %d",
                $otherUser->user_pass,
                $otherUid
            );
            $this->assertFalse(
                RuntimeSqlRaspEngine::is_legitimate_users_table_mutation($crossUserSql, $wcCheckoutFrames),
                'Cross-user profile update by a logged-in customer must always be blocked.'
            );

            // 4. WooCommerce CustomerEmailVerification\VerificationController clearing user_activation_key = ''
            \wp_set_current_user(0);
            $verifyClearSql = "UPDATE `wp_users` SET `user_activation_key` = '' WHERE `ID` = {$otherUid}";
            $wcVerifyFrames = [
                [
                    'file'     => $wcVerifyFile,
                    'function' => 'maybe_verify_customer_email',
                    'class'    => 'Automattic\\WooCommerce\\Internal\\CustomerEmailVerification\\VerificationController',
                ],
            ];

            // 4a. Unverified query parameter presence alone MUST fail closed (never trust unverified URL token)
            $_REQUEST['wc_verify_email_key']  = 'a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6';
            $_REQUEST['wc_verify_email_user'] = (string) $otherUid;
            $this->assertFalse(
                RuntimeSqlRaspEngine::is_legitimate_users_table_mutation($verifyClearSql, $wcVerifyFrames),
                'Mere presence of wc_verify_email_key without verified auth or matching hash must fail closed.'
            );

            // 4b. Bare wp_set_auth_cookie() alone MUST fail closed (cookie issuance is not password/auth verification)
            if (!function_exists('wcp_test_emit_signon_cookie')) {
                $corePluggable = $this->createTempFile($abRoot . '/wp-includes/pluggable.php');
                file_put_contents(
                    $corePluggable,
                    "<?php\nfunction wcp_test_emit_signon_cookie(int \$uid): void {\n    \\WebCareProScanner\\Firewall\\NextGen\\RuntimeSqlRaspEngine::observe_verified_signon_cookie('tok', time() + 3600, time() + 3600, \$uid, 'auth', 'sess');\n}\nfunction wcp_test_verify_password_check(string \$hash, int \$uid): bool {\n    return (bool) \\WebCareProScanner\\Firewall\\NextGen\\RuntimeSqlRaspEngine::observe_verified_password_check(true, 'pw', \$hash, \$uid);\n}\n"
                );
                require_once $corePluggable;
            }
            \wcp_test_emit_signon_cookie($otherUid);
            $this->assertFalse(
                RuntimeSqlRaspEngine::is_legitimate_users_table_mutation($verifyClearSql, $wcVerifyFrames),
                'Bare wp_set_auth_cookie() without verified password/2FA/WebAuthn auth transition must fail closed.'
            );

            // 4c. Verified Core password check (wp_check_password -> $verified_auth_users) authorizes VerificationController clear
            if (function_exists('wcp_test_verify_password_check')) {
                \wcp_test_verify_password_check($otherUser->user_pass, $otherUid);
            } else {
                add_filter('webcareproscan_rasp_verified_auth_transition', static fn($ok, $uid) => ((int) $uid === $otherUid), 10, 2);
                RuntimeSqlRaspEngine::observe_verified_wp_login($otherUser->user_login, $otherUser);
            }

            $this->assertTrue(
                RuntimeSqlRaspEngine::is_legitimate_users_table_mutation($verifyClearSql, $wcVerifyFrames),
                'Verified WooCommerce CustomerEmailVerification clearing user_activation_key after verified Core auth must pass.'
            );

            // 5. Email verification clear MUST reject administrator targets, unverified state, and non-WC callers
            RuntimeSqlRaspEngine::reset_runtime_auth_state();
            if (function_exists('wcp_test_verify_password_check')) {
                \wcp_test_verify_password_check($adminUser->user_pass, $adminUid);
            }
            $adminClearSql = "UPDATE `wp_users` SET `user_activation_key` = '' WHERE `ID` = {$adminUid}";
            $this->assertFalse(
                RuntimeSqlRaspEngine::is_legitimate_users_table_mutation($adminClearSql, $wcVerifyFrames),
                'Privileged administrator accounts must never have user_activation_key cleared via guest email verification.'
            );

            $this->assertFalse(
                RuntimeSqlRaspEngine::is_legitimate_users_table_mutation($verifyClearSql, [['file' => $rogueFile, 'function' => 'verify']]),
                'Non-WooCommerce plugin files must never inherit CustomerEmailVerification authority.'
            );

            RuntimeSqlRaspEngine::reset_runtime_auth_state();
            unset($_REQUEST['wc_verify_email_key'], $_REQUEST['wc_verify_email_user']);
            $this->assertFalse(
                RuntimeSqlRaspEngine::is_legitimate_users_table_mutation($verifyClearSql, $wcVerifyFrames),
                'Clearing user_activation_key without signon verification or cryptographic hash match must fail closed.'
            );
        } finally {
            $_REQUEST = $origRequest;
            \wp_set_current_user(0);
            unset($GLOBALS['wp_mock_users'][$customerUid], $GLOBALS['wp_mock_users'][$otherUid], $GLOBALS['wp_mock_users'][$adminUid]);
            RuntimeSqlRaspEngine::reset_runtime_auth_state();
        }
    }
}
