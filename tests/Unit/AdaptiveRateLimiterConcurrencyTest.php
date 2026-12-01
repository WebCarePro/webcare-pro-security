<?php
declare(strict_types=1);

namespace WebCareProScanner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WebCareProScanner\Firewall\AdaptiveRateLimiter;
use WebCareProScanner\Firewall\Core\TransientRateLimiter;

/**
 * AdaptiveRateLimiterConcurrencyTest
 *
 * Acceptance tests for PR M1: Atomic Concurrency-Safe Rate-Limit Counters.
 * Verifies atomic counter operations across APCu, External Object Cache, and File Lock backends.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class AdaptiveRateLimiterConcurrencyTest extends TestCase {

    private string $testUploadDir = '';

    protected function setUp(): void {
        parent::setUp();
        AdaptiveRateLimiter::$simulate_storage_contention_in_tests = false;
        AdaptiveRateLimiter::$simulate_short_write_in_tests = false;
        AdaptiveRateLimiter::$simulate_flush_failure_in_tests = false;
        AdaptiveRateLimiter::$simulate_rename_failure_in_tests = false;
        AdaptiveRateLimiter::$simulate_storage_failure_bucket_in_tests = null;
        AdaptiveRateLimiter::$simulate_commit_failure_bucket_in_tests = null;
        $this->testUploadDir = sys_get_temp_dir() . '/webcare_test_rl_' . bin2hex(random_bytes(6));
        $GLOBALS['wp_mock_upload_dir'] = $this->testUploadDir;
        $GLOBALS['wp_mock_options'] = [];
        $GLOBALS['wp_mock_transients'] = [];
        $GLOBALS['wp_mock_object_cache'] = [];
        $GLOBALS['wp_mock_ext_object_cache'] = false;
    }

    protected function tearDown(): void {
        AdaptiveRateLimiter::$simulate_storage_contention_in_tests = false;
        AdaptiveRateLimiter::$simulate_short_write_in_tests = false;
        AdaptiveRateLimiter::$simulate_flush_failure_in_tests = false;
        AdaptiveRateLimiter::$simulate_rename_failure_in_tests = false;
        AdaptiveRateLimiter::$simulate_storage_failure_bucket_in_tests = null;
        AdaptiveRateLimiter::$simulate_commit_failure_bucket_in_tests = null;
        if (!empty($this->testUploadDir) && is_dir($this->testUploadDir)) {
            $this->recursiveRmdir($this->testUploadDir);
        }
        $GLOBALS['wp_mock_ext_object_cache'] = false;
        parent::tearDown();
    }

    private function recursiveRmdir(string $dir): void {
        if (!is_dir($dir)) {
            return;
        }
        $items = scandir($dir);
        if ($items === false) {
            return;
        }
        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $path = $dir . '/' . $item;
            if (is_dir($path)) {
                $this->recursiveRmdir($path);
            } else {
                @unlink($path);
            }
        }
        @rmdir($dir);
    }

    /**
     * Test single-transaction file lock fallback with 20 sequential/concurrent hits.
     * At limit = 5: strictly 5 pass and 15 receive allowed = false.
     */
    public function test_file_lock_rate_limit_concurrency(): void {
        $GLOBALS['wp_mock_ext_object_cache'] = false;
        $ip = '198.51.100.42';
        $limit = 5;
        $window = 60;

        $allowed_count = 0;
        $blocked_count = 0;

        for ($i = 0; $i < 20; $i++) {
            $result = AdaptiveRateLimiter::check_bucket_velocity('auth', $ip, $limit, $window);
            if ($result['allowed']) {
                $allowed_count++;
            } else {
                $blocked_count++;
            }
        }

        $this->assertSame(5, $allowed_count, 'Strictly 5 requests must be allowed at limit = 5');
        $this->assertSame(15, $blocked_count, 'Strictly 15 requests must be blocked');
    }

    /**
     * Test atomic external object cache (Redis/Memcached mock).
     */
    public function test_object_cache_rate_limit_concurrency(): void {
        $GLOBALS['wp_mock_ext_object_cache'] = true;
        $ip = '198.51.100.99';
        $limit = 10;
        $window = 60;

        $allowed_count = 0;
        $blocked_count = 0;

        for ($i = 0; $i < 25; $i++) {
            $result = AdaptiveRateLimiter::check_bucket_velocity('checkout', $ip, $limit, $window);
            if ($result['allowed']) {
                $allowed_count++;
            } else {
                $blocked_count++;
            }
        }

        $this->assertSame(10, $allowed_count, 'Strictly 10 requests must be allowed in object cache mode');
        $this->assertSame(15, $blocked_count, 'Strictly 15 requests must be throttled');
    }

    /**
     * Test TransientRateLimiter atomic object cache increments.
     */
    public function test_transient_rate_limiter_object_cache(): void {
        $GLOBALS['wp_mock_ext_object_cache'] = true;
        $key = 'ajax_burst_ip';
        $limit = 3;
        $window = 30;

        $res1 = TransientRateLimiter::check_rate_limit($key, $limit, $window);
        $this->assertTrue($res1['allowed']);
        $this->assertSame(1, $res1['current']);

        $res2 = TransientRateLimiter::check_rate_limit($key, $limit, $window);
        $this->assertTrue($res2['allowed']);
        $this->assertSame(2, $res2['current']);

        $res3 = TransientRateLimiter::check_rate_limit($key, $limit, $window);
        $this->assertTrue($res3['allowed']);
        $this->assertSame(3, $res3['current']);

        $res4 = TransientRateLimiter::check_rate_limit($key, $limit, $window);
        $this->assertFalse($res4['allowed']);
        $this->assertSame(4, $res4['current']);
        $this->assertGreaterThan(0, $res4['retry_after']);
    }

    /**
     * Test APCu counter if extension is loaded and active.
     */
    public function test_apcu_rate_limit_when_available(): void {
        if (!function_exists('apcu_inc') || !ini_get('apc.enabled')) {
            $this->markTestSkipped('APCu extension not enabled in this environment.');
        }

        $ip = '203.0.113.77';
        $limit = 4;
        $window = 60;

        $allowed = 0;
        $blocked = 0;

        for ($i = 0; $i < 10; $i++) {
            $res = AdaptiveRateLimiter::check_bucket_velocity('cart_ajax', $ip, $limit, $window);
            if ($res['allowed']) {
                $allowed++;
            } else {
                $blocked++;
            }
        }

        $this->assertSame(4, $allowed);
        $this->assertSame(6, $blocked);
    }

    /**
     * Find N deterministic keys whose shard hash prefix matches target 2-hex prefix.
     *
     * @return list<string>
     */
    private function findKeysInSameShard(string $bucket, string $typePrefix = 'once_', string $prefix = '00', int $count = 3): array {
        $refConst = (new \ReflectionClass(AdaptiveRateLimiter::class))->getConstant('TRANSIENT_PREFIX');
        $transientPrefix = is_string($refConst) ? $refConst : 'wcp_rl_';
        $matches = [];
        for ($i = 0; $i < 8000 && count($matches) < $count; $i++) {
            $candidate = 'key_' . $i;
            $baseKey = $transientPrefix . $typePrefix . $bucket . '_' . substr(hash('sha256', $candidate), 0, 24);
            if (substr(md5($baseKey), 0, 2) === $prefix) {
                $matches[] = $candidate;
            }
        }
        $this->assertCount($count, $matches, 'Must locate keys hashing into the same shard.');
        return $matches;
    }

    /**
     * Verify single-use claims and atomic tickets occupy isolated shard namespaces (`claim_*` / `ticket_*`)
     * distinct from `rl_*` velocity shards, and never evict unexpired active entries when saturated.
     */
    public function test_single_use_claims_and_tickets_use_isolated_shards_and_never_evict_when_saturated(): void {
        $GLOBALS['wp_mock_ext_object_cache'] = false;

        $claimBucket = 'affwp_conv_visit';
        [$k1, $k2, $k3] = $this->findKeysInSameShard($claimBucket, 'once_', 'aa', 3);

        $r1 = AdaptiveRateLimiter::claim_single_use_key_atomic($claimBucket, $k1, 3600, 2);
        $r2 = AdaptiveRateLimiter::claim_single_use_key_atomic($claimBucket, $k2, 3600, 2);
        $this->assertTrue($r1['claimed']);
        $this->assertTrue($r2['claimed']);

        // 3rd active claim in same shard at cap=2 must fail closed without evicting k1 or k2
        $r3 = AdaptiveRateLimiter::claim_single_use_key_atomic($claimBucket, $k3, 3600, 2);
        $this->assertFalse($r3['claimed']);
        $this->assertSame('capacity_exhausted', $r3['reason']);

        // Replay of k1 and k2 must still report already_claimed (active claims remain intact!)
        $replay1 = AdaptiveRateLimiter::claim_single_use_key_atomic($claimBucket, $k1, 3600, 2);
        $replay2 = AdaptiveRateLimiter::claim_single_use_key_atomic($claimBucket, $k2, 3600, 2);
        $this->assertFalse($replay1['claimed']);
        $this->assertSame('already_claimed', $replay1['reason']);
        $this->assertFalse($replay2['claimed']);
        $this->assertSame('already_claimed', $replay2['reason']);

        // Same non-eviction invariant for store_atomic_ticket()
        $ticketBucket = 'affwp_conv_ticket';
        [$t1, $t2, $t3] = $this->findKeysInSameShard($ticketBucket, 'tkt_', 'bb', 3);
        $this->assertTrue(AdaptiveRateLimiter::store_atomic_ticket($ticketBucket, $t1, ['id' => 1], 600, 2));
        $this->assertTrue(AdaptiveRateLimiter::store_atomic_ticket($ticketBucket, $t2, ['id' => 2], 600, 2));
        $this->assertFalse(AdaptiveRateLimiter::store_atomic_ticket($ticketBucket, $t3, ['id' => 3], 600, 2));

        // Consuming t1 leaves active ticket intact until read, then frees a slot cleanly for t3
        $got1 = AdaptiveRateLimiter::consume_atomic_ticket($ticketBucket, $t1);
        $this->assertSame(['id' => 1], $got1);
        $this->assertTrue(AdaptiveRateLimiter::store_atomic_ticket($ticketBucket, $t3, ['id' => 3], 600, 2));
        $this->assertSame(['id' => 2], AdaptiveRateLimiter::consume_atomic_ticket($ticketBucket, $t2));
        $this->assertSame(['id' => 3], AdaptiveRateLimiter::consume_atomic_ticket($ticketBucket, $t3));

        // Verify shard namespaces are physically separated on disk (rl_*.php vs claim_*.php vs ticket_*.php)
        AdaptiveRateLimiter::check_bucket_velocity('auth', '198.51.100.77', 5, 60);
        $rfDir = new \ReflectionMethod(AdaptiveRateLimiter::class, 'get_rate_limit_storage_dir');
        $rfDir->setAccessible(true);
        $rlDir = (string) $rfDir->invoke(null);

        $this->assertNotEmpty(glob($rlDir . '/claim_aa.php') ?: [], 'Claim shard file must use claim_* prefix.');
        $this->assertNotEmpty(glob($rlDir . '/ticket_bb.php') ?: [], 'Ticket shard file must use ticket_* prefix.');
        $this->assertNotEmpty(glob($rlDir . '/rl_*.php') ?: [], 'Velocity rate limits must use rl_* prefix.');
    }

    /**
     * Verify crash-atomic write failures (short write, flush failure, rename failure) fail closed,
     * preserve previously committed shard contents intact, and leave zero orphaned temp files.
     */
    public function test_crash_atomic_shard_writes_preserve_prior_state_on_short_write_flush_and_rename_failures(): void {
        $GLOBALS['wp_mock_ext_object_cache'] = false;

        $keepClaim = AdaptiveRateLimiter::claim_single_use_key_atomic('affwp_conv_visit', 'keep_key_1', 3600);
        $this->assertTrue($keepClaim['claimed']);

        $keepTicket = AdaptiveRateLimiter::store_atomic_ticket('affwp_conv_ticket', 'keep_ticket_1', ['visit_id' => 11], 600);
        $this->assertTrue($keepTicket);

        $rfDir = new \ReflectionMethod(AdaptiveRateLimiter::class, 'get_rate_limit_storage_dir');
        $rfDir->setAccessible(true);
        $rlDir = (string) $rfDir->invoke(null);

        foreach ([
            'short_write'   => 'simulate_short_write_in_tests',
            'flush_failure' => 'simulate_flush_failure_in_tests',
            'rename_fail'   => 'simulate_rename_failure_in_tests',
        ] as $label => $flag) {
            AdaptiveRateLimiter::${$flag} = true;
            try {
                $claimFail = AdaptiveRateLimiter::claim_single_use_key_atomic('affwp_conv_visit', 'fail_' . $label, 3600);
                $this->assertFalse($claimFail['claimed'], "Claim must fail closed on {$label}.");
                $this->assertSame('storage_unavailable', $claimFail['reason']);

                $ticketFail = AdaptiveRateLimiter::store_atomic_ticket('affwp_conv_ticket', 'fail_ticket_' . $label, ['visit_id' => 99], 600);
                $this->assertFalse($ticketFail, "Ticket write must fail closed on {$label}.");

                $velFail = AdaptiveRateLimiter::check_bucket_velocity('auth', '198.51.100.55', 5, 60);
                $this->assertFalse($velFail['allowed'], "Fail-closed auth velocity bucket must block on {$label}.");
            } finally {
                AdaptiveRateLimiter::${$flag} = false;
            }

            $leftoverTmp = glob($rlDir . '/*.tmp.*') ?: [];
            $this->assertSame([], $leftoverTmp, "Zero orphaned temp files may remain after {$label}.");
        }

        // Prior persisted claim and ticket must survive all failed writes completely intact!
        $replay = AdaptiveRateLimiter::claim_single_use_key_atomic('affwp_conv_visit', 'keep_key_1', 3600);
        $this->assertFalse($replay['claimed']);
        $this->assertSame('already_claimed', $replay['reason']);

        $recoveredTicket = AdaptiveRateLimiter::consume_atomic_ticket('affwp_conv_ticket', 'keep_ticket_1');
        $this->assertSame(['visit_id' => 11], $recoveredTicket);
    }

    /**
     * Verify owner-tokenized reserve/commit/release prevents cross-transaction tampering while permitting
     * clean rollback and recovery when a downstream transaction step fails.
     */
    public function test_recoverable_reserve_commit_release_protects_other_transaction_claims(): void {
        $GLOBALS['wp_mock_ext_object_cache'] = false;

        $tx1 = 'tx_alpha_1111';
        $tx2 = 'tx_beta_2222';
        $tx3 = 'tx_gamma_3333';

        // 1) Reserve single-use claim under $tx1; $tx2 cannot overwrite OR release $tx1's claim
        $res1 = AdaptiveRateLimiter::reserve_single_use_key_atomic('affwp_conv_hash', 'hash_abc', $tx1, 3600, 15);
        $this->assertTrue($res1['claimed']);
        $res2 = AdaptiveRateLimiter::reserve_single_use_key_atomic('affwp_conv_hash', 'hash_abc', $tx2, 3600, 15);
        $this->assertFalse($res2['claimed']);
        $this->assertSame('already_claimed', $res2['reason']);
        $this->assertFalse(AdaptiveRateLimiter::release_single_use_key_atomic('affwp_conv_hash', 'hash_abc', $tx2));
        $this->assertFalse(AdaptiveRateLimiter::commit_single_use_key_atomic('affwp_conv_hash', 'hash_abc', $tx2, 3600));

        // 2) Releasing with matching $tx1 frees claim cleanly; then $tx3 can reserve and commit permanently
        $this->assertTrue(AdaptiveRateLimiter::release_single_use_key_atomic('affwp_conv_hash', 'hash_abc', $tx1));
        $res3 = AdaptiveRateLimiter::reserve_single_use_key_atomic('affwp_conv_hash', 'hash_abc', $tx3, 3600, 15);
        $this->assertTrue($res3['claimed']);
        $this->assertTrue(AdaptiveRateLimiter::commit_single_use_key_atomic('affwp_conv_hash', 'hash_abc', $tx3, 3600));

        $afterCommit = AdaptiveRateLimiter::claim_single_use_key_atomic('affwp_conv_hash', 'hash_abc', 3600);
        $this->assertFalse($afterCommit['claimed']);
        $this->assertSame('already_claimed', $afterCommit['reason']);

        // 3) Ticket lease isolation: concurrent $tx2 sees 'in_flight' and cannot release/commit $tx1's lease
        $this->assertTrue(AdaptiveRateLimiter::store_atomic_ticket('affwp_conv_ticket', 'tkt_xyz', ['visit_id' => 55], 600));
        $lease1 = AdaptiveRateLimiter::acquire_atomic_ticket_lease('affwp_conv_ticket', 'tkt_xyz', $tx1, 15);
        $this->assertSame('acquired', $lease1['status']);
        $this->assertSame(['visit_id' => 55], $lease1['payload']);

        $lease2 = AdaptiveRateLimiter::acquire_atomic_ticket_lease('affwp_conv_ticket', 'tkt_xyz', $tx2, 15);
        $this->assertSame('in_flight', $lease2['status']);
        $this->assertFalse(AdaptiveRateLimiter::release_atomic_ticket('affwp_conv_ticket', 'tkt_xyz', $tx2));
        $this->assertFalse(AdaptiveRateLimiter::commit_atomic_ticket('affwp_conv_ticket', 'tkt_xyz', $tx2));

        // Release $tx1 -> $tx3 retries and acquires intact payload -> commit consumes permanently
        $this->assertTrue(AdaptiveRateLimiter::release_atomic_ticket('affwp_conv_ticket', 'tkt_xyz', $tx1));
        $lease3 = AdaptiveRateLimiter::acquire_atomic_ticket_lease('affwp_conv_ticket', 'tkt_xyz', $tx3, 15);
        $this->assertSame('acquired', $lease3['status']);
        $this->assertTrue(AdaptiveRateLimiter::commit_atomic_ticket('affwp_conv_ticket', 'tkt_xyz', $tx3));
        $this->assertSame('missing', AdaptiveRateLimiter::acquire_atomic_ticket_lease('affwp_conv_ticket', 'tkt_xyz', $tx1, 15)['status']);
    }
}
