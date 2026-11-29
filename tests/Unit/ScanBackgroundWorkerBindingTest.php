<?php
declare(strict_types=1);

namespace WebCareProScanner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WebCareProScanner\Scan\ScanBackgroundWorker;
use WebCareProScanner\Scan\ScanLock;

/**
 * ScanBackgroundWorkerBindingTest
 *
 * Verifies that ScanBackgroundWorker::run_background_step() strictly verifies
 * expected_scan_id against the active lock and aborts with scan_id_mismatch if desynchronized.
 */
final class ScanBackgroundWorkerBindingTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        $GLOBALS['wp_mock_options'] = [];
        $GLOBALS['wpdb'] = new \wpdb();
        $GLOBALS['wpdb']->mock_get_var_callback = static fn(string $q) => 1;
        ScanLock::force_release();
    }

    protected function tearDown(): void
    {
        ScanLock::force_release();
        parent::tearDown();
    }

    public function testRejectsWhenExpectedScanIdMismatchesActiveLock(): void
    {
        // Acquire lock for scan #100
        $acquired = ScanLock::acquire(100);
        $this->assertTrue($acquired, 'Should acquire lock for scan 100.');

        // Attempt to run background step expecting scan #101
        $result = ScanBackgroundWorker::run_background_step(true, 101);

        $this->assertFalse($result['success'] ?? true);
        $this->assertSame('scan_id_mismatch', $result['status'] ?? '');
    }

    public function testAcceptsMatchingExpectedScanId(): void
    {
        // Acquire lock for scan #200
        $acquired = ScanLock::acquire(200);
        $this->assertTrue($acquired, 'Should acquire lock for scan 200.');

        // Execute background step expecting scan #200
        // (Even if scan row is not in running status, it passes the scan_id_mismatch check)
        $result = ScanBackgroundWorker::run_background_step(true, 200);

        $this->assertNotSame('scan_id_mismatch', $result['status'] ?? '');
    }

    public function testReschedulesOverdueContinuationAndSelfHealsIdleScan(): void
    {
        update_option('cron', []);
        unset($GLOBALS['wp_mock_transients']);

        // Seed an overdue WP-Cron continuation stuck 3 minutes in the past
        $staleTs = time() - 180;
        wp_schedule_single_event($staleTs, ScanBackgroundWorker::CRON_HOOK);
        $this->assertSame($staleTs, wp_next_scheduled(ScanBackgroundWorker::CRON_HOOK));

        ScanBackgroundWorker::schedule_continuation(5);
        $newTs = wp_next_scheduled(ScanBackgroundWorker::CRON_HOOK);
        $this->assertIsInt($newTs);
        $this->assertGreaterThan(time() - 5, $newTs, 'Stale overdue continuation slot must be replaced with a future timestamp.');

        // Seed active scan lock with idle browser/worker heartbeats -> self-heal must arm continuation
        ScanLock::acquire(305, 'tok_305');
        set_transient('webcareproscan_active_scan_last_browser_touch_305', microtime(true) - 30, 120);
        set_transient('webcareproscan_bg_last_tick_305', microtime(true) - 30, 120);

        $this->assertTrue(ScanBackgroundWorker::maybe_advance_stalled_scan(305));
        $this->assertFalse(ScanBackgroundWorker::maybe_advance_stalled_scan(305), 'Self-heal cooldown must debounce back-to-back status polls.');
    }

    public function testLongRunningScanRecoversLockWithOriginalGenerationTokenAndComputesRealDuration(): void
    {
        unset($GLOBALS['wp_mock_transients']);
        $sixHoursAgoUtc = gmdate('Y-m-d H:i:s', time() - 21600);
        $scanId = 812;

        // Simulate expired start_micro transient (>1 hour old) but recent batch activity 90s ago + queue still present
        set_transient("webcareproscan_scan_last_activity_{$scanId}", time() - 90, 3600);

        $uploads = wp_upload_dir()['basedir'];
        $sDir    = $uploads . '/webcare-pro-security/scan-sessions/' . $scanId;
        if (!is_dir($sDir)) {
            mkdir($sDir, 0755, true);
        }
        file_put_contents($sDir . '/queue.txt', "/var/www/html/wp-config.php\n");
        file_put_contents($sDir . '/meta.json', wp_json_encode([
            'scan_id'         => $scanId,
            'storage_mode'    => 'disk',
            'total_files'     => 100,
            'processed_count' => 80,
            'cursor_offset'   => 0,
            'created_at'      => time() - 21600,
        ]));

        // Simulate expired ScanLock on a 6-hour-old running scan
        $row = [
            'id'               => $scanId,
            'status'           => 'running',
            'generation_token' => 'gen_tok_812',
            'scan_target'      => 'full',
            'trigger_type'     => 'manual',
            'total_files'      => 100,
            'scanned_files'    => 80,
            'issues_found'     => 0,
            'created_at'       => $sixHoursAgoUtc,
            'created_at_gmt'   => $sixHoursAgoUtc,
            'started_at'       => $sixHoursAgoUtc,
        ];

        $wpdbMock = new class($row) extends \wpdb {
            private array $scanRow;
            public function __construct(array $scanRow) {
                $this->scanRow = $scanRow;
                $this->mock_get_var_callback = static fn(string $q) => 1;
            }
            public function get_results(string $query, string $output = 'OBJECT') {
                $this->queries[] = $query;
                return str_contains($query, "status = 'running'") ? [$this->scanRow] : [];
            }
            public function get_row(string $query, string $output = 'OBJECT') {
                $this->queries[] = $query;
                return str_contains($query, 'WHERE id =') ? $this->scanRow : null;
            }
        };
        $GLOBALS['wpdb'] = $wpdbMock;

        try {
            $resp = \WebCareProScanner\Api\Controllers\ScanController::get_active_scan(new \WP_REST_Request('GET', '/webcare-pro-security/v1/scan/active'));
            $data = $resp instanceof \WP_REST_Response ? $resp->get_data() : (array) $resp;
            $this->assertTrue($data['is_running'] ?? false, 'Active 6-hour scan with recent activity must be recovered rather than killed as interrupted.');
            $this->assertSame('gen_tok_812', $data['lease_token'] ?? '', 'Lock recovery must preserve the DB generation_token.');

            // Also verify ScanInterruptionForensics computes ~21600s instead of 1s when start_micro transient is missing
            $forensics = \WebCareProScanner\Scan\ScanInterruptionForensics::record($scanId, \WebCareProScanner\Scan\ScanInterruptionForensics::REASON_STALE_HEARTBEAT);
            $this->assertGreaterThan(20000, $forensics['elapsed_seconds'] ?? 0);
        } finally {
            @unlink($sDir . '/queue.txt');
            @unlink($sDir . '/meta.json');
            @rmdir($sDir);
            ScanLock::force_release();
            delete_option('webcareproscan_interruption_' . $scanId);
        }
    }

    public function testFailedAdvisoryLockAcquisitionDoesNotInterruptHealthyScanWithinRecoveryWindow(): void
    {
        unset($GLOBALS['wp_mock_transients']);
        $scanId = 901;
        $recentUtc = gmdate('Y-m-d H:i:s', time() - 30);
        set_transient("webcareproscan_scan_last_activity_{$scanId}", time() - 20, 3600);

        $row = [
            'id'               => $scanId,
            'status'           => 'running',
            'generation_token' => 'gen_tok_901',
            'scan_target'      => 'full',
            'trigger_type'     => 'manual',
            'total_files'      => 500,
            'scanned_files'    => 250,
            'issues_found'     => 0,
            'created_at'       => $recentUtc,
            'created_at_gmt'   => $recentUtc,
            'started_at'       => $recentUtc,
        ];

        // Advisory GET_LOCK fails (returns 0) -> ScanLock::acquire() fails transiently
        $wpdbMock = new class($row) extends \wpdb {
            public array $rowState;
            public function __construct(array $row) {
                $this->rowState = $row;
                $this->mock_get_var_callback = static fn(string $q) => 0;
            }
            public function get_results(string $query, string $output = 'OBJECT') {
                $this->queries[] = $query;
                return str_contains($query, "status = 'running'") ? [$this->rowState] : [];
            }
            public function get_row(string $query, string $output = 'OBJECT') {
                $this->queries[] = $query;
                return str_contains($query, 'WHERE id =') ? $this->rowState : null;
            }
            public function update(string $table, array $data, array $where, ?array $format = null, ?array $where_format = null) {
                $this->queries[] = "UPDATE {$table}";
                $this->rowState = array_merge($this->rowState, $data);
                return 1;
            }
        };
        $GLOBALS['wpdb'] = $wpdbMock;

        $resp = \WebCareProScanner\Api\Controllers\ScanController::get_active_scan(new \WP_REST_Request('GET', '/webcare-pro-security/v1/scan/active'));
        $data = $resp instanceof \WP_REST_Response ? $resp->get_data() : (array) $resp;

        $this->assertFalse($data['is_running'] ?? true);
        $this->assertSame('running', $wpdbMock->rowState['status'], 'Transient ScanLock::acquire() failure inside recovery window must NOT mark scan interrupted.');
        $this->assertNull(get_option('webcareproscan_interruption_' . $scanId, null), 'Must not write interruption forensics when scan is still within recovery window.');
    }

    public function testConcurrentLockAcquisitionDuringFailedRecoveryReturnsActiveStateWithoutInterrupting(): void
    {
        unset($GLOBALS['wp_mock_transients']);
        $scanId = 902;
        $recentUtc = gmdate('Y-m-d H:i:s', time() - 30);
        set_transient("webcareproscan_scan_last_activity_{$scanId}", time() - 15, 3600);

        $row = [
            'id'               => $scanId,
            'status'           => 'running',
            'generation_token' => 'concurrent_tok_902',
            'scan_target'      => 'full',
            'trigger_type'     => 'manual',
            'total_files'      => 500,
            'scanned_files'    => 300,
            'issues_found'     => 0,
            'created_at'       => $recentUtc,
            'created_at_gmt'   => $recentUtc,
            'started_at'       => $recentUtc,
        ];

        $wpdbMock = new class($row, $scanId) extends \wpdb {
            public array $rowState;
            private int $scanId;
            private int $getVarCalls = 0;
            public function __construct(array $row, int $scanId) {
                $this->rowState = $row;
                $this->scanId   = $scanId;
                $this->mock_get_var_callback = function (string $q) {
                    $this->getVarCalls++;
                    // Simulate another worker winning ScanLock right as GET_LOCK contention happens
                    if (str_contains($q, 'GET_LOCK')) {
                        update_option(ScanLock::LOCK_OPTION, [
                            'scan_id'     => $this->scanId,
                            'time'        => time(),
                            'lease_token' => 'concurrent_tok_902',
                        ]);
                        return 0;
                    }
                    return 1;
                };
            }
            public function get_results(string $query, string $output = 'OBJECT') {
                $this->queries[] = $query;
                return str_contains($query, "status = 'running'") ? [$this->rowState] : [];
            }
            public function get_row(string $query, string $output = 'OBJECT') {
                $this->queries[] = $query;
                return str_contains($query, 'WHERE id =') ? $this->rowState : null;
            }
        };
        $GLOBALS['wpdb'] = $wpdbMock;

        try {
            $resp = \WebCareProScanner\Api\Controllers\ScanController::get_active_scan(new \WP_REST_Request('GET', '/webcare-pro-security/v1/scan/active'));
            $data = $resp instanceof \WP_REST_Response ? $resp->get_data() : (array) $resp;

            $this->assertTrue($data['is_running'] ?? false, 'Re-reading concurrent lock acquisition must recover active scan state.');
            $this->assertSame($scanId, $data['scan_id'] ?? 0);
            $this->assertSame('concurrent_tok_902', $data['lease_token'] ?? '');
            $this->assertSame('running', $wpdbMock->rowState['status']);
            $this->assertNull(get_option('webcareproscan_interruption_' . $scanId, null));
        } finally {
            delete_option(ScanLock::LOCK_OPTION);
        }
    }

    public function testConcurrentlyCompletedScanIsNotOverwrittenByStaleWatchdogCas(): void
    {
        unset($GLOBALS['wp_mock_transients']);
        $scanId   = 903;
        $staleUtc = gmdate('Y-m-d H:i:s', time() - 3600);

        $initialRow = [
            'id'               => $scanId,
            'status'           => 'running',
            'generation_token' => 'tok_903',
            'scan_target'      => 'full',
            'trigger_type'     => 'manual',
            'total_files'      => 100,
            'scanned_files'    => 100,
            'issues_found'     => 0,
            'created_at'       => $staleUtc,
            'created_at_gmt'   => $staleUtc,
            'started_at'       => $staleUtc,
        ];

        $wpdbMock = new class($initialRow) extends \wpdb {
            public array $rowState;
            public int $getRowCalls = 0;
            public function __construct(array $row) {
                $this->rowState = $row;
                $this->mock_get_var_callback = static fn(string $q) => 1;
            }
            public function get_results(string $query, string $output = 'OBJECT') {
                $this->queries[] = $query;
                return str_contains($query, "status = 'running'") ? [$this->rowState] : [];
            }
            public function get_row(string $query, string $output = 'OBJECT') {
                $this->queries[] = $query;
                $this->getRowCalls++;
                if (str_contains($query, 'WHERE id =')) {
                    // Simulate another worker completing the scan right before watchdog revalidation!
                    $this->rowState['status'] = 'completed';
                    return $this->rowState;
                }
                return null;
            }
            public function query(string $query) {
                $this->queries[] = $query;
                if (str_contains($query, "status = 'interrupted'")) {
                    // Enforce SQL CAS: WHERE status = 'running' AND generation_token = '...'
                    if ($this->rowState['status'] === 'running' && str_contains($query, $this->rowState['generation_token'])) {
                        $this->rowState['status'] = 'interrupted';
                        return 1;
                    }
                    return 0;
                }
                return parent::query($query);
            }
        };
        $GLOBALS['wpdb'] = $wpdbMock;

        $resp = \WebCareProScanner\Api\Controllers\ScanController::get_active_scan(new \WP_REST_Request('GET', '/webcare-pro-security/v1/scan/active'));
        $data = $resp instanceof \WP_REST_Response ? $resp->get_data() : (array) $resp;

        $this->assertFalse($data['is_running'] ?? true);
        $this->assertSame('completed', $wpdbMock->rowState['status'], 'Concurrently completed scan must remain completed.');
        $this->assertNull(get_option('webcareproscan_interruption_' . $scanId, null), 'Must not write interruption record for completed scan.');

        // Also directly test ScanInterruptionForensics CAS guard with stale token or completed row
        $casRes = \WebCareProScanner\Scan\ScanInterruptionForensics::record($scanId, \WebCareProScanner\Scan\ScanInterruptionForensics::REASON_STALE_HEARTBEAT, [
            'expected_generation_token' => 'tok_903',
            'require_cas_transition'    => true,
        ]);
        $this->assertSame([], $casRes, 'CAS forensics transition must abort cleanly when row is no longer running.');
        $this->assertSame('completed', $wpdbMock->rowState['status']);
    }

    public function testRecoveringNewestScanDoesNotInterruptSecondaryWithinWindowRow(): void
    {
        unset($GLOBALS['wp_mock_transients']);
        $recentUtc = gmdate('Y-m-d H:i:s', time() - 30);
        set_transient('webcareproscan_scan_last_activity_905', time() - 10, 3600);
        set_transient('webcareproscan_scan_last_activity_904', time() - 20, 3600);

        $rows = [
            905 => [
                'id'               => 905,
                'status'           => 'running',
                'generation_token' => 'tok_905',
                'scan_target'      => 'full',
                'trigger_type'     => 'manual',
                'total_files'      => 100,
                'scanned_files'    => 10,
                'issues_found'     => 0,
                'created_at'       => $recentUtc,
                'created_at_gmt'   => $recentUtc,
                'started_at'       => $recentUtc,
            ],
            904 => [
                'id'               => 904,
                'status'           => 'running',
                'generation_token' => 'tok_904',
                'scan_target'      => 'full',
                'trigger_type'     => 'manual',
                'total_files'      => 100,
                'scanned_files'    => 50,
                'issues_found'     => 0,
                'created_at'       => $recentUtc,
                'created_at_gmt'   => $recentUtc,
                'started_at'       => $recentUtc,
            ],
        ];

        $wpdbMock = new class($rows) extends \wpdb {
            public array $rows;
            public function __construct(array $rows) {
                $this->rows = $rows;
                $this->mock_get_var_callback = static fn(string $q) => 1;
            }
            public function get_results(string $query, string $output = 'OBJECT') {
                $this->queries[] = $query;
                return str_contains($query, "status = 'running'") ? array_values($this->rows) : [];
            }
            public function get_row(string $query, string $output = 'OBJECT') {
                $this->queries[] = $query;
                if (preg_match('/WHERE id = (\d+)/', $query, $m) && isset($this->rows[(int) $m[1]])) {
                    return $this->rows[(int) $m[1]];
                }
                return null;
            }
        };
        $GLOBALS['wpdb'] = $wpdbMock;

        try {
            $resp = \WebCareProScanner\Api\Controllers\ScanController::get_active_scan(new \WP_REST_Request('GET', '/webcare-pro-security/v1/scan/active'));
            $data = $resp instanceof \WP_REST_Response ? $resp->get_data() : (array) $resp;

            $this->assertTrue($data['is_running'] ?? false);
            $this->assertSame(905, $data['scan_id'] ?? 0);
            $this->assertNull(get_option('webcareproscan_interruption_904', null), 'Secondary within-window scan must not be blindly interrupted just because primary scan recovered.');
        } finally {
            ScanLock::force_release();
        }
    }

    public function testWatchdogCasIdempotencyManualAbortCompatibilityAndForensicsFallback(): void
    {
        unset($GLOBALS['wp_mock_transients']);
        $staleUtc = gmdate('Y-m-d H:i:s', time() - 3600);

        $rows = [
            906 => [
                'id'               => 906,
                'status'           => 'running',
                'generation_token' => 'tok_906',
                'scan_target'      => 'full',
                'trigger_type'     => 'manual',
                'total_files'      => 100,
                'scanned_files'    => 10,
                'issues_found'     => 0,
                'created_at'       => $staleUtc,
                'created_at_gmt'   => $staleUtc,
                'started_at'       => $staleUtc,
                'duration'         => 3600,
            ],
            907 => [
                'id'               => 907,
                'status'           => 'aborted',
                'generation_token' => 'tok_907',
                'scan_target'      => 'full',
                'trigger_type'     => 'manual',
                'total_files'      => 100,
                'scanned_files'    => 40,
                'issues_found'     => 0,
                'created_at'       => $staleUtc,
                'created_at_gmt'   => $staleUtc,
                'started_at'       => $staleUtc,
                'duration'         => 120,
            ],
            908 => [
                'id'               => 908,
                'status'           => 'interrupted',
                'generation_token' => 'tok_908',
                'scan_target'      => 'full',
                'trigger_type'     => 'manual',
                'total_files'      => 200,
                'scanned_files'    => 120,
                'issues_found'     => 0,
                'created_at'       => $staleUtc,
                'created_at_gmt'   => $staleUtc,
                'started_at'       => $staleUtc,
                'duration'         => 950,
            ],
        ];

        $wpdbMock = new class($rows) extends \wpdb {
            public array $rows;
            public int $casTransitions = 0;
            public function __construct(array $rows) {
                $this->rows = $rows;
                $this->mock_get_var_callback = static fn(string $q) => 1;
            }
            public function get_row(string $query, string $output = 'OBJECT') {
                $this->queries[] = $query;
                if (preg_match('/WHERE id = (\d+)/', $query, $m) && isset($this->rows[(int) $m[1]])) {
                    return $this->rows[(int) $m[1]];
                }
                return null;
            }
            public function query(string $query) {
                $this->queries[] = $query;
                if (preg_match("/SET status = 'interrupted'.*WHERE id = (\d+) AND status = 'running' AND generation_token = '([^']+)'/s", $query, $m)) {
                    $id  = (int) $m[1];
                    $tok = $m[2];
                    if (isset($this->rows[$id]) && $this->rows[$id]['status'] === 'running' && $this->rows[$id]['generation_token'] === $tok) {
                        $this->rows[$id]['status'] = 'interrupted';
                        $this->casTransitions++;
                        return 1;
                    }
                    return 0;
                }
                return parent::query($query);
            }
        };
        $GLOBALS['wpdb'] = $wpdbMock;

        // 1. First CAS interruption succeeds once; repeated invocation on now-interrupted row is an idempotent no-op
        $first = \WebCareProScanner\Scan\ScanInterruptionForensics::record(906, \WebCareProScanner\Scan\ScanInterruptionForensics::REASON_STALE_HEARTBEAT, [
            'expected_generation_token' => 'tok_906',
            'require_cas_transition'    => true,
        ]);
        $second = \WebCareProScanner\Scan\ScanInterruptionForensics::record(906, \WebCareProScanner\Scan\ScanInterruptionForensics::REASON_STALE_HEARTBEAT, [
            'expected_generation_token' => 'tok_906',
            'require_cas_transition'    => true,
        ]);
        $this->assertSame('interrupted', $wpdbMock->rows[906]['status']);
        $this->assertNotEmpty($first);
        $this->assertSame([], $second);
        $this->assertSame(1, $wpdbMock->casTransitions);

        // 2. Manual abort compatibility: writes dossier option without overwriting DB status away from 'aborted'
        $manual = \WebCareProScanner\Scan\ScanInterruptionForensics::record(907, \WebCareProScanner\Scan\ScanInterruptionForensics::REASON_MANUAL_ABORT, [
            'last_file' => 'wp-content/index.php',
        ]);
        $this->assertSame(\WebCareProScanner\Scan\ScanInterruptionForensics::REASON_MANUAL_ABORT, $manual['reason_code'] ?? '');
        $this->assertSame('aborted', $wpdbMock->rows[907]['status']);

        // 3. Fallback retrieval in ScanInterruptionForensics::get() when stored option is absent executes with zero undefined variables
        delete_option(\WebCareProScanner\Scan\ScanInterruptionForensics::OPTION_PREFIX . 908);
        $deduced = \WebCareProScanner\Scan\ScanInterruptionForensics::get(908);
        $this->assertIsArray($deduced);
        $this->assertSame(\WebCareProScanner\Scan\ScanInterruptionForensics::REASON_STALE_HEARTBEAT, $deduced['reason_code'] ?? '');
        $this->assertSame(120, $deduced['scanned_files'] ?? 0);

        delete_option(\WebCareProScanner\Scan\ScanInterruptionForensics::OPTION_PREFIX . 906);
        delete_option(\WebCareProScanner\Scan\ScanInterruptionForensics::OPTION_PREFIX . 907);
    }

    public function test_cas_interruption_requires_explicit_expected_generation_token(): void {
        $staleUtc = gmdate('Y-m-d H:i:s', time() - 2400);
        $rows = [
            909 => [
                'id'               => 909,
                'status'           => 'running',
                'scan_target'      => 'full',
                'total_files'      => 200,
                'scanned_files'    => 45,
                'generation_token' => 'tok_909',
                'created_at_gmt'   => $staleUtc,
                'started_at'       => $staleUtc,
                'duration'         => 0,
            ],
            910 => [
                'id'               => 910,
                'status'           => 'running',
                'scan_target'      => 'full',
                'total_files'      => 150,
                'scanned_files'    => 30,
                'generation_token' => '',
                'created_at_gmt'   => $staleUtc,
                'started_at'       => $staleUtc,
                'duration'         => 0,
            ],
        ];

        $wpdbMock = new class($rows) extends \wpdb {
            public array $rows;
            public int $casTransitions = 0;
            public function __construct(array $rows) {
                $this->rows = $rows;
                $this->mock_get_var_callback = static fn(string $q) => 1;
            }
            public function get_row(string $query, string $output = 'OBJECT') {
                $this->queries[] = $query;
                if (preg_match('/WHERE id = (\d+)/', $query, $m) && isset($this->rows[(int) $m[1]])) {
                    return $this->rows[(int) $m[1]];
                }
                return null;
            }
            public function query(string $query) {
                $this->queries[] = $query;
                if (preg_match("/SET status = 'interrupted'.*WHERE id = (\d+) AND status = 'running' AND \(generation_token IS NULL OR generation_token = ''\)/s", $query, $m)) {
                    $id = (int) $m[1];
                    $tok = (string) ($this->rows[$id]['generation_token'] ?? '');
                    if (isset($this->rows[$id]) && $this->rows[$id]['status'] === 'running' && $tok === '') {
                        $this->rows[$id]['status'] = 'interrupted';
                        $this->casTransitions++;
                        return 1;
                    }
                    return 0;
                }
                if (preg_match("/SET status = 'interrupted'.*WHERE id = (\d+) AND status = 'running'/s", $query)) {
                    $this->casTransitions++;
                    return 1;
                }
                return parent::query($query);
            }
        };
        $GLOBALS['wpdb'] = $wpdbMock;

        delete_option(\WebCareProScanner\Scan\ScanInterruptionForensics::OPTION_PREFIX . 909);
        delete_option(\WebCareProScanner\Scan\ScanInterruptionForensics::OPTION_PREFIX . 910);

        $beforeMailCount = isset($GLOBALS['webcare_test_sent_mails']) && is_array($GLOBALS['webcare_test_sent_mails'])
            ? count($GLOBALS['webcare_test_sent_mails'])
            : 0;

        // Omitted expected_generation_token must fail closed: return [], leave DB running, persist no dossier, send no notification
        $omitted = \WebCareProScanner\Scan\ScanInterruptionForensics::record(909, \WebCareProScanner\Scan\ScanInterruptionForensics::REASON_STALE_HEARTBEAT, [
            'require_cas_transition' => true,
        ]);
        $explicitNull = \WebCareProScanner\Scan\ScanInterruptionForensics::record(909, \WebCareProScanner\Scan\ScanInterruptionForensics::REASON_STALE_HEARTBEAT, [
            'require_cas_transition'    => true,
            'expected_generation_token' => null,
        ]);

        $this->assertSame([], $omitted);
        $this->assertSame([], $explicitNull);
        $this->assertSame('running', $wpdbMock->rows[909]['status']);
        $this->assertSame(0, $wpdbMock->casTransitions);
        $this->assertNull(get_option(\WebCareProScanner\Scan\ScanInterruptionForensics::OPTION_PREFIX . 909, null));
        $updateQueriesFor909 = array_filter($wpdbMock->queries, static fn(string $q): bool => str_contains($q, "SET status = 'interrupted'") && str_contains($q, '909'));
        $this->assertSame([], $updateQueriesFor909);

        if (isset($GLOBALS['webcare_test_sent_mails']) && is_array($GLOBALS['webcare_test_sent_mails'])) {
            $this->assertCount($beforeMailCount, $GLOBALS['webcare_test_sent_mails']);
        }

        // Explicitly empty string token matches only NULL / '' token via strict CAS predicate
        $emptyTokenRes = \WebCareProScanner\Scan\ScanInterruptionForensics::record(910, \WebCareProScanner\Scan\ScanInterruptionForensics::REASON_STALE_HEARTBEAT, [
            'require_cas_transition'    => true,
            'expected_generation_token' => '',
        ]);
        $this->assertNotEmpty($emptyTokenRes);
        $this->assertSame('interrupted', $wpdbMock->rows[910]['status']);
        $this->assertSame(1, $wpdbMock->casTransitions);
        $emptySql = array_values(array_filter($wpdbMock->queries, static fn(string $q): bool => str_contains($q, "(generation_token IS NULL OR generation_token = '')")));
        $this->assertNotEmpty($emptySql);

        delete_option(\WebCareProScanner\Scan\ScanInterruptionForensics::OPTION_PREFIX . 910);
    }

    public function test_scan_execution_trace_and_abort_forensics_preserve_aborted_status_and_timeline(): void {
        $scanId = 911;
        $orphanId = 912;
        $fallbackAbortedId = 913;
        \WebCareProScanner\Scan\ScanExecutionTrace::delete($scanId);
        \WebCareProScanner\Scan\ScanExecutionTrace::delete($orphanId);
        \WebCareProScanner\Scan\ScanExecutionTrace::delete($fallbackAbortedId);
        delete_option(\WebCareProScanner\Scan\ScanInterruptionForensics::OPTION_PREFIX . $scanId);
        delete_option(\WebCareProScanner\Scan\ScanInterruptionForensics::OPTION_PREFIX . $orphanId);
        delete_option(\WebCareProScanner\Scan\ScanInterruptionForensics::OPTION_PREFIX . $fallbackAbortedId);

        // 1. Flight recorder ring-buffer clamps cleanly to MAX_EVENTS (25)
        for ($i = 1; $i <= 30; $i++) {
            \WebCareProScanner\Scan\ScanExecutionTrace::log(
                $scanId,
                'tick_' . $i,
                'Event #' . $i,
                ['step' => $i, 'http_status' => 200]
            );
        }
        $trace = \WebCareProScanner\Scan\ScanExecutionTrace::get($scanId);
        $this->assertCount(\WebCareProScanner\Scan\ScanExecutionTrace::MAX_EVENTS, $trace);
        $this->assertSame('tick_6', $trace[0]['event'] ?? '');
        $this->assertSame('tick_30', $trace[count($trace) - 1]['event'] ?? '');

        // 2. Actor context captures structured metadata without leaking raw IPs or query secrets/nonces
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $_SERVER['REQUEST_URI']    = '/wp-json/webcare-pro-security/v1/scan/abort?_wpnonce=secret123&token=tok';
        $actor = \WebCareProScanner\Scan\ScanExecutionTrace::capture_actor_context('rest_abort');
        $this->assertSame('rest_abort', $actor['source'] ?? '');
        $this->assertSame('POST', $actor['request_method'] ?? '');
        $this->assertSame('/wp-json/webcare-pro-security/v1/scan/abort', $actor['request_uri'] ?? '');
        $this->assertStringNotContainsString('secret123', (string) ($actor['request_uri'] ?? ''));
        $this->assertArrayNotHasKey('ip', $actor);

        $staleUtc = gmdate('Y-m-d H:i:s', time() - 300);
        $rows = [
            $scanId => [
                'id'               => $scanId,
                'status'           => 'aborted',
                'generation_token' => 'tok_911',
                'scan_target'      => 'full',
                'trigger_type'     => 'manual',
                'total_files'      => 1000,
                'scanned_files'    => 250,
                'issues_found'     => 0,
                'created_at'       => $staleUtc,
                'created_at_gmt'   => $staleUtc,
                'started_at'       => $staleUtc,
                'duration'         => 18,
            ],
            $orphanId => [
                'id'               => $orphanId,
                'status'           => 'aborted',
                'generation_token' => 'tok_912',
                'scan_target'      => 'full',
                'trigger_type'     => 'manual',
                'total_files'      => 800,
                'scanned_files'    => 100,
                'issues_found'     => 0,
                'created_at'       => $staleUtc,
                'created_at_gmt'   => $staleUtc,
                'started_at'       => $staleUtc,
                'duration'         => 12,
            ],
            $fallbackAbortedId => [
                'id'               => $fallbackAbortedId,
                'status'           => 'aborted',
                'generation_token' => 'tok_913',
                'scan_target'      => 'plugins_themes',
                'trigger_type'     => 'manual',
                'total_files'      => 500,
                'scanned_files'    => 10,
                'issues_found'     => 0,
                'created_at'       => $staleUtc,
                'created_at_gmt'   => $staleUtc,
                'started_at'       => $staleUtc,
                'duration'         => 245,
            ],
        ];
        $GLOBALS['wpdb'] = new class($rows) extends \wpdb {
            public array $rows;
            public function __construct(array $rows) {
                $this->rows = $rows;
                $this->mock_get_var_callback = static fn(string $q) => 1;
            }
            public function get_row(string $query, string $output = 'OBJECT') {
                $this->queries[] = $query;
                if (preg_match('/WHERE id = (\d+)/', $query, $m) && isset($this->rows[(int) $m[1]])) {
                    return $this->rows[(int) $m[1]];
                }
                return null;
            }
            public function update(string $table, array $data, array $where, $format = null, $where_format = null) {
                $id = (int) ($where['id'] ?? 0);
                if ($id > 0 && isset($this->rows[$id])) {
                    foreach ($data as $k => $v) {
                        $this->rows[$id][$k] = $v;
                    }
                    return 1;
                }
                return 0;
            }
        };

        // 3. Cancelled cleanup & orphan abort dossiers preserve 'aborted' DB status and embed actor + execution_trace
        $cleanupDossier = \WebCareProScanner\Scan\ScanInterruptionForensics::record(
            $scanId,
            \WebCareProScanner\Scan\ScanInterruptionForensics::REASON_CANCELLED_CLEANUP,
            ['abort_actor' => $actor]
        );
        $this->assertSame('aborted', $GLOBALS['wpdb']->rows[$scanId]['status']);
        $this->assertSame(\WebCareProScanner\Scan\ScanInterruptionForensics::REASON_CANCELLED_CLEANUP, $cleanupDossier['reason_code'] ?? '');
        $this->assertSame('rest_abort', $cleanupDossier['abort_actor']['source'] ?? '');
        $this->assertCount(\WebCareProScanner\Scan\ScanExecutionTrace::MAX_EVENTS, $cleanupDossier['execution_trace'] ?? []);

        $orphanDossier = \WebCareProScanner\Scan\ScanInterruptionForensics::record(
            $orphanId,
            \WebCareProScanner\Scan\ScanInterruptionForensics::REASON_ORPHAN_ABORT,
            ['abort_actor' => $actor]
        );
        $this->assertSame('aborted', $GLOBALS['wpdb']->rows[$orphanId]['status']);
        $this->assertSame(\WebCareProScanner\Scan\ScanInterruptionForensics::REASON_ORPHAN_ABORT, $orphanDossier['reason_code'] ?? '');

        // 4. Fallback retrieval in get() synthesizes an abort dossier + live execution_trace when option is absent
        \WebCareProScanner\Scan\ScanExecutionTrace::log($fallbackAbortedId, 'loopback_http_error', 'HTTP 403 from Cloudflare', ['http_status' => 403]);
        $fallbackDossier = \WebCareProScanner\Scan\ScanInterruptionForensics::get($fallbackAbortedId);
        $this->assertIsArray($fallbackDossier);
        $this->assertSame(\WebCareProScanner\Scan\ScanInterruptionForensics::REASON_ORPHAN_ABORT, $fallbackDossier['reason_code'] ?? '');
        $this->assertCount(1, $fallbackDossier['execution_trace'] ?? []);
        $this->assertSame('loopback_http_error', $fallbackDossier['execution_trace'][0]['event'] ?? '');

        \WebCareProScanner\Scan\ScanExecutionTrace::delete($scanId);
        $this->assertSame([], \WebCareProScanner\Scan\ScanExecutionTrace::get($scanId));
        \WebCareProScanner\Scan\ScanInterruptionForensics::delete($fallbackAbortedId);
        $this->assertSame([], \WebCareProScanner\Scan\ScanExecutionTrace::get($fallbackAbortedId));
        delete_option(\WebCareProScanner\Scan\ScanInterruptionForensics::OPTION_PREFIX . $scanId);
        delete_option(\WebCareProScanner\Scan\ScanInterruptionForensics::OPTION_PREFIX . $orphanId);
    }

    public function test_handoff_supersedes_recent_browser_touch_and_exempts_signed_bg_tick_waf(): void {
        $scanId = 914;
        $token = 'tok_914';
        $origWpdb = $GLOBALS['wpdb'] ?? null;
        $origSettings = get_option('webcareproscan_settings', null);
        delete_transient("webcareproscan_active_scan_last_browser_touch_{$scanId}");
        delete_transient("webcareproscan_bg_handoff_at_{$scanId}");

        try {
            // Acquire active scan lock with a real lease token
            ScanLock::force_release($scanId);
            $this->assertTrue(ScanLock::acquire($scanId, $token));
            $now = microtime(true);
            set_transient("webcareproscan_active_scan_last_browser_touch_{$scanId}", $now, 120);

            $GLOBALS['wpdb'] = new class($scanId, $token) extends \wpdb {
                public string $options = 'wp_options';
                public string $users = 'wp_users';
                public string $usermeta = 'wp_usermeta';
                public string $posts = 'wp_posts';
                public string $postmeta = 'wp_postmeta';
                public string $comments = 'wp_comments';
                public array $row;
                public function __construct(int $id, string $tok) {
                    $this->row = [
                        'id'               => $id,
                        'status'           => 'running',
                        'generation_token' => $tok,
                        'scan_target'      => 'full',
                        'total_files'      => 100,
                        'scanned_files'    => 10,
                    ];
                    $this->mock_get_var_callback = static fn(string $q) => 1;
                }
                public function get_row(string $query, string $output = 'OBJECT') {
                    return $this->row;
                }
            };

            // 1. Without handoff, a fresh browser touch defers background worker cleanly
            $deferred = ScanBackgroundWorker::run_background_step(false, $scanId);
            $this->assertSame('skipped', $deferred['status'] ?? '');

            // 2. Graceful handoff keeps browser touch intact; unload handoff records handoff_at and clears touch
            $gracefulReq = new \WP_REST_Request('POST', '/webcare-pro-security/v1/scan/handoff');
            $gracefulReq->set_param('scan_id', $scanId);
            $gracefulReq->set_param('graceful', true);
            $gRes = \WebCareProScanner\Api\Controllers\ScanController::handoff_to_background($gracefulReq);
            $gData = $gRes instanceof \WP_REST_Response ? $gRes->get_data() : (array) $gRes;
            $this->assertTrue($gData['graceful'] ?? false);
            $this->assertNotFalse(get_transient("webcareproscan_active_scan_last_browser_touch_{$scanId}"));

            $unloadReq = new \WP_REST_Request('POST', '/webcare-pro-security/v1/scan/handoff');
            $unloadReq->set_param('scan_id', $scanId);
            $unloadReq->set_param('graceful', false);
            $uRes = \WebCareProScanner\Api\Controllers\ScanController::handoff_to_background($unloadReq);
            $uData = $uRes instanceof \WP_REST_Response ? $uRes->get_data() : (array) $uRes;
            $this->assertFalse($uData['graceful'] ?? true);
            $this->assertFalse(get_transient("webcareproscan_active_scan_last_browser_touch_{$scanId}"));
            $handoffTs = (float) get_transient("webcareproscan_bg_handoff_at_{$scanId}");
            $this->assertGreaterThan(0.0, $handoffTs);

            // Even if a stale closing browser batch wrote an older last_touch <= handoff_at, worker is NOT deferred
            set_transient("webcareproscan_active_scan_last_browser_touch_{$scanId}", $handoffTs - 0.5, 120);
            $resAfterHandoff = ScanBackgroundWorker::run_background_step(false, $scanId);
            $this->assertNotSame('Browser tab is actively driving scan batches.', $resAfterHandoff['summary'] ?? '');

            // 3. AuthAndAjaxSurfaceEvaluator exempts ONLY cryptographically valid, fresh signed webcare_scan_bg_tick tokens
            $GLOBALS['wpdb'] = $origWpdb;
            update_option('webcareproscan_settings', [
                'waf_enabled'                  => true,
                'waf_mode'                     => 'enabled',
                'waf_limit_admin_ajax'         => true,
                'waf_admin_ajax_limit_per_min' => 0,
                'waf_guest_ajax_policy'        => 'block',
            ]);
            \WebCareProScanner\System\SettingsManager::reset_settings_cache();

            $validSignedToken = ScanBackgroundWorker::build_loopback_token($scanId, true);
            $this->assertIsString($validSignedToken);
            $this->assertNotSame('', $validSignedToken);

            $evaluator = new \WebCareProScanner\Firewall\Evaluators\AuthAndAjaxSurfaceEvaluator();
            $ctx = new \WebCareProScanner\Contracts\RequestContext();
            $ctx->ip = '203.0.113.55';
            $ctx->method = 'POST';
            $ctx->uri = '/wp-admin/admin-ajax.php';
            $ctx->cleanUri = '/wp-admin/admin-ajax.php';
            $ctx->formParams = [
                'action' => ScanBackgroundWorker::AJAX_ACTION,
                'token'  => $validSignedToken,
            ];
            $ctx->headers = ['X-WebCare-Loopback' => '1'];
            $ctx->userAgent = 'WordPress/7.0';

            // 3a. Genuine fresh signed token passes WAF without consuming nonce prematurely
            $this->assertNull($evaluator->evaluate_runtime_request($ctx));

            // Negative test cases: malformed, invalid-HMAC, expired, and already-consumed tokens MUST NOT bypass WAF
            // 3b. Shape-only garbage token with colon is rejected/rate-limited by WAF
            $garbageCtx = clone $ctx;
            $garbageCtx->formParams = [
                'action' => ScanBackgroundWorker::AJAX_ACTION,
                'token'  => 'garbage:1',
            ];
            $this->assertNotNull($evaluator->evaluate_runtime_request($garbageCtx));

            // 3c. Five-part token with invalid HMAC signature is rejected/rate-limited by WAF
            $forgedCtx = clone $ctx;
            $forgedCtx->formParams = [
                'action' => ScanBackgroundWorker::AJAX_ACTION,
                'token'  => "{$scanId}:" . time() . ':forgednonce123:1:' . str_repeat('a', 64),
            ];
            $this->assertNotNull($evaluator->evaluate_runtime_request($forgedCtx));
            $this->assertTrue(is_wp_error(ScanBackgroundWorker::verify_loopback_token($forgedCtx->formParams['token'], true)));

            // 3d. Expired token outside 300s drift window fails verification (even with valid HMAC) & WAF blocks it
            $salt = \WebCareProScanner\Security\SecretVault::get_key();
            $expiredTs = time() - 600;
            $expiredSig = hash_hmac('sha256', "scan_tick|{$scanId}|{$expiredTs}|expirednonce|1", $salt);
            $expiredCtx = clone $ctx;
            $expiredCtx->formParams = [
                'action' => ScanBackgroundWorker::AJAX_ACTION,
                'token'  => "{$scanId}:{$expiredTs}:expirednonce:1:{$expiredSig}",
            ];
            $this->assertNotNull($evaluator->evaluate_runtime_request($expiredCtx));

            // 3e. Non-loopback arbitrary guest action remains rate-limited
            $otherCtx = clone $ctx;
            $otherCtx->formParams = ['action' => 'arbitrary_probe_action'];
            $this->assertNotNull($evaluator->evaluate_runtime_request($otherCtx));

            // 3f. Also verify evaluate_guest_action_matrix independently when burst rate limiter is off
            update_option('webcareproscan_settings', [
                'waf_enabled'           => true,
                'waf_mode'              => 'enabled',
                'waf_limit_admin_ajax'  => false,
                'waf_guest_ajax_policy' => 'block',
            ]);
            \WebCareProScanner\System\SettingsManager::reset_settings_cache();
            $this->assertNull($evaluator->evaluate_runtime_request($ctx));
            $matrixVerdict = $evaluator->evaluate_runtime_request($forgedCtx);
            $this->assertNotNull($matrixVerdict);
            $this->assertStringStartsWith('WAF-GUEST-AJAX', $matrixVerdict->ruleId);

            // 3g. Consuming the genuine signed token once succeeds; replay in handler OR WAF is rejected
            $consumed = ScanBackgroundWorker::verify_loopback_token($validSignedToken, true);
            $this->assertIsArray($consumed);
            $this->assertSame($scanId, $consumed['scan_id'] ?? 0);
            $this->assertTrue($consumed['bypass_idle_check'] ?? false);
            $this->assertTrue(is_wp_error(ScanBackgroundWorker::verify_loopback_token($validSignedToken, true)));
            $this->assertNotNull($evaluator->evaluate_runtime_request($ctx));
        } finally {
            $GLOBALS['wpdb'] = $origWpdb;
            if ($origSettings === null) {
                delete_option('webcareproscan_settings');
            } else {
                update_option('webcareproscan_settings', $origSettings);
            }
            \WebCareProScanner\System\SettingsManager::reset_settings_cache();
            ScanLock::force_release($scanId, $token);
            delete_transient("webcareproscan_bg_handoff_at_{$scanId}");
            delete_transient("webcareproscan_active_scan_last_browser_touch_{$scanId}");
        }
    }

    public function test_trigger_loopback_scopes_wp_safe_url_filters_and_active_scan_exposes_trace_and_env(): void {
        $scanId = 915;
        $token = 'tok_915';
        $origWpdb = $GLOBALS['wpdb'] ?? null;
        $origHttpCb = $GLOBALS['wp_mock_http_callback'] ?? null;
        \WebCareProScanner\Scan\ScanExecutionTrace::delete($scanId);
        ScanLock::force_release($scanId);

        try {
            $ajaxUrl = admin_url('admin-ajax.php');
            $ajaxHost = strtolower((string) (wp_parse_url($ajaxUrl, PHP_URL_HOST) ?? 'localhost'));
            $ajaxPort = (int) (wp_parse_url($ajaxUrl, PHP_URL_PORT) ?: 0);
            $observed = [];

            $GLOBALS['wp_mock_http_callback'] = static function (string $url, array $args) use ($ajaxUrl, $ajaxHost, $ajaxPort, &$observed): array {
                $observed['url'] = $url;
                $observed['redirection'] = $args['redirection'] ?? null;
                $observed['self_external'] = apply_filters('http_request_host_is_external', false, $ajaxHost, $ajaxUrl);
                $observed['other_external'] = apply_filters('http_request_host_is_external', false, 'evil.example.com', 'https://evil.example.com/wp-admin/admin-ajax.php');
                $observed['other_url_same_host'] = apply_filters('http_request_host_is_external', false, $ajaxHost, 'https://' . $ajaxHost . '/wp-login.php');
                $observed['ports_self'] = apply_filters('http_allowed_safe_ports', [80, 443, 8080], $ajaxHost, $ajaxUrl);
                $observed['ports_other'] = apply_filters('http_allowed_safe_ports', [80, 443, 8080], 'evil.example.com', 'https://evil.example.com:8282/wp-admin/admin-ajax.php');
                return [
                    'response' => ['code' => 200, 'message' => 'OK'],
                    'body'     => '{}',
                ];
            };

            $ok = ScanBackgroundWorker::trigger_loopback_tick($scanId, true);
            $this->assertTrue($ok);
            $this->assertSame($ajaxUrl, $observed['url'] ?? '');
            $this->assertSame(0, $observed['redirection'] ?? -1, 'Loopback dispatch must forbid HTTP redirects.');
            $this->assertTrue($observed['self_external'] ?? false, 'Own exact admin-ajax.php loopback URL must be allowed even under split-DNS.');
            $this->assertFalse($observed['other_external'] ?? true, 'Unrelated external hosts must NEVER be exempted.');
            $this->assertFalse($observed['other_url_same_host'] ?? true, 'Other paths even on same host must NEVER be exempted by loopback filter.');
            if ($ajaxPort > 0) {
                $this->assertContains($ajaxPort, $observed['ports_self'] ?? []);
                $this->assertNotContains($ajaxPort, $observed['ports_other'] ?? []);
            }
            // Filters must be cleanly unhooked after trigger_loopback_tick returns
            $this->assertFalse(apply_filters('http_request_host_is_external', false, $ajaxHost, $ajaxUrl));

            // Active scan endpoint must expose execution_trace and worker_env diagnostics
            $this->assertTrue(ScanLock::acquire($scanId, $token));
            \WebCareProScanner\Scan\ScanExecutionTrace::log($scanId, 'scan_started', 'Queued test files.');

            $GLOBALS['wpdb'] = new class($scanId, $token) extends \wpdb {
                public string $options = 'wp_options';
                public array $row;
                public function __construct(int $id, string $tok) {
                    $this->row = [
                        'id'               => $id,
                        'status'           => 'running',
                        'generation_token' => $tok,
                        'scan_target'      => 'full',
                        'trigger_type'     => 'manual',
                        'total_files'      => 200,
                        'scanned_files'    => 10,
                        'issues_found'     => 0,
                        'created_at'       => gmdate('Y-m-d H:i:s'),
                    ];
                }
                public function get_row(string $query, string $output = 'OBJECT') {
                    return $this->row;
                }
                public function get_results(string $query, string $output = 'OBJECT') {
                    return [];
                }
                public function get_var(string $query = '') {
                    return 0;
                }
            };

            $req = new \WP_REST_Request('GET', '/webcare-pro-security/v1/scan/active');
            $req->set_param('from_browser', 1);
            $res = \WebCareProScanner\Api\Controllers\ScanController::get_active_scan($req);
            $data = $res instanceof \WP_REST_Response ? $res->get_data() : (array) $res;
            $this->assertTrue($data['is_running'] ?? false);
            $this->assertIsArray($data['execution_trace'] ?? null);
            $this->assertCount(1, $data['execution_trace']);
            $this->assertSame('scan_started', $data['execution_trace'][0]['event'] ?? '');
            $this->assertIsArray($data['worker_env'] ?? null);
            $this->assertArrayHasKey('cron_enabled', $data['worker_env']);
            $this->assertArrayHasKey('disable_wp_cron', $data['worker_env']);
            $this->assertArrayHasKey('early_flush', $data['worker_env']);
        } finally {
            $GLOBALS['wpdb'] = $origWpdb;
            $GLOBALS['wp_mock_http_callback'] = $origHttpCb;
            ScanLock::force_release($scanId, $token);
            \WebCareProScanner\Scan\ScanExecutionTrace::delete($scanId);
        }
    }

    public function test_cloudflare_flush_loopback_uses_cryptographic_verification_and_scoped_post(): void {
        $origHttpCb = $GLOBALS['wp_mock_http_callback'] ?? null;
        $origSettings = get_option('webcareproscan_settings', null);

        try {
            $validToken = \WebCareProScanner\Firewall\CAF\CloudflareIpListSynchronizer::build_loopback_token();
            $this->assertIsString($validToken);
            $this->assertNotSame('', $validToken);

            // Non-consuming check passes without burning nonce; forged/garbage fail
            $this->assertIsArray(\WebCareProScanner\Firewall\CAF\CloudflareIpListSynchronizer::verify_loopback_token($validToken, false));
            $this->assertTrue(is_wp_error(\WebCareProScanner\Firewall\CAF\CloudflareIpListSynchronizer::verify_loopback_token('garbage:1', false)));
            $this->assertTrue(is_wp_error(\WebCareProScanner\Firewall\CAF\CloudflareIpListSynchronizer::verify_loopback_token(time() . ':nonce123:' . str_repeat('b', 64), false)));

            update_option('webcareproscan_settings', [
                'waf_enabled'                  => true,
                'waf_mode'                     => 'enabled',
                'waf_limit_admin_ajax'         => true,
                'waf_admin_ajax_limit_per_min' => 0,
                'waf_guest_ajax_policy'        => 'block',
            ]);
            \WebCareProScanner\System\SettingsManager::reset_settings_cache();

            $evaluator = new \WebCareProScanner\Firewall\Evaluators\AuthAndAjaxSurfaceEvaluator();
            $ctx = new \WebCareProScanner\Contracts\RequestContext();
            $ctx->ip = '203.0.113.56';
            $ctx->method = 'POST';
            $ctx->uri = '/wp-admin/admin-ajax.php';
            $ctx->cleanUri = '/wp-admin/admin-ajax.php';
            $ctx->formParams = [
                'action' => 'webcare_flush_cf_ban_queue',
                'token'  => $validToken,
            ];
            $ctx->userAgent = 'WordPress/7.0';

            // Signed fresh token passes both burst limiter and guest matrix
            $this->assertNull($evaluator->evaluate_runtime_request($ctx));

            // Forged token fails closed under guest matrix too
            update_option('webcareproscan_settings', [
                'waf_enabled'           => true,
                'waf_mode'              => 'enabled',
                'waf_limit_admin_ajax'  => false,
                'waf_guest_ajax_policy' => 'block',
            ]);
            \WebCareProScanner\System\SettingsManager::reset_settings_cache();
            $forgedCtx = clone $ctx;
            $forgedCtx->formParams = [
                'action' => 'webcare_flush_cf_ban_queue',
                'token'  => time() . ':badnonce:' . str_repeat('c', 64),
            ];
            $this->assertNotNull($evaluator->evaluate_runtime_request($forgedCtx));

            // Single-use consume rejects subsequent replay both in verifier and WAF
            $this->assertIsArray(\WebCareProScanner\Firewall\CAF\CloudflareIpListSynchronizer::verify_loopback_token($validToken, true));
            $this->assertTrue(is_wp_error(\WebCareProScanner\Firewall\CAF\CloudflareIpListSynchronizer::verify_loopback_token($validToken, true)));
            $this->assertNotNull($evaluator->evaluate_runtime_request($ctx));

            // Background flush trigger uses reliable scoped loopback transport (returns true on 200, false on 403)
            $GLOBALS['wp_mock_http_callback'] = static fn(): array => [
                'response' => ['code' => 200, 'message' => 'OK'],
                'body'     => '{"success":true}',
            ];
            $this->assertTrue(\WebCareProScanner\Firewall\CAF\CloudflareIpListSynchronizer::trigger_background_queue_flush());

            $dir = \WebCareProScanner\Firewall\WafFileLogger::get_storage_dir();
            @unlink($dir . '/cf-flush-debounce.stamp');

            $GLOBALS['wp_mock_http_callback'] = static fn(): array => [
                'response' => ['code' => 403, 'message' => 'Forbidden'],
                'body'     => 'Cloudflare Challenge',
            ];
            $this->assertFalse(\WebCareProScanner\Firewall\CAF\CloudflareIpListSynchronizer::trigger_background_queue_flush());
            @unlink($dir . '/cf-flush-debounce.stamp');
        } finally {
            $GLOBALS['wp_mock_http_callback'] = $origHttpCb;
            if ($origSettings === null) {
                delete_option('webcareproscan_settings');
            } else {
                update_option('webcareproscan_settings', $origSettings);
            }
            \WebCareProScanner\System\SettingsManager::reset_settings_cache();
        }
    }

    public function test_scan_log_detail_returns_synthesized_interruption_trace_and_manifest_summary(): void {
        $scanId = 918;
        $origWpdb = $GLOBALS['wpdb'] ?? null;
        $manifestPath = null;

        try {
            $createdUtc = gmdate('Y-m-d H:i:s', time() - 338);
            $rows = [
                $scanId => [
                    'id'               => $scanId,
                    'status'           => 'aborted',
                    'scan_target'      => 'full',
                    'trigger_type'     => 'manual',
                    'scanned_files'    => 2682,
                    'total_files'      => 185956,
                    'duration'         => 338,
                    'issues_found'     => 0,
                    'generation_token' => 'tok_918',
                    'created_at'       => $createdUtc,
                    'created_at_gmt'   => $createdUtc,
                    'started_at'       => $createdUtc,
                ],
            ];

            $GLOBALS['wpdb'] = new class($rows) extends \wpdb {
                public array $rows;
                public function __construct(array $rows) {
                    $this->rows = $rows;
                    $this->mock_get_var_callback = static fn(string $q) => 0;
                }
                public function get_row(string $query, string $output = 'OBJECT') {
                    $this->queries[] = $query;
                    if (preg_match('/WHERE id = (\d+)/', $query, $m) && isset($this->rows[(int) $m[1]])) {
                        return $this->rows[(int) $m[1]];
                    }
                    return null;
                }
                public function get_results(string $query, string $output = 'OBJECT') {
                    $this->queries[] = $query;
                    return [];
                }
            };

            // Ensure no stored interruption option exists so ScanInterruptionForensics::get() synthesizes fallback
            delete_option(\WebCareProScanner\Scan\ScanInterruptionForensics::OPTION_PREFIX . $scanId);
            \WebCareProScanner\Scan\ScanExecutionTrace::delete($scanId);
            \WebCareProScanner\Scan\ScanExecutionTrace::log($scanId, 'scan_started', 'Started full filesystem scan');
            \WebCareProScanner\Scan\ScanExecutionTrace::log($scanId, 'loopback_http_error', 'HTTP 403 challenge on loopback', ['http_status' => 403]);

            $vaultDir = \WebCareProScanner\Scan\ScanVaultManager::get_vault_dir();
            if (!is_dir($vaultDir)) {
                mkdir($vaultDir, 0755, true);
            }
            $manifestPath = rtrim($vaultDir, '/\\') . "/example_scan{$scanId}_20261129.json";
            file_put_contents($manifestPath, wp_json_encode([
                'scan_meta' => [
                    'scan_id'       => $scanId,
                    'scanned_files' => 2682,
                    'total_files'   => 185956,
                ],
                'files_count' => 2682,
            ]));

            $req = new \WP_REST_Request('GET', '/webcare-pro-security/v1/scan/history/' . $scanId);
            $req->set_param('id', $scanId);
            $resp = \WebCareProScanner\Api\Controllers\ScanController::get_scan_log_detail($req);
            $data = is_object($resp) && method_exists($resp, 'get_data') ? $resp->get_data() : $resp;

            $this->assertTrue($data['success'] ?? false);
            $this->assertIsArray($data['interruption'] ?? null);
            $this->assertSame(
                \WebCareProScanner\Scan\ScanInterruptionForensics::REASON_ORPHAN_ABORT,
                $data['interruption']['reason_code'] ?? ''
            );
            $this->assertIsArray($data['execution_trace'] ?? null);
            $this->assertCount(2, $data['execution_trace']);
            $this->assertSame('loopback_http_error', $data['execution_trace'][1]['event'] ?? '');
            $this->assertIsArray($data['manifest_summary'] ?? null);
            $this->assertTrue($data['manifest_summary']['exists'] ?? false);
            $this->assertSame(2682, $data['manifest_summary']['files_count'] ?? 0);
        } finally {
            \WebCareProScanner\Scan\ScanExecutionTrace::delete($scanId);
            \WebCareProScanner\Scan\ScanInterruptionForensics::delete($scanId);
            if ($manifestPath && file_exists($manifestPath)) {
                @unlink($manifestPath);
            }
            $GLOBALS['wpdb'] = $origWpdb;
        }
    }
}
