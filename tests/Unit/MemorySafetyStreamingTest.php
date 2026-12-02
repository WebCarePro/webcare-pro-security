<?php
declare(strict_types=1);

namespace WebCareProScanner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WebCareProScanner\Core\StreamIoHelper;
use WebCareProScanner\Firewall\Core\ExploitSignatureEngine;
use WebCareProScanner\Firewall\NextGen\ResponseDlpSentinel;
use WebCareProScanner\Firewall\NextGen\UpgraderDeltaSentinel;
use WebCareProScanner\System\SettingsManager;

final class MemorySafetyStreamingTest extends TestCase {

    private string $tempDir = '';
    private array $origServer = [];

    protected function setUp(): void {
        parent::setUp();
        $this->origServer = $_SERVER;
        $this->tempDir = sys_get_temp_dir() . '/wcp_g7_test_' . bin2hex(random_bytes(4));
        mkdir($this->tempDir, 0755, true);
        ResponseDlpSentinel::$custom_headers_list = null;
        ExploitSignatureEngine::$last_body_inspection_state = 'not_applicable';
    }

    protected function tearDown(): void {
        $_SERVER = $this->origServer;
        unset($GLOBALS['WEBCARE_TEST_RAW_INPUT']);
        ResponseDlpSentinel::$custom_headers_list = null;
        if ($this->tempDir !== '' && is_dir($this->tempDir)) {
            $it = new \RecursiveIteratorIterator(
                new \RecursiveDirectoryIterator($this->tempDir, \FilesystemIterator::SKIP_DOTS),
                \RecursiveIteratorIterator::CHILD_FIRST
            );
            foreach ($it as $item) {
                $item->isDir() ? @rmdir($item->getPathname()) : @unlink($item->getPathname());
            }
            @rmdir($this->tempDir);
        }
        parent::tearDown();
    }

    public function testStreamIoHelperBoundsTailReverseRangeAndPrefixReads(): void {
        $logFile = $this->tempDir . '/large.jsonl';
        $fp = fopen($logFile, 'wb');
        for ($i = 1; $i <= 300; $i++) {
            fwrite($fp, json_encode(['seq' => $i, 'msg' => str_repeat('x', 80)]) . "\n");
        }
        fclose($fp);

        // 1. Tail reader returns exact last 15 lines
        $tail = StreamIoHelper::read_last_lines($logFile, 15, 65536);
        $this->assertCount(15, $tail);
        $lastDecoded = json_decode($tail[14], true);
        $this->assertSame(300, $lastDecoded['seq']);

        // 2. Reverse iterator yields newest-first in bounded chunks
        $seenSeqs = [];
        StreamIoHelper::reverse_iterate_lines($logFile, static function (string $line) use (&$seenSeqs): bool {
            $d = json_decode($line, true);
            $seenSeqs[] = (int) ($d['seq'] ?? 0);
            return count($seenSeqs) < 5;
        }, 4096);
        $this->assertSame([300, 299, 298, 297, 296], $seenSeqs);

        // 3. Specific line range returns O(1) slice
        $range = StreamIoHelper::read_line_range($logFile, 48, 52);
        $this->assertSame([48, 49, 50, 51, 52], array_keys($range));

        // 4. Bounded prefix reader reports truncation cleanly without reading full file
        $prefix = StreamIoHelper::read_bounded_prefix($logFile, 1024);
        $this->assertTrue($prefix['truncated']);
        $this->assertSame(1024, $prefix['bytes_read']);
    }

    public function testExploitSignatureEngineEnforces512KbDefaultCapAndExplicitStates(): void {
        $defaults = SettingsManager::get_defaults();
        $this->assertSame(524288, $defaults['waf_max_inspected_body_bytes']);

        // Clean body under cap sets inspected_full
        $GLOBALS['WEBCARE_TEST_RAW_INPUT'] = json_encode(['hello' => 'world']);
        $_SERVER['CONTENT_LENGTH'] = (string) strlen($GLOBALS['WEBCARE_TEST_RAW_INPUT']);
        $_SERVER['CONTENT_TYPE'] = 'application/json';
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $_SERVER['REQUEST_URI'] = '/wp-json/custom/v1/item';

        $resClean = ExploitSignatureEngine::evaluate_rules($defaults);
        $this->assertNull($resClean);
        $this->assertSame('inspected_full', ExploitSignatureEngine::$last_body_inspection_state);

        // Body over 512 KB triggers limit_exceeded_policy
        $oversized = str_repeat('A', 600000);
        $GLOBALS['WEBCARE_TEST_RAW_INPUT'] = $oversized;
        $_SERVER['CONTENT_LENGTH'] = (string) strlen($oversized);

        $resOver = ExploitSignatureEngine::evaluate_rules($defaults);
        $this->assertIsArray($resOver);
        $this->assertSame('WAF-BODY-INSPECTION-LIMIT-EXCEEDED', $resOver['id'] ?? null);
        $this->assertSame('limit_exceeded_policy', ExploitSignatureEngine::$last_body_inspection_state);
    }

    public function testResponseDlpSentinelEmitsExplicitInspectionStates(): void {
        // 1. Clean short body -> inspected_full
        $full = ResponseDlpSentinel::inspect_and_redact('<html>Hello customer</html>', true);
        $this->assertSame(ResponseDlpSentinel::STATE_INSPECTED_FULL, $full['inspection_state']);

        // 2. Oversized text body (> 1 MB) -> inspected_prefix_truncated while still scanning prefix chunks
        $hugeBody = '<html>' . str_repeat('a', ResponseDlpSentinel::MAX_TOTAL_SCAN_BYTES + 4096) . '</html>';
        $trunc = ResponseDlpSentinel::inspect_and_redact($hugeBody, true);
        $this->assertSame(ResponseDlpSentinel::STATE_INSPECTED_PREFIX_TRUNCATED, $trunc['inspection_state']);

        // 3. Binary ZIP stream -> excluded_binary_stream
        $zip = ResponseDlpSentinel::inspect_and_redact("PK\x03\x04" . str_repeat("\x00", 64), true);
        $this->assertSame(ResponseDlpSentinel::STATE_EXCLUDED_BINARY_STREAM, $zip['inspection_state']);
    }

    public function testUpgraderDeltaSentinelSafelyCapsLargePhpFiles(): void {
        $pluginDir = $this->tempDir . '/plugin-delta';
        mkdir($pluginDir, 0755, true);
        // Write >300 KB PHP file containing nopriv hook inside prefix
        file_put_contents(
            $pluginDir . '/huge.php',
            "<?php\nadd_action('wp_ajax_nopriv_bounded_stream_hook', '__return_true');\n// " . str_repeat('x', 350000) . "\n"
        );

        $delta = UpgraderDeltaSentinel::run_delta_scan_for_path($pluginDir, 'bounded-plugin', 'unit_test');
        $this->assertTrue($delta['success'] ?? false);
        $this->assertSame(1, $delta['files_scanned']);
        $this->assertSame(1, $delta['ajax_discovered']);

        // Confirm StreamIoHelper::read_bounded_prefix enforces 256 KB cap on 350 KB file
        $prefix = StreamIoHelper::read_bounded_prefix($pluginDir . '/huge.php', 262144);
        $this->assertTrue($prefix['truncated']);
        $this->assertSame(262144, $prefix['bytes_read']);

        // Confirm StreamIoHelper::stream_raw_download streams file cleanly in chunks
        ob_start();
        $ok = StreamIoHelper::stream_raw_download($pluginDir . '/huge.php', 8192);
        $out = (string) ob_get_clean();
        $this->assertTrue($ok);
        $this->assertStringContainsString('bounded_stream_hook', $out);
    }
}
