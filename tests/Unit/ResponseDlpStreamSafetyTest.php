<?php
declare(strict_types=1);

namespace WebCareProScanner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WebCareProScanner\Firewall\NextGen\ResponseDlpSentinel;
use WebCareProScanner\System\AuditLogger;
use WebCareProScanner\System\SettingsManager;

final class ResponseDlpStreamSafetyTest extends TestCase
{
    private array $origServer = [];

    protected function setUp(): void
    {
        parent::setUp();
        $this->origServer = $_SERVER;
        ResponseDlpSentinel::$custom_headers_list = null;
        ResponseDlpSentinel::reset_stream_state();
        AuditLogger::$operational_log_hook = null;
        $GLOBALS['wp_mock_options'] = [];
        $GLOBALS['wp_mock_transients'] = [];
        SettingsManager::reset_settings_cache();
    }

    protected function tearDown(): void
    {
        $_SERVER = $this->origServer;
        ResponseDlpSentinel::$custom_headers_list = null;
        ResponseDlpSentinel::reset_stream_state();
        AuditLogger::$operational_log_hook = null;
        $GLOBALS['wp_mock_options'] = [];
        $GLOBALS['wp_mock_transients'] = [];
        SettingsManager::reset_settings_cache();
        parent::tearDown();
    }
    public function testMagicByteExemptionBypassesBinaryMedia(): void
    {
        // PNG header
        $png = "\x89PNG\r\n\x1a\n" . str_repeat("\x00", 100);
        $res = ResponseDlpSentinel::inspect_and_redact($png, true);
        $this->assertFalse($res['leaked']);
        $this->assertSame($png, $res['safe_body']);

        // ZIP header
        $zip = "PK\x03\x04" . str_repeat("\x00", 100);
        $res = ResponseDlpSentinel::inspect_and_redact($zip, true);
        $this->assertFalse($res['leaked']);
        $this->assertSame($zip, $res['safe_body']);

        // GZIP header
        $gzip = "\x1F\x8B\x08" . str_repeat("\x00", 100);
        $res = ResponseDlpSentinel::inspect_and_redact($gzip, true);
        $this->assertFalse($res['leaked']);
        $this->assertSame($gzip, $res['safe_body']);
    }

    public function testRedactDataRecursiveThrowsOnDepthExhaustion(): void
    {
        $has_leak = false;
        $matched_pattern = '';
        $nodes = 0;
        $visited = [];
        $max_depth = 0;

        // Build 30 levels deep nested array (exceeding MAX_RECURSION_DEPTH = 25)
        $nested = 'leaf';
        for ($i = 0; $i < 30; $i++) {
            $nested = ['child' => $nested];
        }

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('DLP recursion limit exceeded');

        ResponseDlpSentinel::redact_data_recursive($nested, $has_leak, $matched_pattern, 0, $nodes, $visited, $max_depth);
    }

    public function testChunkedOutputBufferStreamingRedactsSecretSplitAcross64KbFlushBoundary(): void
    {
        $this->assertSame(65536, ResponseDlpSentinel::STREAM_CHUNK_BYTES);
        $this->assertSame(4096, ResponseDlpSentinel::STREAM_OVERLAP_BYTES);

        ResponseDlpSentinel::reset_stream_state();
        ob_start();
        ob_start([ResponseDlpSentinel::class, 'filter_guest_output_buffer'], ResponseDlpSentinel::STREAM_CHUNK_BYTES);

        // Emit first chunk ending mid-secret before the 64 KB flush boundary
        echo str_repeat('A', 65500) . 'define("DB_PASSWORD", "';
        ob_flush();
        // Emit remainder of the secret in the next chunk
        echo 'SuperSecretPass123!");' . str_repeat('B', 200);
        ob_end_flush();

        $captured = (string) ob_get_clean();

        $this->assertStringNotContainsString('SuperSecretPass123!', $captured);
        $this->assertStringContainsString('[REDACTED_BY_WEBCARE_DLP]', $captured);
        $this->assertStringContainsString(str_repeat('A', 128), $captured);
        $this->assertStringContainsString(str_repeat('B', 128), $captured);
        $this->assertSame(ResponseDlpSentinel::STATE_INSPECTED_FULL, ResponseDlpSentinel::$last_inspection_state);
    }

    public function testStreamingPast1MbEnforcesExplicitPrefixTruncatedPolicyAndStrictTailCut(): void
    {
        $logged = [];
        AuditLogger::$operational_log_hook = static function (string $event, mixed $details) use (&$logged): void {
            $logged[] = ['event' => $event, 'details' => $details];
        };

        // 1. Default audit_and_stream mode: preserves STATE_INSPECTED_PREFIX_TRUNCATED, logs operational alert,
        // and still catches high-confidence secrets in tail chunks past 1 MB via bounded overlap prefilter.
        $_SERVER['REQUEST_URI'] = '/huge-catalog-page/';
        ResponseDlpSentinel::reset_stream_state();

        ob_start();
        ob_start([ResponseDlpSentinel::class, 'filter_guest_output_buffer'], ResponseDlpSentinel::STREAM_CHUNK_BYTES);
        for ($i = 0; $i < 17; $i++) {
            echo str_repeat('X', ResponseDlpSentinel::STREAM_CHUNK_BYTES);
        }
        echo "\n<!-- late leak --> AKIAIOSFODNN7EXAMPLE\n";
        ob_end_flush();
        $auditOut = (string) ob_get_clean();

        $this->assertSame(ResponseDlpSentinel::STATE_INSPECTED_PREFIX_TRUNCATED, ResponseDlpSentinel::$last_inspection_state);
        $this->assertNotEmpty($logged);
        $this->assertSame('dlp_stream_prefix_truncated', $logged[0]['event']);
        $this->assertStringNotContainsString('AKIAIOSFODNN7EXAMPLE', $auditOut);
        $this->assertStringContainsString('[REDACTED_AWS_KEY]', $auditOut);

        // 2. Strict fail-closed mode: withholds uninspected tail bytes past 1 MB and sets STATE_LIMIT_EXCEEDED_POLICY.
        $logged = [];
        update_option('webcareproscan_settings', array_merge(SettingsManager::get_defaults(), [
            'waf_nextgen_dlp_strict_truncation' => true,
        ]));
        SettingsManager::reset_settings_cache();
        ResponseDlpSentinel::reset_stream_state();

        ob_start();
        ob_start([ResponseDlpSentinel::class, 'filter_guest_output_buffer'], ResponseDlpSentinel::STREAM_CHUNK_BYTES);
        for ($i = 0; $i < 17; $i++) {
            echo str_repeat('Y', ResponseDlpSentinel::STREAM_CHUNK_BYTES);
        }
        echo 'UNINSPECTED_TAIL_SENTINEL_XYZ';
        ob_end_flush();
        $strictOut = (string) ob_get_clean();

        $this->assertSame(ResponseDlpSentinel::STATE_LIMIT_EXCEEDED_POLICY, ResponseDlpSentinel::$last_inspection_state);
        $this->assertNotEmpty($logged);
        $this->assertSame('dlp_stream_limit_exceeded', $logged[0]['event']);
        $this->assertStringNotContainsString('UNINSPECTED_TAIL_SENTINEL_XYZ', $strictOut);
        $this->assertStringContainsString('uninspected tail withheld', $strictOut);
    }
}
