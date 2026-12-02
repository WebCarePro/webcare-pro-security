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

    public function testMultiChunkPemPrivateKeyAcrossThreeCallbacksAndSplitMarkers(): void
    {
        // 1. RSA PEM private key spanning three full 64 KB callbacks with END in final callback
        ResponseDlpSentinel::reset_stream_state();
        ob_start();
        ob_start([ResponseDlpSentinel::class, 'filter_guest_output_buffer'], ResponseDlpSentinel::STREAM_CHUNK_BYTES);

        echo '<header>PUBLIC_BEFORE</header>'
            . "-----BEGIN RSA PRIVATE KEY-----\n"
            . 'PEM_BODY_CHUNK1_' . str_repeat('K', ResponseDlpSentinel::STREAM_CHUNK_BYTES);
        ob_flush();

        echo 'PEM_BODY_CHUNK2_' . str_repeat('M', ResponseDlpSentinel::STREAM_CHUNK_BYTES);
        ob_flush();

        echo 'PEM_BODY_CHUNK3_' . str_repeat('N', ResponseDlpSentinel::STREAM_CHUNK_BYTES)
            . "\n-----END RSA PRIVATE KEY-----\n"
            . '<footer>PUBLIC_AFTER</footer>';
        ob_end_flush();
        $out = (string) ob_get_clean();

        $this->assertStringContainsString('<header>PUBLIC_BEFORE</header>', $out);
        $this->assertStringContainsString('<footer>PUBLIC_AFTER</footer>', $out);
        $this->assertStringContainsString('[REDACTED_PRIVATE_KEY_BY_WEBCARE_DLP]', $out);
        $this->assertStringNotContainsString('PEM_BODY_CHUNK1_', $out);
        $this->assertStringNotContainsString('PEM_BODY_CHUNK2_', $out);
        $this->assertStringNotContainsString('PEM_BODY_CHUNK3_', $out);
        $this->assertStringNotContainsString('END RSA PRIVATE KEY', $out);
        $this->assertSame(1, substr_count($out, '[REDACTED_PRIVATE_KEY_BY_WEBCARE_DLP]'));

        // 2. Both BEGIN and END markers split directly across chunk boundaries
        ResponseDlpSentinel::reset_stream_state();
        ob_start();
        ob_start([ResponseDlpSentinel::class, 'filter_guest_output_buffer'], ResponseDlpSentinel::STREAM_CHUNK_BYTES);

        echo str_repeat('P', 65520) . '-----BEGIN OPENSSH PRIV';
        ob_flush();

        echo "ATE KEY-----\nSPLIT_OPENSSH_BODY_SECRET\n" . str_repeat('Q', 65500) . '-----END OPENSSH PRIV';
        ob_flush();

        echo "ATE KEY-----\nCLEAN_SUFFIX_AFTER_SPLIT_END";
        ob_end_flush();
        $splitOut = (string) ob_get_clean();

        $this->assertStringNotContainsString('SPLIT_OPENSSH_BODY_SECRET', $splitOut);
        $this->assertStringContainsString('[REDACTED_PRIVATE_KEY_BY_WEBCARE_DLP]', $splitOut);
        $this->assertStringContainsString('CLEAN_SUFFIX_AFTER_SPLIT_END', $splitOut);

        // 3. Unclosed BEGIN exceeding MAX_PEM_BLOCK_BYTES (> 256 KB) stays in terminal suppression until END:
        // must keep suppressing POST_LIMIT_PRIVATE_KEY_SECRET, emit truncation marker once, and resume ONLY after END.
        ResponseDlpSentinel::reset_stream_state();
        ob_start();
        ob_start([ResponseDlpSentinel::class, 'filter_guest_output_buffer'], ResponseDlpSentinel::STREAM_CHUNK_BYTES);

        echo "BEFORE_UNCLOSED-----BEGIN PRIVATE KEY-----\nUNCLOSED_KEY_BYTES_01";
        ob_flush();
        for ($i = 0; $i < 5; $i++) {
            echo str_repeat('Z', ResponseDlpSentinel::STREAM_CHUNK_BYTES);
            ob_flush();
        }
        // Emitted AFTER crossing 256 KB while END has still NOT arrived: must remain suppressed!
        echo "\nPOST_LIMIT_PRIVATE_KEY_SECRET\n";
        ob_flush();
        // Now emit END marker in a later callback followed by public suffix
        echo "TRAILING_SECRET_BEFORE_END\n-----END PRIVATE KEY-----\nSAFE_PUBLIC_SUFFIX";
        ob_end_flush();
        $unclosedOut = (string) ob_get_clean();

        $this->assertStringContainsString('BEFORE_UNCLOSED[REDACTED_PRIVATE_KEY_BY_WEBCARE_DLP]', $unclosedOut);
        $this->assertSame(1, substr_count($unclosedOut, '[REDACTED_UNCLOSED_PEM_TRUNCATED_BY_WEBCARE_DLP]'));
        $this->assertStringNotContainsString('UNCLOSED_KEY_BYTES_01', $unclosedOut);
        $this->assertStringNotContainsString('POST_LIMIT_PRIVATE_KEY_SECRET', $unclosedOut);
        $this->assertStringNotContainsString('TRAILING_SECRET_BEFORE_END', $unclosedOut);
        $this->assertStringContainsString('SAFE_PUBLIC_SUFFIX', $unclosedOut);

        // Verify stream state auto-reset after END completion without calling reset_stream_state()
        ob_start();
        ob_start([ResponseDlpSentinel::class, 'filter_guest_output_buffer'], ResponseDlpSentinel::STREAM_CHUNK_BYTES);
        echo '<html>CLEAN_NEXT_REQUEST</html>';
        ob_end_flush();
        $cleanAfterReset = (string) ob_get_clean();
        $this->assertSame('<html>CLEAN_NEXT_REQUEST</html>', $cleanAfterReset);
        $this->assertSame(ResponseDlpSentinel::STATE_INSPECTED_FULL, ResponseDlpSentinel::$last_inspection_state);

        // 4. Unclosed PEM where stream reaches EOF without ANY END marker: must never leak post-limit bytes and must reset
        ResponseDlpSentinel::reset_stream_state();
        ob_start();
        ob_start([ResponseDlpSentinel::class, 'filter_guest_output_buffer'], ResponseDlpSentinel::STREAM_CHUNK_BYTES);

        echo "BEFORE_EOF_UNCLOSED-----BEGIN EC PRIVATE KEY-----\nEOF_KEY_CHUNK1";
        ob_flush();
        for ($i = 0; $i < 5; $i++) {
            echo str_repeat('W', ResponseDlpSentinel::STREAM_CHUNK_BYTES);
            ob_flush();
        }
        echo "\nPOST_LIMIT_NO_END_SECRET_BYTES";
        ob_end_flush();
        $eofUnclosedOut = (string) ob_get_clean();

        $this->assertStringContainsString('BEFORE_EOF_UNCLOSED[REDACTED_PRIVATE_KEY_BY_WEBCARE_DLP]', $eofUnclosedOut);
        $this->assertSame(1, substr_count($eofUnclosedOut, '[REDACTED_UNCLOSED_PEM_TRUNCATED_BY_WEBCARE_DLP]'));
        $this->assertStringNotContainsString('EOF_KEY_CHUNK1', $eofUnclosedOut);
        $this->assertStringNotContainsString('POST_LIMIT_NO_END_SECRET_BYTES', $eofUnclosedOut);
        $this->assertStringNotContainsString('WWWWWWWW', $eofUnclosedOut);

        // Verify stream state auto-reset at EOF without END completion
        ob_start();
        ob_start([ResponseDlpSentinel::class, 'filter_guest_output_buffer'], ResponseDlpSentinel::STREAM_CHUNK_BYTES);
        echo '<html>CLEAN_AFTER_EOF</html>';
        ob_end_flush();
        $cleanAfterEof = (string) ob_get_clean();
        $this->assertSame('<html>CLEAN_AFTER_EOF</html>', $cleanAfterEof);
    }

    public function testMismatchedPemEndLabelDoesNotPrematurelyTerminateSuppression(): void
    {
        // 1. Streaming RSA block containing a false END EC marker followed by another secret,
        // then split real END RSA PRIVATE KEY marker in the final chunk.
        ResponseDlpSentinel::reset_stream_state();
        ob_start();
        ob_start([ResponseDlpSentinel::class, 'filter_guest_output_buffer'], ResponseDlpSentinel::STREAM_CHUNK_BYTES);

        echo '<header>RSA_PREFIX</header>'
            . "-----BEGIN RSA PRIVATE KEY-----\nRSA_SECRET_PART1\n"
            . "-----END EC PRIVATE KEY-----\n"
            . "SECRET_AFTER_FALSE_EC_END\n"
            . str_repeat('R', ResponseDlpSentinel::STREAM_CHUNK_BYTES);
        ob_flush();

        echo "RSA_SECRET_PART2\n-----END RSA PRIV";
        ob_flush();

        echo "ATE KEY-----\nSAFE_AFTER_MATCHING_RSA_END";
        ob_end_flush();
        $out = (string) ob_get_clean();

        $this->assertStringContainsString('<header>RSA_PREFIX</header>[REDACTED_PRIVATE_KEY_BY_WEBCARE_DLP]', $out);
        $this->assertStringNotContainsString('RSA_SECRET_PART1', $out);
        $this->assertStringNotContainsString('RSA_SECRET_PART2', $out);
        $this->assertStringNotContainsString('END EC PRIVATE KEY', $out);
        $this->assertStringNotContainsString('SECRET_AFTER_FALSE_EC_END', $out);
        $this->assertStringContainsString('SAFE_AFTER_MATCHING_RSA_END', $out);

        // 2. Single-pass inspect_and_redact() also enforces paired BEGIN/END labels via regex backreference
        $singlePass = ResponseDlpSentinel::inspect_and_redact(
            "OK_BEFORE\n-----BEGIN RSA PRIVATE KEY-----\nINNER_RSA\n-----END EC PRIVATE KEY-----\nSECOND_SECRET_AFTER_EC_END\n-----END RSA PRIVATE KEY-----\nOK_AFTER",
            true
        );
        $this->assertTrue($singlePass['leaked']);
        $this->assertStringNotContainsString('INNER_RSA', $singlePass['safe_body']);
        $this->assertStringNotContainsString('SECOND_SECRET_AFTER_EC_END', $singlePass['safe_body']);
        $this->assertStringContainsString('OK_BEFORE', $singlePass['safe_body']);
        $this->assertStringContainsString('OK_AFTER', $singlePass['safe_body']);
    }

    public function testPost1MbAuditAndStreamRedactsAllSupportedCredentialFamilies(): void
    {
        $_SERVER['REQUEST_URI'] = '/post-1mb-all-families/';
        ResponseDlpSentinel::reset_stream_state();

        ob_start();
        ob_start([ResponseDlpSentinel::class, 'filter_guest_output_buffer'], ResponseDlpSentinel::STREAM_CHUNK_BYTES);

        // Stream 17 clean 64 KB chunks (> 1 MB) to enter audit_and_stream tail mode
        for ($i = 0; $i < 17; $i++) {
            echo str_repeat('H', ResponseDlpSentinel::STREAM_CHUNK_BYTES);
            ob_flush();
        }

        // Inject one secret from every supported redaction family after the 1 MB ceiling
        echo "\n" . implode("\n", [
            'define("auth_key", "LowercaseDefineSecret_999");',
            'webcare_gcm:YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4',
            'webcareproscan_mcp_0123456789abcdef0123456789abcdef',
            'sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456',
            'sk-ant-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456',
            'AIzaSyDummyGoogleApiKey123456789012345678',
            'cfut_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456',
            'cfat_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456',
            'https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXX',
            'https://discord.com/api/webhooks/123456789012/abcdefghijklmnopqrstuvwxyz012345',
            'root:x:0:0:root:/root:/bin/bash',
            'AKIAIOSFODNN7EXAMPLE',
            "Access denied for user 'wp_db_user'@'192.0.2.55' (using password: YES)",
            "-----BEGIN EC PRIVATE KEY-----\nPOST_1MB_EC_CHUNK1_SECRET",
        ]);
        ob_flush();
        echo "\nPOST_1MB_EC_CHUNK2_SECRET\n-----END EC PRIVATE KEY-----\nTAIL_OK";
        ob_end_flush();

        $out = (string) ob_get_clean();

        $this->assertSame(ResponseDlpSentinel::STATE_INSPECTED_PREFIX_TRUNCATED, ResponseDlpSentinel::$last_inspection_state);
        foreach ([
            'LowercaseDefineSecret_999',
            'YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4',
            'webcareproscan_mcp_0123456789abcdef0123456789abcdef',
            'sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456',
            'sk-ant-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456',
            'AIzaSyDummyGoogleApiKey123456789012345678',
            'cfut_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456',
            'cfat_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456',
            'hooks.slack.com/services/T00000000',
            'discord.com/api/webhooks/123456789012',
            'root:x:0:0:root:/root:/bin/bash',
            'AKIAIOSFODNN7EXAMPLE',
            "'wp_db_user'@'192.0.2.55'",
            'POST_1MB_EC_CHUNK1_SECRET',
            'POST_1MB_EC_CHUNK2_SECRET',
        ] as $secret) {
            $this->assertStringNotContainsString($secret, $out, "Failed asserting secret redacted past 1 MB: {$secret}");
        }
        $this->assertStringContainsString('TAIL_OK', $out);
    }

    public function testFragmentedInitialBinarySignaturesBypassInspection(): void
    {
        $samples = [
            'PNG' => ["\x89P", "NG\r\n", "\x1a\n" . str_repeat("\x00", 64) . 'define("DB_PASSWORD", "KeepBinary");'],
            'ZIP' => ['P', "K\x03\x04", str_repeat("\x00", 64) . 'AKIAIOSFODNN7EXAMPLE'],
            'WEBP' => ['RI', "FF\x24\x00\x00\x00", 'WE', "BP" . str_repeat("\x00", 64) . 'webcareproscan_mcp_0123456789abcdef'],
            'GZIP' => ["\x1F", "\x8B", "\x08\x00" . str_repeat("\x00", 64) . 'sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456'],
        ];

        foreach ($samples as $label => $chunks) {
            ResponseDlpSentinel::reset_stream_state();
            ob_start();
            ob_start([ResponseDlpSentinel::class, 'filter_guest_output_buffer'], ResponseDlpSentinel::STREAM_CHUNK_BYTES);
            $lastIdx = count($chunks) - 1;
            foreach ($chunks as $idx => $part) {
                echo $part;
                if ($idx < $lastIdx) {
                    ob_flush();
                }
            }
            ob_end_flush();
            $out = (string) ob_get_clean();

            $this->assertSame(
                implode('', $chunks),
                $out,
                "Fragmented {$label} binary signature must pass through unmodified."
            );
            $this->assertSame(
                ResponseDlpSentinel::STATE_EXCLUDED_BINARY_STREAM,
                ResponseDlpSentinel::$last_inspection_state,
                "Fragmented {$label} stream must resolve to STATE_EXCLUDED_BINARY_STREAM."
            );
        }
    }
}
