<?php
declare(strict_types=1);

namespace WebCareProScanner\Scanner\Detectors;

use WebCareProScanner\Findings\Finding;
use WebCareProScanner\Malware\JavaScriptSecurityScanner;
use WebCareProScanner\Scanner\ParsedFileContext;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * JsClientThreatDetector
 *
 * Clean-slate tight-window Magecart, ClickFix, EtherHiding/Web3, and DoH C2 detector
 * supporting both standalone JavaScript files and inline `<script>` blocks from `ParsedFileContext`.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final readonly class JsClientThreatDetector {

    private JavaScriptSecurityScanner $jsScanner;

    public function __construct(?JavaScriptSecurityScanner $jsScanner = null) {
        $this->jsScanner = $jsScanner ?? new JavaScriptSecurityScanner();
    }

    /**
     * Scan a standalone JS file or inline `<script>` blocks inside a `ParsedFileContext`.
     *
     * @return Finding[]
     */
    public function detect(ParsedFileContext $ctx, string $scanId): array {
        if (in_array($ctx->extension, ['js', 'mjs', 'cjs'], true)) {
            return $this->jsScanner->scan_content($ctx->rawContent, $ctx->filePath, $scanId);
        }

        if (stripos($ctx->rawContent, '<script') === false) {
            return [];
        }

        $findings = [];
        if (preg_match_all('/<script\b[^>]*>([\s\S]*?)<\/script>/i', $ctx->rawContent, $matches) && !empty($matches[1])) {
            foreach ($matches[1] as $block) {
                $trimmed = trim((string) $block);
                if ($trimmed === '') {
                    continue;
                }
                foreach ($this->jsScanner->scan_content($trimmed, $ctx->filePath, $scanId) as $f) {
                    $findings[] = $f;
                }
            }
        }

        return $findings;
    }

    /**
     * Stream-scan a standalone JS file larger than `ParsedFileContext::DEFAULT_MAX_BYTES`.
     *
     * @return Finding[]
     */
    public function detectFile(string $filePath, string $scanId): array {
        return $this->jsScanner->scan_file($filePath, $scanId);
    }
}
