<?php
declare(strict_types=1);

namespace WebCareProScanner\Scanner\Detectors;

use WebCareProScanner\Findings\Finding;
use WebCareProScanner\Malware\TaintAnalysisEngine;
use WebCareProScanner\Malware\WebshellDetector;
use WebCareProScanner\Scanner\ParsedFileContext;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * PhpAstTaintDetector
 *
 * Clean-slate single-pass PHP webshell & source-to-sink AST taint detector consuming a
 * pre-tokenized `ParsedFileContext` (zero duplicate file reads or `\PhpToken::tokenize()` calls).
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final readonly class PhpAstTaintDetector {

    private WebshellDetector $webshell;
    private TaintAnalysisEngine $taint;

    public function __construct(?WebshellDetector $webshell = null, ?TaintAnalysisEngine $taint = null) {
        $this->webshell = $webshell ?? new WebshellDetector();
        $this->taint    = $taint ?? new TaintAnalysisEngine();
    }

    /**
     * Inspect a pre-parsed PHP file context for webshell patterns and AST source-to-sink taint flows.
     *
     * @return Finding[]
     */
    public function detect(ParsedFileContext $ctx, string $scanId): array {
        $findings = [];
        $ws = $this->webshell->scan($ctx->filePath, $ctx->rawContent, $scanId, true, $ctx);
        if ($ws instanceof Finding) {
            $findings[] = $ws;
            return $findings;
        }

        $taintHit = $this->taint->analyze_context($ctx, $scanId);
        if ($taintHit instanceof Finding) {
            $findings[] = $taintHit;
        }

        return $findings;
    }
}
