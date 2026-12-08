<?php
declare(strict_types=1);

namespace WebCareProScanner\Scanner\Detectors;

use WebCareProScanner\Findings\Finding;
use WebCareProScanner\Malware\DeobfuscationEngine;
use WebCareProScanner\Malware\ObfuscationDetector;
use WebCareProScanner\Scanner\ParsedFileContext;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * ObfuscationUnpacker
 *
 * Clean-slate static multi-layer PHP unpacker and literal entropy / evasion detector operating
 * directly on an immutable `ParsedFileContext` (zero extra file reads or tokenizations).
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final readonly class ObfuscationUnpacker {

    private ObfuscationDetector $obfuscation;
    private DeobfuscationEngine $deobfuscation;

    public function __construct(?ObfuscationDetector $obfuscation = null, ?DeobfuscationEngine $deobfuscation = null) {
        $this->obfuscation   = $obfuscation ?? new ObfuscationDetector();
        $this->deobfuscation = $deobfuscation ?? new DeobfuscationEngine();
    }

    /**
     * @return Finding[]
     */
    public function detect(ParsedFileContext $ctx, string $scanId): array {
        $findings = [];

        $obf = $this->obfuscation->scan($ctx->filePath, $ctx->rawContent, $scanId, true);
        if ($obf instanceof Finding) {
            $findings[] = $obf;
        }

        $deobf = $this->deobfuscation->scan($ctx->filePath, $ctx->rawContent, $scanId, $ctx);
        if ($deobf instanceof Finding) {
            $findings[] = $deobf;
        }

        return $findings;
    }
}
