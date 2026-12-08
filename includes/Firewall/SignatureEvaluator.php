<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall;

use WebCareProScanner\Contracts\RequestContext;
use WebCareProScanner\Contracts\WafVerdict;
use WebCareProScanner\Firewall\Core\ExploitSignatureEngine;
use WebCareProScanner\System\SettingsManager;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * SignatureEvaluator
 *
 * Clean-slate Firewall domain facade for unified L7 SQLi, XSS, LFI, SSRF,
 * Polyglot Upload, and PHP Object Injection signature inspection.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class SignatureEvaluator {

    /**
     * @param array<string, mixed>|null $settings
     */
    public static function evaluate(RequestContext $ctx, ?array $settings = null): ?WafVerdict {
        if ($settings === null) {
            return (new ExploitSignatureEngine())->evaluate_runtime_request($ctx);
        }
        $match = ExploitSignatureEngine::evaluate_rules($settings, false, $ctx);
        if (!is_array($match)) {
            return null;
        }
        return WafVerdict::block(
            (string) ($match['id'] ?? 'WAF-EXPLOIT-SIG'),
            (string) ($match['description'] ?? 'Exploit signature matched.'),
            [
                'category'    => (string) ($match['category'] ?? 'Exploit Signature'),
                'status_code' => 403,
            ]
        );
    }
}
