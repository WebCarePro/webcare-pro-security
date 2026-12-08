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
        $cfg = $settings ?? (class_exists(SettingsManager::class) ? SettingsManager::get_settings() : []);
        return ExploitSignatureEngine::evaluate_request_context($ctx, $cfg);
    }
}
