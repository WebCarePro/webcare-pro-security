<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall;

use WebCareProScanner\Contracts\RequestContext;
use WebCareProScanner\Contracts\WafVerdict;
use WebCareProScanner\Firewall\Core\RequestPipeline;
use WebCareProScanner\System\SettingsManager;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * FirewallPipeline
 *
 * Firewall domain facade coordinating request evaluation.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class FirewallPipeline {

    public static function processIncomingRequest(): void {
        RequestPipeline::process_incoming_request();
    }

    /**
     * @param array<string, mixed>|null $settings
     */
    public static function evaluate(RequestContext $ctx, ?array $settings = null): ?WafVerdict {
        $resolved = $settings ?? (class_exists(SettingsManager::class) ? SettingsManager::get_settings() : []);
        return RequestPipeline::evaluate_pipeline($ctx, $resolved);
    }
}
