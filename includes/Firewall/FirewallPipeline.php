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
 * Clean-slate Firewall domain L7 pipeline facade coordinating request evaluation
 * and Cloudflare Origin Lock duplicate-signature sleep state.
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

    /**
     * Determine whether origin PHP perimeter signatures already offloaded to Cloudflare Edge
     * may sleep for the current request (requires cryptographically verified Origin Lock).
     *
     * @param array<string, mixed>|null $settings
     */
    public static function shouldSleepEdgeOffloadedSignatures(?array $settings = null): bool {
        $cfg = $settings ?? (class_exists(SettingsManager::class) ? SettingsManager::get_settings() : []);
        if (empty($cfg['cloudflare_sleep_duplicate_origin_rules'])) {
            return false;
        }
        return ClientIpTrust::isVerifiedOriginLockRequest();
    }
}
