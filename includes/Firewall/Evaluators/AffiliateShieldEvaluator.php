<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall\Evaluators;

use WebCareProScanner\Contracts\EvaluatorFailurePolicy;
use WebCareProScanner\Contracts\RequestContext;
use WebCareProScanner\Contracts\RouteClass;
use WebCareProScanner\Contracts\WafEvaluatorInterface;
use WebCareProScanner\Contracts\WafVerdict;
use WebCareProScanner\Firewall\Core\AffiliateSecurityEngine;
use WebCareProScanner\System\SettingsManager;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * AffiliateShieldEvaluator
 *
 * Zero-waste capability-scoped evaluator for Affiliate Ecosystem Shield & Click-Fraud Armor (Rule #43).
 *
 * Registered into CompiledStackManifest ONLY when an affiliate plugin or theme ecosystem is active,
 * and further gated on runtime capability `affiliate`. Sites without affiliate plugins never
 * autoload or execute this evaluator.
 *
 * Author: Mir Alamin (WebCare Pro)
 * Senior Linux SysAdmin & WordPress Security Engineer
 */
final readonly class AffiliateShieldEvaluator implements WafEvaluatorInterface {

    public function get_module_id(): string {
        return 'affiliate-ecosystem-shield';
    }

    public function is_required(): bool {
        return false;
    }

    /**
     * @return array<RouteClass>
     */
    public function get_route_classes(): array {
        return [
            RouteClass::PublicGet,
            RouteClass::PublicMutation,
            RouteClass::Commerce,
            RouteClass::RestApi,
            RouteClass::AdminAjax,
        ];
    }

    /**
     * @return array<string>
     */
    public function get_required_capabilities(): array {
        return ['affiliate'];
    }

    public function get_failure_policy(): EvaluatorFailurePolicy {
        return EvaluatorFailurePolicy::DegradedLog;
    }

    public function compile_preload_ast(): array {
        return [
            'id'        => 'WAF-AFFILIATE-SHIELD',
            'category'  => 'Affiliate Defense',
            'evaluator' => self::class,
        ];
    }

    public function evaluate_runtime_request(RequestContext $ctx): ?WafVerdict {
        $settings = SettingsManager::get_settings();
        if (empty($settings['waf_affiliate_shield_enabled']) || !class_exists(AffiliateSecurityEngine::class)) {
            return null;
        }

        return AffiliateSecurityEngine::evaluate_request_verdict($ctx, $settings);
    }
}
