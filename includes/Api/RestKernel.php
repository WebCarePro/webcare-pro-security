<?php
declare(strict_types=1);

namespace WebCareProScanner\Api;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * RestKernel
 *
 * Clean-slate REST routing kernel delegating to lazy domain-scoped controllers
 * under `includes/Api/Controllers/` with consistent administrator capability enforcement.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class RestKernel {

    public const string NAMESPACE = 'webcare-pro-security/v1';

    /**
     * Register all domain-scoped REST API controllers.
     */
    public static function register(): void {
        RestRouter::register();
    }

    /**
     * Standard permission callback for privileged security control-plane endpoints.
     */
    public static function canManageSecurity(): bool {
        return function_exists('current_user_can') && current_user_can('manage_options');
    }
}
