<?php
declare(strict_types=1);

namespace WebCareProScanner\Kernel;

use WebCareProScanner\Plugin;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * PluginKernel
 *
 * Clean-slate v0.0.1 runtime micro-bootstrapper enforcing EnvironmentGate
 * before activating route-gated security subsystems.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class PluginKernel {

    private static bool $booted = false;

    /**
     * Boot WebCare Pro Security & Firewall safely after verifying modern platform invariants.
     */
    public static function boot(): void {
        if (self::$booted) {
            return;
        }

        $env = EnvironmentGate::evaluate();
        if (!$env['compatible']) {
            return;
        }

        self::$booted = true;
        \WebCareProScanner\Core\RuntimeConfigCache::prime_boot_options();
        Plugin::get_instance();
    }

    public static function isBooted(): bool {
        return self::$booted;
    }

    public static function resetForTesting(): void {
        self::$booted = false;
    }
}
