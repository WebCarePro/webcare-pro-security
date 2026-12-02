<?php
declare(strict_types=1);

namespace WebCareProScanner\Contracts;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * SmartRuleClass
 *
 * Authoritative 4-class taxonomy for firewall & adaptive rules:
 * - Protective: Ecosystem-specific threat defenses auto-armed when detected (unless opted out).
 * - ScopedCompatibilityExemption: Targeted false-positive compatibility shields for active builders/carts/integrations.
 * - OptionalOperational: Perimeter/network conveniences (e.g. Uptime Monitors) independent of plugins/themes.
 * - UniversalCore: Core signatures, SQL RASP, protocol guards always armed on every site.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
enum SmartRuleClass: string {
    case Protective                   = 'protective';
    case ScopedCompatibilityExemption = 'scoped_exemption';
    case OptionalOperational          = 'optional_operational';
    case UniversalCore                = 'universal_core';
}
