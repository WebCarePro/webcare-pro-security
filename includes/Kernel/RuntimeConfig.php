<?php
declare(strict_types=1);

namespace WebCareProScanner\Kernel;

use WebCareProScanner\Core\RuntimeConfigCache;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * RuntimeConfig
 *
 * Clean-slate Kernel domain OPcache-resident configuration snapshot facade
 * (`runtime-config.php`, 0600 inside private Vault) eliminating non-autoloaded
 * wp_options queries on public frontend traffic.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class RuntimeConfig {

    public static function getPath(): string {
        return RuntimeConfigCache::get_cache_path();
    }

    /**
     * @return array<string, mixed>|null
     */
    public static function load(): ?array {
        return RuntimeConfigCache::load_for_request();
    }

    public static function compile(): bool {
        return RuntimeConfigCache::compile();
    }

    public static function purge(): void {
        RuntimeConfigCache::purge();
    }

    public static function registerInvalidationHooks(): void {
        RuntimeConfigCache::register_invalidation_hooks();
    }

    public static function resetCache(): void {
        RuntimeConfigCache::reset_cache();
    }
}
