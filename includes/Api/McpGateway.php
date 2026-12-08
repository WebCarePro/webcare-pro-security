<?php
declare(strict_types=1);

namespace WebCareProScanner\Api;

use WebCareProScanner\System\SettingsManager;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * McpGateway
 *
 * Clean-slate Api domain facade for the opt-in MCP JSON-RPC 2.0 & OAuth 2.1
 * gateway. Dynamic Client Registration (DCR) is strictly closed by default and
 * opened only through an explicit time-boxed admin pairing window persisted in
 * Vault\FastStateStore (zero wp_options writes).
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class McpGateway {

    public const int DEFAULT_PAIRING_SECONDS = 900;

    public static function isEnabled(): bool {
        return (bool) SettingsManager::get('mcp_enabled', false);
    }

    public static function isDcrOpen(): bool {
        return McpOAuthServer::is_dcr_registration_open();
    }

    public static function openPairingWindow(int $durationSeconds = self::DEFAULT_PAIRING_SECONDS): int {
        return McpOAuthServer::open_dcr_pairing_window($durationSeconds);
    }

    public static function closePairingWindow(): void {
        McpOAuthServer::close_dcr_pairing_window();
    }

    public static function getPairingWindowUntil(): int {
        return McpOAuthServer::get_dcr_pairing_window_until();
    }

    /**
     * @return array{mcp_enabled: bool, dcr_permanently_enabled: bool, dcr_open: bool, pairing_until: int, remaining_seconds: int}
     */
    public static function getPairingStatus(): array {
        $enabled   = self::isEnabled();
        $permanent = (bool) SettingsManager::get('mcp_dcr_enabled', false);
        $until     = self::getPairingWindowUntil();
        $remaining = max(0, $until - time());

        return [
            'mcp_enabled'             => $enabled,
            'dcr_permanently_enabled' => $permanent,
            'dcr_open'                => $enabled && ($permanent || $remaining > 0),
            'pairing_until'           => $remaining > 0 ? $until : 0,
            'remaining_seconds'       => $remaining,
        ];
    }
}
