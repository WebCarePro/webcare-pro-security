<?php
declare(strict_types=1);

namespace WebCareProScanner\Kernel;

use WebCareProScanner\Firewall\RescueAssistantManager;
use WebCareProScanner\System\CrashGuard as SystemCrashGuard;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * CrashGuard
 *
 * Clean-slate Kernel domain fatal-error circuit breaker and 15-minute Safe Mode
 * file marker facade.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class CrashGuard {

    public const int DEFAULT_SAFE_MODE_SECONDS = 900;

    public static function register(): void {
        if (class_exists(SystemCrashGuard::class)) {
            SystemCrashGuard::register_protection();
        }
    }

    public static function isSafeModeActive(): bool {
        if (!class_exists(RescueAssistantManager::class)) {
            return false;
        }
        $status = RescueAssistantManager::get_pause_status();
        return !empty($status['paused']);
    }

    /**
     * @return array<string, mixed>
     */
    public static function activateSafeMode(int $durationSeconds = self::DEFAULT_SAFE_MODE_SECONDS): array {
        if (class_exists(RescueAssistantManager::class)) {
            $res = RescueAssistantManager::pause_strict_firewall_15m();
            if (is_wp_error($res)) {
                return ['paused' => false, 'error' => $res->get_error_message()];
            }
            return is_array($res) ? $res : ['paused' => true];
        }
        return ['paused' => false];
    }

    /**
     * @return array<string, mixed>
     */
    public static function clearSafeMode(): array {
        if (class_exists(RescueAssistantManager::class)) {
            $res = RescueAssistantManager::resume_strict_firewall();
            return is_array($res) ? $res : ['paused' => false];
        }
        return ['paused' => false];
    }
}
