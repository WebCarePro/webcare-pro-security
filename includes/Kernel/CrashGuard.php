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
        if (class_exists(SystemCrashGuard::class) && method_exists(SystemCrashGuard::class, 'init')) {
            SystemCrashGuard::init();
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
        $minutes = max(1, min(120, (int) ceil(max(60, $durationSeconds) / 60)));
        if (class_exists(RescueAssistantManager::class) && method_exists(RescueAssistantManager::class, 'pause_waf')) {
            $res = RescueAssistantManager::pause_waf($minutes);
            return is_array($res) ? $res : ['paused' => true];
        }
        return ['paused' => false];
    }

    /**
     * @return array<string, mixed>
     */
    public static function clearSafeMode(): array {
        if (class_exists(RescueAssistantManager::class) && method_exists(RescueAssistantManager::class, 'resume_waf')) {
            $res = RescueAssistantManager::resume_waf();
            return is_array($res) ? $res : ['paused' => false];
        }
        return ['paused' => false];
    }
}
