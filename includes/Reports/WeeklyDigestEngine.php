<?php
declare(strict_types=1);

namespace WebCareProScanner\Reports;

use WebCareProScanner\Firewall\WafFileLogger;
use WebCareProScanner\Scan\ScanOutcome;

if (!defined('ABSPATH')) {
    exit;
}

/** A short message for the normal notification renderer. No raw events or file paths. */
final class WeeklyDigestEngine {
    public static function message(): string {
        $stats = WafFileLogger::get_log_stats('7days');
        $events = isset($stats['blocked'], $stats['total_intercepted'])
            ? sprintf(
                /* translators: 1: blocked requests, 2: logged events. */
                __('The local logs for the last seven UTC dates contain %1$s blocks across %2$s events.', 'webcare-pro-security'),
                number_format_i18n($stats['blocked']),
                number_format_i18n($stats['total_intercepted'])
            )
            : __('Local firewall counts are unavailable. Check Activity and log storage.', 'webcare-pro-security');

        return sprintf(
            /* translators: 1: firewall log summary, 2: recorded scan scope and state. */
            __('%1$s Latest scan on record — %2$s. Open Scan History for coverage and findings.', 'webcare-pro-security'),
            $events,
            ScanOutcome::latestLabel()
        );
    }
}
