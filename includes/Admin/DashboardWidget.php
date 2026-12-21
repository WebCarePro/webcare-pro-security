<?php
/** WordPress dashboard overview for administrators. */

declare(strict_types=1);

namespace WebCareProScanner\Admin;

if (!defined('ABSPATH')) {
    exit;
}

use WebCareProScanner\Scan\ScanOutcome;
use WebCareProScanner\System\SettingsManager;
use WebCareProScanner\Firewall\WafFileLogger;
use WebCareProScanner\Firewall\RescueAssistantManager;

final class DashboardWidget {

    /**
     * Register the security overview dashboard widget.
     */
    public static function register(): void {
        if (!current_user_can('manage_options')) {
            return;
        }

        self::enqueue_styles();

        wp_add_dashboard_widget(
            'webcareproscan_security_overview',
            esc_html__('WebCare Pro Security Overview', 'webcare-pro-security'),
            [self::class, 'render']
        );
    }

    /**
     * Enqueue Dashboard Widget styles cleanly via WordPress style queue.
     */
    public static function enqueue_styles(): void {
        if (!function_exists('wp_register_style') || !function_exists('wp_enqueue_style') || !function_exists('wp_add_inline_style')) {
            return;
        }
        $ver = defined('WEBCAREPROSCAN_VERSION') ? WEBCAREPROSCAN_VERSION : '0.0.1';
        wp_register_style('webcareproscan-dashboard-widget', false, [], $ver);
        wp_enqueue_style('webcareproscan-dashboard-widget');
        $css = <<<'CSS'
.webcare-widget-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
    padding-bottom: 12px;
    border-bottom: 1px solid #e2e8f0;
    margin-bottom: 12px;
}
.webcare-status-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 10px;
    border-radius: 9999px;
    font-size: 12px;
    font-weight: 600;
}
.webcare-status-protected {
    background: #ecfdf5;
    color: #047857;
    border: 1px solid #a7f3d0;
}
.webcare-status-safe {
    background: #fffbeb;
    color: #b45309;
    border: 1px solid #fde68a;
}
.webcare-privacy-tag {
    font-size: 11px;
    color: #475569;
    display: inline-flex;
    align-items: center;
    gap: 4px;
}
.webcare-kpi-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(min(100%, 100px), 1fr));
    overflow-wrap: anywhere;
    gap: 8px;
    margin-bottom: 14px;
}
.webcare-kpi-box {
    background: #f8fafc;
    border: 1px solid #e2e8f0;
    border-radius: 6px;
    padding: 10px 8px;
    text-align: center;
}
.webcare-kpi-num {
    font-size: 18px;
    font-weight: 700;
    line-height: 1.2;
    margin-bottom: 2px;
}
.webcare-kpi-label {
    font-size: 11px;
    color: #475569;
    font-weight: 500;
    line-height: 1.3;
}
.webcare-widget-footer {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
    padding-top: 10px;
    border-top: 1px solid #e2e8f0;
}
.webcare-widget-links {
    display: inline-flex;
    align-items: center;
    gap: 12px;
    font-size: 12px;
}
.webcare-widget-links a {
    color: #4f46e5;
    text-decoration: none;
    font-weight: 500;
}
.webcare-widget-links a:hover {
    text-decoration: underline;
    color: #4338ca;
}
@media (max-width: 480px) {
    .webcare-kpi-grid {
        grid-template-columns: 1fr;
    }
}
CSS;
        wp_add_inline_style('webcareproscan-dashboard-widget', $css);
    }

    /**
     * Render the dashboard widget content.
     */
    public static function render(): void {
        // 1. Safe Mode / Protection Status (O(1) memory/transient lookup)
        $pause_state = class_exists(RescueAssistantManager::class) ? RescueAssistantManager::get_pause_status() : [];
        $is_safe_mode = !empty($pause_state['paused']);
        $safe_mode_remaining = (int) ($pause_state['seconds_remaining'] ?? 0);

        $today = WafFileLogger::get_log_stats('today');
        $settings = SettingsManager::get_settings();
        $enabled = !empty($settings['waf_enabled']) && ($settings['waf_mode'] ?? '') !== 'disabled';
        $mode = !$enabled ? __('Firewall off', 'webcare-pro-security')
            : (($settings['waf_mode'] ?? '') === 'learning'
                ? __('Firewall learning', 'webcare-pro-security')
                : __('Firewall enabled', 'webcare-pro-security'));
        $dashboard_url = RouteRegistry::url('webcare-pro-security');
        $waf_logs_url = RouteRegistry::url('webcare-pro-logs', 'firewall');
        $history_url = RouteRegistry::url('webcare-pro-logs', 'scans');

        ?>
        <div class="webcare-widget-wrapper" style="margin: -6px -12px -12px; padding: 14px 16px; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen-Sans, Ubuntu, Cantarell, sans-serif;">

            <!-- 1. Header Status Strip -->
            <div class="webcare-widget-header">
                <div>
                    <?php if ($is_safe_mode) : ?>
                        <span class="webcare-status-pill webcare-status-safe">
                            <span class="dashicons dashicons-warning" style="font-size: 14px; line-height: 1;"></span>
                            <?php
                            $min = floor($safe_mode_remaining / 60);
                            $sec = $safe_mode_remaining % 60;
                            /* translators: 1: minutes, 2: seconds */
                            echo esc_html(sprintf(__('Safe Mode Active (%1$02d:%2$02d left)', 'webcare-pro-security'), $min, $sec));
                            ?>
                        </span>
                    <?php else : ?>
                        <span class="webcare-status-pill <?php echo esc_attr($enabled ? 'webcare-status-protected' : 'webcare-status-safe'); ?>">
                            <?php echo esc_html($mode); ?>
                        </span>
                    <?php endif; ?>
                </div>
                <div class="webcare-privacy-tag">
                    <span class="dashicons dashicons-lock" style="font-size: 12px; line-height: 1;"></span>
                    <?php esc_html_e('Local scanning', 'webcare-pro-security'); ?>
                </div>
            </div>
            <div class="webcare-kpi-grid">
                <div class="webcare-kpi-box">
                    <div class="webcare-kpi-num">
                        <?php echo esc_html(isset($today['blocked']) ? number_format_i18n($today['blocked']) : __('Unavailable', 'webcare-pro-security')); ?>
                    </div>
                    <div class="webcare-kpi-label"><?php esc_html_e('Blocked Today (UTC)', 'webcare-pro-security'); ?></div>
                </div>
                <div class="webcare-kpi-box">
                    <div class="webcare-kpi-num">
                        <?php echo esc_html(isset($today['total_intercepted']) ? number_format_i18n($today['total_intercepted']) : __('Unavailable', 'webcare-pro-security')); ?>
                    </div>
                    <div class="webcare-kpi-label"><?php esc_html_e('Logged events today (UTC)', 'webcare-pro-security'); ?></div>
                </div>
                <div class="webcare-kpi-box">
                    <div class="webcare-kpi-label"><?php esc_html_e('Latest scan', 'webcare-pro-security'); ?></div>
                    <a href="<?php echo esc_url($history_url); ?>"><?php echo esc_html(ScanOutcome::latestLabel()); ?></a>
                </div>
            </div>
            <div class="webcare-widget-footer">
                <a href="<?php echo esc_url($dashboard_url); ?>" class="button button-primary" style="background: #4f46e5; border-color: #4338ca; font-weight: 600; font-size: 12px; height: 30px; line-height: 28px;">
                    <?php esc_html_e('Open Security Dashboard', 'webcare-pro-security'); ?>
                </a>

                <div class="webcare-widget-links">
                    <a href="<?php echo esc_url($waf_logs_url); ?>">
                        <?php esc_html_e('View Firewall Logs', 'webcare-pro-security'); ?>
                    </a>
                    <span>·</span>
                    <a href="<?php echo esc_url($history_url); ?>">
                        <?php esc_html_e('Review Scan History', 'webcare-pro-security'); ?>
                    </a>
                </div>
            </div>
        </div>
        <?php
    }
}
