<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall;

if (!defined('ABSPATH')) {
    exit;
}

/** Limit recovery previews to a local decision and a possible task. No URL, payload or IP. */
final class RescueDecision {
    public static function preview(array $event): ?array {
        $when   = (int) ($event['ts'] ?? 0);
        $action = strtolower((string) ($event['action_taken'] ?? ''));
        if ($when <= 0 || $when > time() || !in_array($action, ['blocked', 'challenged', 'rate_limited'], true)) {
            return null;
        }
        $path   = strtolower((string) wp_parse_url((string) ($event['request_uri'] ?? ''), PHP_URL_PATH));
        $family = match (true) {
            str_ends_with($path, '/admin-ajax.php') => 'ajax',
            str_contains($path, '/wp-json/')       => 'rest',
            str_ends_with($path, '/wp-login.php')  => 'login',
            default                              => 'web',
        };
        $task = match (true) {
            $family === 'login' || str_contains($path, '/my-account/') => 'login',
            str_contains($path, '/checkout'), str_contains($path, '/wc-api/'),
            str_contains($path, '/webhook') => 'checkout',
            str_contains($path, '/wp/v2/posts'), str_contains($path, '/wp/v2/pages'),
            str_ends_with($path, '/post.php'), str_contains($path, '/elementor/') => 'editor',
            str_contains($path, '/contact-form-7/'), str_contains($path, '/wpforms/') => 'forms',
            default => 'other',
        };
        $method = strtoupper((string) ($event['request_method'] ?? ''));
        $rule   = (string) ($event['rule_id'] ?? '');
        return [
            'occurred_at'    => gmdate('c', $when),
            'task'           => $task,
            'route_family'   => $family,
            'action_taken'   => $action,
            'request_method' => in_array($method, ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD'], true) ? $method : '',
            'rule_id'        => preg_match('/\A[A-Z][A-Z0-9_-]{1,63}\z/', $rule) ? $rule : '',
        ];
    }
}
