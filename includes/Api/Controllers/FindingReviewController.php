<?php
declare(strict_types=1);

namespace WebCareProScanner\Api\Controllers;

use WebCareProScanner\Findings\FindingReview;

if (!defined('ABSPATH')) {
    exit;
}

final class FindingReviewController {
    public static function register(string $namespace, callable $permission): void {
        register_rest_route($namespace, '/finding-review', [
            'methods' => 'POST',
            'callback' => [self::class, 'review'],
            'permission_callback' => $permission,
        ]);
        register_rest_route($namespace, '/finding-review/exceptions', [
            'methods' => 'GET',
            'callback' => static fn () => FindingReview::listing(),
            'permission_callback' => $permission,
        ]);
    }

    public static function review(\WP_REST_Request $request): array|\WP_Error {
        $body = $request->get_json_params();
        return FindingReview::review(is_array($body) ? $body : []);
    }
}
