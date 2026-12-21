<?php
declare(strict_types=1);

namespace WebCareProScanner\Api\Controllers;

use WebCareProScanner\Security\VaultRotator;

if (!defined('ABSPATH')) {
    exit;
}

/** Authenticated CRUD requests use core REST cookie nonces and an independent administrator check. */
final class VaultController {
    public static function register(string $namespace, callable $permission): void {
        register_rest_route($namespace, '/vault/status', [
            'methods' => 'GET',
            'permission_callback' => $permission,
            'callback' => static fn() => self::respond(VaultRotator::run('status')),
        ]);
        register_rest_route($namespace, '/vault/rotation', [
            'methods' => 'POST',
            'permission_callback' => $permission,
            'callback' => [self::class, 'rotate'],
        ]);
    }

    public static function rotate(\WP_REST_Request $request): \WP_REST_Response|\WP_Error {
        $body = $request->get_json_params();
        $operation = $body['operation'] ?? '';
        $token = $body['token'] ?? '';
        if (!is_array($body) || array_diff(array_keys($body), ['operation', 'token'])
            || !is_string($operation) || !in_array($operation, VaultRotator::OPERATIONS, true)
            || !is_string($token) || !match ($operation) {
                'preview' => $token === '',
                'start' => preg_match('/^[a-f0-9]{64}$/D', $token) === 1,
                default => preg_match('/^[a-f0-9]{32}$/D', $token) === 1,
            }) {
            return new \WP_Error('invalid_rotation', __('Check the vault action and refresh status.', 'webcare-pro-security'), ['status' => 400]);
        }
        return self::respond(VaultRotator::run($operation, $token));
    }

    private static function respond(array|\WP_Error $result): \WP_REST_Response|\WP_Error {
        if (is_wp_error($result)) {
            return $result;
        }
        $response = new \WP_REST_Response($result);
        $response->header('Cache-Control', 'private, no-store');
        return $response;
    }
}
