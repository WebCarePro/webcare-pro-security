<?php
declare(strict_types=1);

namespace WebCareProScanner\Cli;

use WebCareProScanner\Security\VaultRotator;

if (!defined('ABSPATH')) {
    exit;
}

final class VaultCliCommand {
    /**
     * Review, rotate or recover local encrypted data as a WordPress administrator.
     *
     * ## OPTIONS
     *
     * <operation>
     * : One of status, preview, start, step, rollback, finish, recover or claim.
     *
     * [--preview=<token>]
     * : Approval from the most recent preview, for start only.
     *
     * [--job=<id>]
     * : The current job identifier, for step, rollback, finish, recover or claim.
     */
    public static function execute(array $args, array $assoc): void {
        $operation = $args[0] ?? '';
        if (count($args) !== 1 || array_diff(array_keys($assoc), ['preview', 'job'])
            || (isset($assoc['preview']) && $operation !== 'start')
            || (isset($assoc['job']) && in_array($operation, ['start', 'status', 'preview'], true))) {
            \WP_CLI::error(__('Check the vault operation and its arguments.', 'webcare-pro-security'));
        }
        $token = $assoc['preview'] ?? $assoc['job'] ?? '';
        $result = VaultRotator::run($operation, is_string($token) ? $token : '');
        if (is_wp_error($result)) {
            \WP_CLI::error($result->get_error_message());
        }
        \WP_CLI::line((string) wp_json_encode($result));
    }
}
