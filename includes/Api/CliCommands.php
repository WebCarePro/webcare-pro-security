<?php
declare(strict_types=1);

namespace WebCareProScanner\Api;

use WebCareProScanner\Cli\WafCliCommand;
use WebCareProScanner\Firewall\CAF\CloudflareIpListSynchronizer;
use WebCareProScanner\Edge\FreePlanAdvisor;
use WebCareProScanner\Edge\FreePlanOrchestrator;
use WebCareProScanner\Integrity\PluginIntegrity;
use WebCareProScanner\Integrity\ThemeIntegrity;
use WebCareProScanner\Kernel\EnvironmentGate;
use WebCareProScanner\Kernel\PrivacyGateway;
use WebCareProScanner\Scanner\AdvisoryMatcher;
use WebCareProScanner\Scanner\SelectiveIntelSync;
use WebCareProScanner\Vault\VaultLocator;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * CliCommands
 *
 * Clean-slate WP-CLI command surface uniting WAF commands (`WafCliCommand`)
 * with Sprint 5 Cloudflare Free 4+1 edge commands, local offline CVE matching,
 * and zero-MySQL Vault status commands.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class CliCommands {

    /**
     * Register all `wp webcare ...` WP-CLI subcommands when running under WP-CLI.
     */
    public static function register(): void {
        if (!defined('WP_CLI') || !WP_CLI || !class_exists('\\WP_CLI')) {
            return;
        }

        if (class_exists(WafCliCommand::class)) {
            WafCliCommand::register();
        }

        \WP_CLI::add_command('webcare edge preview', static function (): void {
            $preview = FreePlanOrchestrator::compilePlanPreview();
            $preview['advisor'] = FreePlanAdvisor::preview();
            \WP_CLI::line(wp_json_encode($preview, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) ?: '{}');
        });

        \WP_CLI::add_command('webcare edge capacity', static function (array $args): void {
            if (count($args) !== 1 || !FreePlanAdvisor::supports($args[0])) {
                \WP_CLI::error('Choose cache, redirect, compression, configuration, transform, custom or rate.');
                return;
            }
            $result = FreePlanAdvisor::capacity($args[0]);
            \WP_CLI::line(wp_json_encode($result, JSON_PRETTY_PRINT) ?: '{}');
            if (!$result['success']) {
                \WP_CLI::error('Capacity is unknown. Check the selected rule family in Cloudflare.');
            }
        });

        foreach (['preflight' => 'check', 'deploy' => 'apply', 'rollback' => 'rollback'] as $command => $action) {
            \WP_CLI::add_command('webcare edge ' . $command, static function () use ($action): void {
                $result = FreePlanOrchestrator::deployFullFreeOffload('', [], $action);
                \WP_CLI::line(wp_json_encode($result, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) ?: '{}');
                if (!$result['success']) {
                    \WP_CLI::error('Cloudflare operation incomplete. Review the reported reason and rollback status.');
                }
            });
        }

        \WP_CLI::add_command('webcare edge flush-bans', static function (): void {
            $res = ['synced_ips' => (new CloudflareIpListSynchronizer())->process_sync_queue()];
            \WP_CLI::line(wp_json_encode($res, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) ?: '{}');
        });

        \WP_CLI::add_command('webcare cve local-scan', static function (): void {
            $res = AdvisoryMatcher::scanInstalledInventory();
            \WP_CLI::line(wp_json_encode($res, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) ?: '{}');
        });

        \WP_CLI::add_command('webcare vault status', static function (): void {
            $root = VaultLocator::resolveRoot();
            $iso  = VaultLocator::verifyWebIsolation($root);
            $env  = EnvironmentGate::evaluate();
            $out  = [
                'vault_root'          => $root,
                'outside_docroot'     => VaultLocator::isOutsideDocroot($root),
                'web_isolation'       => $iso,
                'strict_local_mode'   => PrivacyGateway::isStrictLocalMode(),
                'environment_ok'      => !empty($env['compatible']),
                'custom_mysql_tables' => 0,
            ];
            \WP_CLI::line(wp_json_encode($out, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) ?: '{}');
        });

        \WP_CLI::add_command('webcare intel status', static function (): void {
            $status = SelectiveIntelSync::getStatus();
            \WP_CLI::line(wp_json_encode($status, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) ?: '{}');
        });

        \WP_CLI::add_command('webcare intel sync', static function (array $args, array $assocArgs): void {
            unset($args);
            if (!empty($assocArgs['local-dir']) && is_string($assocArgs['local-dir'])) {
                SelectiveIntelSync::$customLocalFeedDir = $assocArgs['local-dir'];
            }
            $res = SelectiveIntelSync::syncInstalledStack();
            \WP_CLI::line(wp_json_encode($res, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) ?: '{}');
        });

        \WP_CLI::add_command('webcare intel verify', static function (): void {
            $scanId   = 'cli-intel-' . gmdate('YmdHis');
            $pFind    = (new PluginIntegrity())->verify($scanId);
            $tFind    = (new ThemeIntegrity())->verify($scanId);
            $all      = array_merge($pFind, $tFind);
            $filtered = [];
            foreach ($all as $f) {
                $filtered[] = [
                    'engine'      => $f->engine,
                    'type'        => $f->type,
                    'severity'    => $f->severity,
                    'file_path'   => $f->file_path,
                    'description' => $f->description,
                ];
            }
            \WP_CLI::line(wp_json_encode([
                'status'        => SelectiveIntelSync::getStatus(),
                'finding_count' => count($filtered),
                'findings'      => $filtered,
            ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) ?: '{}');
        });
    }
}
