<?php
declare(strict_types=1);
namespace WebCareProScanner\Findings;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * FindingTranslator
 *
 * Translates complex, technical security scanner finding slugs and AST evidence
 * into a structured 3-part schema answering the top 3 questions of non-technical store owners:
 *  1. What is this?
 *  2. Is my store/checkout safe?
 *  3. What should I do?
 */
class FindingTranslator {

    /**
     * Translate a finding into plain-English non-technical explanations.
     *
     * @param array $finding
     * @return array [
     *   'what_is_this' => string,
     *   'is_store_safe' => string,
     *   'recommended_action' => string,
     *   'action_button_label' => string
     * ]
     */
    public static function translate(array $finding): array {
        $engine = strtolower($finding['engine'] ?? '');
        $type   = strtolower($finding['type'] ?? '');
        $path   = $finding['file_path'] ?? '';
        $basename = basename($path);

        // 0. Scan Engine Diagnostics / Incomplete Audit Notices
        if ($engine === 'scan-diagnostics' || $type === 'scan_engine_degraded') {
            return [
                'what_is_this'        => !empty($finding['description']) ? $finding['description'] : __('One of the background security audit engines encountered a database or runtime error and could not complete.', 'webcare-pro-security'),
                'is_store_safe'       => __('Your store continues operating normally, but this specific security check was incomplete. Other independent engines still ran.', 'webcare-pro-security'),
                'recommended_action'  => __('Review the engine diagnostic reason, verify database permissions or PHP logs, and re-run the scan.', 'webcare-pro-security'),
                'action_button_label' => __('Inspect Engine Diagnostic', 'webcare-pro-security'),
            ];
        }

        // 1. Webshells, Backdoors & Disguised Upload Polyglots
        if (strpos($engine, 'malware') !== false || strpos($engine, 'uploads') !== false || strpos($type, 'webshell') !== false || strpos($type, 'backdoor') !== false || strpos($type, 'suspected_file') !== false) {
            return [
                /* translators: %s: file basename */
                'what_is_this'        => sprintf(__('A suspicious script, disguised upload polyglot, or backdoor (%s) was detected. It contains code or archive stubs commonly used by attackers to gain unauthorized control.', 'webcare-pro-security'), $basename),
                'is_store_safe'       => __('Your payment gateways (Stripe/PayPal) process credit cards on isolated secure servers, but this file poses an execution risk and must be isolated immediately.', 'webcare-pro-security'),
                'recommended_action'  => __('Move this file to Safe Quarantine. It will be immediately neutralized, and you can undo the quarantine in 1 click if needed.', 'webcare-pro-security'),
                'action_button_label' => __('Quarantine File (1-Click Safe)', 'webcare-pro-security'),
            ];
        }

        // 1b. Exposed Configuration Backups & Database Utilities
        if ($type === 'exposed_config_backup' || $type === 'exposed_db_tool') {
            return [
                /* translators: %s: file basename */
                'what_is_this'        => sprintf(__('An exposed configuration backup or standalone database utility (%s) was found in your public web root.', 'webcare-pro-security'), $basename),
                'is_store_safe'       => __('Automated bots actively scan for backup copies of wp-config.php and database tools to harvest database credentials.', 'webcare-pro-security'),
                'recommended_action'  => __('Isolate or delete this exposed backup/utility file immediately so visitors and bots cannot download it.', 'webcare-pro-security'),
                'action_button_label' => __('Quarantine Exposed File', 'webcare-pro-security'),
            ];
        }

        // 2. ActionScheduler & Database Trojans
        if (strpos($engine, 'database') !== false || strpos($type, 'actionscheduler') !== false || strpos($type, 'cron') !== false) {
            return [
                'what_is_this'        => __('A background automated task in your database was found pointing to suspicious code or an orphaned execution hook.', 'webcare-pro-security'),
                'is_store_safe'       => __('Your customer database and store orders remain intact, but background tasks can be scheduled to run silently without your knowledge.', 'webcare-pro-security'),
                'recommended_action'  => __('Delete or purge this orphaned database task to keep your server fast and clean.', 'webcare-pro-security'),
                'action_button_label' => __('Purge Background Hook', 'webcare-pro-security'),
            ];
        }

        // 3. Plugin, Theme & Core Integrity
        if (strpos($engine, 'integrity') !== false) {
            if ($type === 'unknown_plugin_file' || $type === 'unknown_theme_file') {
                if (!empty($finding['malware_corroborated'])) {
                    return [
                        /* translators: %s: file basename */
                        'what_is_this'        => sprintf(__('An unlisted file (%s) was found inside an installed plugin or theme AND flagged by our malware scanners for suspicious executable code.', 'webcare-pro-security'), $basename),
                        'is_store_safe'       => __('High risk: attackers sometimes hide malicious scripts inside existing plugin or theme folders to blend in.', 'webcare-pro-security'),
                        'recommended_action'  => __('Review the code in View Code / Visual Diff, then Move to Safe Quarantine or run Surgical Clean immediately.', 'webcare-pro-security'),
                        'action_button_label' => __('Quarantine Suspicious File', 'webcare-pro-security'),
                    ];
                }

                return [
                    /* translators: %s: file basename */
                    'what_is_this'        => sprintf(__('File %s is inside an installed plugin/theme folder, is not listed in our baseline manifest for this version, AND our malware scanner found NO malicious code inside it.', 'webcare-pro-security'), $basename),
                    'is_store_safe'       => __('Likely safe — this commonly happens with commercial/Pro add-ons, custom developer snippets, or compiled assets built by the plugin itself. Deleting it blindly can break features.', 'webcare-pro-security'),
                    'recommended_action'  => __('Do NOT delete it unless you are certain it does not belong. If you recognize this plugin add-on or custom feature, click "Mark as Trusted (Whitelist)". Use reversible Quarantine only if unexpected.', 'webcare-pro-security'),
                    'action_button_label' => __('Review or Mark as Trusted', 'webcare-pro-security'),
                ];
            }

            if (strpos($type, 'unknown') !== false) {
                return [
                    /* translators: %s: file basename */
                    'what_is_this'        => sprintf(__('An unexpected extra file (%s) was found inside WordPress core directories where custom files do not normally belong.', 'webcare-pro-security'), $basename),
                    'is_store_safe'       => __('Extra executable scripts inside WordPress core folders require careful verification because plugins do not store files in core folders.', 'webcare-pro-security'),
                    'recommended_action'  => __('Inspect the file location. If you or your host did not place it there, isolate it in Safe Quarantine.', 'webcare-pro-security'),
                    'action_button_label' => __('Quarantine Unknown File', 'webcare-pro-security'),
                ];
            }

            if (strpos($type, 'missing_') !== false) {
                return [
                    /* translators: %s: file basename */
                    'what_is_this'        => sprintf(__('Some expected files in %s are missing on disk compared with the reference package manifest.', 'webcare-pro-security'), $basename),
                    'is_store_safe'       => __('This may happen after an interrupted update, partial deployment, or intentional removal of optional components.', 'webcare-pro-security'),
                    'recommended_action'  => __('If the plugin or theme is malfunctioning, reinstall it cleanly from WordPress Plugins/Themes or your vendor account.', 'webcare-pro-security'),
                    'action_button_label' => __('Review Component', 'webcare-pro-security'),
                ];
            }

            return [
                /* translators: %s: file basename */
                'what_is_this'        => sprintf(__('File %s differs from the official release checksum verified for this version.', 'webcare-pro-security'), $basename),
                'is_store_safe'       => __('Your store is operational. The file may contain a custom developer patch or may have been modified by an unauthorized script.', 'webcare-pro-security'),
                'recommended_action'  => __('View the visual diff to inspect modifications, or reinstall the official clean copy of the plugin.', 'webcare-pro-security'),
                'action_button_label' => __('View File Changes', 'webcare-pro-security'),
            ];
        }

        // 4. User Accounts & Weak Passwords
        if (strpos($engine, 'user') !== false || strpos($type, 'password') !== false || strpos($type, 'author') !== false) {
            if (strpos($type, 'app_password') !== false || strpos($type, 'application_password') !== false) {
                return [
                    'what_is_this'        => __('An active Application Password was detected on a privileged administrator account with no recorded usage.', 'webcare-pro-security'),
                    'is_store_safe'       => __('Application Passwords allow REST API access with administrator privileges. Unused credentials increase attack surface if exposed.', 'webcare-pro-security'),
                    'recommended_action'  => __('Review active application passwords in WP-Admin > Users > Edit Profile and revoke any unused or unrecognized keys.', 'webcare-pro-security'),
                    'action_button_label' => __('Manage App Passwords', 'webcare-pro-security'),
                ];
            }

            if (strpos($type, 'weak_password') !== false) {
                return [
                    'what_is_this'        => __('A user account on your site has a weak password that easily matches their username, email, or a common dictionary word.', 'webcare-pro-security'),
                    'is_store_safe'       => __('Automated bots attempt brute-force guessing against user accounts. An easy password is the #1 way attackers gain entry.', 'webcare-pro-security'),
                    'recommended_action'  => __('Require a password reset for this user or enforce two-factor authentication (2FA).', 'webcare-pro-security'),
                    'action_button_label' => __('Send Password Reset', 'webcare-pro-security'),
                ];
            }

            return [
                'what_is_this'        => __('A database user consistency issue or orphaned post author was discovered.', 'webcare-pro-security'),
                'is_store_safe'       => __('Yesâ€”this is a harmless database integrity gap from previously deleted users with remaining post records.', 'webcare-pro-security'),
                'recommended_action'  => __('Reassign orphaned posts to an active administrator or allow the automated cleanup to resolve it.', 'webcare-pro-security'),
                'action_button_label' => __('Resolve Author Link', 'webcare-pro-security'),
            ];
        }

        // 5. Default Fallback
        return [
            'what_is_this'        => !empty($finding['description']) ? $finding['description'] : __('A security advisory was flagged during the system inspection.', 'webcare-pro-security'),
            'is_store_safe'       => __('Your core store and customer checkout are protected by the active WebCare Pro firewall.', 'webcare-pro-security'),
            'recommended_action'  => __('Review the finding details and apply the recommended 1-click remediation if applicable.', 'webcare-pro-security'),
            'action_button_label' => __('Inspect Details', 'webcare-pro-security'),
        ];
    }
}
