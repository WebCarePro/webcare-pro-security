<?php
declare(strict_types=1);

namespace WebCareProScanner\WordPress;

use WebCareProScanner\Firewall\Core\WafVaultManager;
use WebCareProScanner\Security\RotationFile;
use WebCareProScanner\Security\SecretVault;

if (!defined('ABSPATH')) {
    exit;
}

/** Explicit, single-account changes with an encrypted, checked recovery record. */
class UserRemediationManager {
    private string $backup_dir;

    public function __construct() {
        $this->backup_dir = WafVaultManager::require_private_subdir('remediation-backups') ?? '';
    }

    private static function unavailable(): array {
        return ['success' => false, 'error' => __('The account, permissions or private recovery copy could not be verified. Refresh before trying again.', 'webcare-pro-security')];
    }

    /** The missing-role tool cannot promote an account. */
    public function assign_default_role(int $user_id, $role = null): array {
        if (!in_array($role, [null, 'subscriber'], true)) {
            return self::unavailable();
        }
        return $this->change_access($user_id, 'assign_role', ['subscriber' => true]);
    }

    public function strip_injected_capabilities(int $user_id): array {
        $user = AccountRecovery::editable($user_id) ? get_userdata($user_id) : false;
        if (!$user || !$user->roles || in_array('administrator', $user->roles, true)) {
            return self::unavailable();
        }
        return $this->change_access($user_id, 'strip_capabilities', array_fill_keys($user->roles, true));
    }

    private function change_access(int $user_id, string $action, array $expected): array {
        $saved = AccountRecovery::save($this->backup_dir, $user_id, $action, $expected);
        if (!$saved || !AccountRecovery::change_access($saved)) {
            return self::unavailable();
        }
        return [
            'success' => true, 'action' => $action, 'user_id' => $user_id, 'backup_file' => $saved['backup_file'],
            'message' => __('Access change verified. Review the saved copy under Recovery → Undo & Rollback.', 'webcare-pro-security'),
        ];
    }

    public function delete_user(int $user_id, ?int $reassign_to = null, ?array $reviewed_posts = null): array {
        if ($reassign_to !== get_current_user_id() || !current_user_can('edit_others_posts') || !current_user_can('edit_others_pages')) {
            return ['success' => false, 'error' => __('Confirm where to keep this account’s posts before deleting it.', 'webcare-pro-security')];
        }
        $posts = AccountRecovery::transferable_posts($user_id);
        if ($posts === null || ($reviewed_posts !== null && $posts !== $reviewed_posts)) {
            return self::unavailable();
        }
        $saved = AccountRecovery::save($this->backup_dir, $user_id, 'delete_account');
        if (!$saved || $posts !== AccountRecovery::transferable_posts($user_id)) {
            return self::unavailable();
        }
        if (!function_exists('wp_delete_user')) {
            require_once ABSPATH . 'wp-admin/includes/user.php';
        }
        if (!wp_delete_user($user_id, $reassign_to) || get_userdata($user_id)
            || !AccountRecovery::transferred($user_id, $reassign_to, $posts)) {
            return ['success' => false, 'error' => __('Check the account and post authors in WordPress before retrying. The saved core profile is in Recovery.', 'webcare-pro-security')];
        }
        return [
            'success' => true, 'action' => 'delete_user', 'user_id' => $user_id, 'backup_file' => $saved['backup_file'],
            'message' => __('Account removed. Posts were reassigned to you. A core profile copy is available in Recovery.', 'webcare-pro-security'),
        ];
    }

    /** The confirmation is specific to this administrator, the current file and its live eligibility. */
    private function revision(array $data, string $state): string {
        $digest = RotationFile::digest($this->backup_dir . '/' . $data['backup_file']);
        return hash_hmac('sha256', 'account/' . $digest . '/' . get_current_user_id() . '/' . $state, SecretVault::get_key());
    }

    public function restore_user(string $backup_file, ?string $revision = null): array {
        $data = AccountRecovery::read($this->backup_dir, $backup_file);
        if (!$data) {
            return self::unavailable();
        }
        $state = AccountRecovery::state($data);
        if ($revision !== null && !hash_equals($this->revision($data, $state), $revision)) {
            return self::unavailable();
        }
        $ok = match ($state) {
            'missing' => AccountRecovery::recreate($data),
            'access' => AccountRecovery::change_access($data, true),
            'matches' => true,
            default => false,
        };
        if (!$ok) {
            return self::unavailable();
        }
        return [
            'success' => true, 'user_id' => $data['user_id'], 'verification' => 'verified',
            'message' => $state === 'missing'
                ? __('Profile and roles verified. Confirm the account owner and use WordPress Users to reset the password. Previous sessions and reassigned posts stay unchanged.', 'webcare-pro-security')
                : __('The saved access settings were verified. Login credentials and profile fields are unchanged.', 'webcare-pro-security'),
        ];
    }

    /** Stop on unreadable records and return only the fields required for an informed review. */
    public function list_user_backups(): array {
        if ($this->backup_dir === '' || !AccountRecovery::administrator()) {
            throw new \RuntimeException('storage');
        }
        $rows = [];
        $seen = 0;
        foreach (new \FilesystemIterator($this->backup_dir, \FilesystemIterator::SKIP_DOTS) as $entry) {
            if (++$seen > 1024) {
                throw new \RuntimeException('capacity');
            }
            $name = $entry->getFilename();
            if (!str_starts_with($name, 'user_')) {
                continue;
            }
            $data = AccountRecovery::read($this->backup_dir, $name);
            if (!$data || count($rows) >= 512) {
                throw new \RuntimeException('verification');
            }
            $state = AccountRecovery::state($data);
            $rows[] = [
                'user_id' => $data['user_id'], 'user_login' => $data['user']['user_login'],
                'created_at' => $data['created_at'], 'roles' => $data['roles'], 'state' => $state,
                'direct_grants' => count(array_diff_key($data['caps'], array_flip($data['roles']))),
                'backup_file' => $name, 'revision' => $this->revision($data, $state),
            ];
        }
        usort($rows, static fn($a, $b) => [$b['created_at'], $b['backup_file']] <=> [$a['created_at'], $a['backup_file']]);
        return $rows;
    }

    public function delete_backup_file(string $file, string $revision): array {
        $data = AccountRecovery::read($this->backup_dir, $file);
        if (!$data || !current_user_can('delete_users') || !hash_equals($this->revision($data, AccountRecovery::state($data)), $revision)
            || \WebCareProScanner\Remediation\TransactionalRemediation::references_account($file)) {
            return ['success' => false, 'error' => __('The recovery copy changed, is protected by a repair record or is unavailable. Refresh to review it.', 'webcare-pro-security')];
        }
        $path = $this->backup_dir . '/' . $file;
        wp_delete_file($path);
        clearstatcache(true, $path);
        if (file_exists($path) || is_link($path) || SecretVault::sync_directory_metadata($this->backup_dir) !== true) {
            return self::unavailable();
        }
        return ['success' => true, 'verification' => 'verified', 'message' => __('The saved profile copy was removed.', 'webcare-pro-security')];
    }
}
