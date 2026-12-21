<?php
declare(strict_types=1);

namespace WebCareProScanner\WordPress;

use WebCareProScanner\Security\SecretVault;
use WebCareProScanner\Vault\SqliteVault;

if (!defined('ABSPATH')) {
    exit;
}

/** Bind the preview to the current owner, issue, account, action and recipient for five minutes. */
final class AccountAction {
    private const array ACTIONS = ['assign_default_role', 'delete_user', 'strip_capabilities', 'reassign_orphaned_posts'];

    private static function unavailable(): array {
        return ['success' => false, 'error' => __('The selection changed or is no longer eligible. Refresh and review the current account and posts.', 'webcare-pro-security')];
    }

    public static function handle(array $data, bool $commit): array {
        $allowed = ['issue_id', 'user_id', 'action', 'reassign_to'];
        if ($commit) {
            $allowed[] = 'revision';
            $allowed[] = 'expires';
        }
        $action = $data['action'] ?? '';
        $id = $data['user_id'] ?? null;
        $issue = $data['issue_id'] ?? null;
        $recipient = $data['reassign_to'] ?? null;
        $expires = $commit ? ($data['expires'] ?? null) : time() + 300;
        if (!AccountRecovery::administrator() || array_diff(array_keys($data), $allowed)
            || !in_array($action, self::ACTIONS, true) || !is_int($id) || $id < 1 || !is_int($issue) || $issue < 1
            || !is_int($expires) || $expires < time() || $expires > time() + 300
            || ($commit && (!is_string($data['revision'] ?? null) || !preg_match('/^[a-f0-9]{64}$/D', $data['revision'])))) {
            return self::unavailable();
        }
        $finding = SqliteVault::getFinding($issue);
        $types = match ($action) {
            'assign_default_role' => ['user_missing_capabilities'],
            'strip_capabilities' => ['suspicious_user_capabilities', 'injected_user_capabilities'],
            'delete_user' => ['injected_user_capabilities'],
            'reassign_orphaned_posts' => ['orphaned_post_author'],
        };
        if (($finding['status'] ?? '') !== 'open' || ($finding['engine'] ?? '') !== 'wordpress-users'
            || !in_array($finding['type'] ?? '', $types, true)) {
            return self::unavailable();
        }
        $path = $finding['file_path'] ?? '';
        $selection = null;
        $roles = [];
        $count = 0;
        if ($action === 'reassign_orphaned_posts') {
            if ($path !== 'author:' . $id || !is_int($recipient)) {
                return self::unavailable();
            }
            $selection = PostAuthorRepair::selection($id, $recipient);
            if (!$selection) {
                return self::unavailable();
            }
            $bound = $selection;
            $count = count($selection['items']);
        } else {
            $deleting = $action === 'delete_user';
            if (($deleting ? $recipient !== 'current' : $recipient !== null) || !AccountRecovery::editable($id, $deleting)
                || RecoveredAccount::pending($id)) {
                return self::unavailable();
            }
            $account = get_userdata($id);
            if (!$account || $path !== 'user:' . $id . ' (' . $account->user_login . ')') {
                return self::unavailable();
            }
            $roles = array_values($account->roles);
            if (($action === 'assign_default_role' && ($roles || $account->caps))
                || ($action === 'strip_capabilities' && (!$roles || in_array('administrator', $roles, true)
                    || !array_diff_key($account->caps, array_flip($roles))))) {
                return self::unavailable();
            }
            if ($deleting) {
                $posts = AccountRecovery::transferable_posts($id);
                if ($posts === null) {
                    return ['success' => false, 'error' => __('The profile or its content cannot be safely recovered here. Review it in WordPress Users.', 'webcare-pro-security')];
                }
                $count = count($posts);
            }
            $bound = [$account->user_login, $account->user_email, $account->user_registered, $account->caps, $posts ?? []];
        }
        $binding = [get_current_user_id(), $action, $id, $issue, $recipient, $bound, $expires];
        $revision = hash_hmac('sha256', 'account-action/' . json_encode($binding, JSON_THROW_ON_ERROR), SecretVault::get_key());
        if (!$commit) {
            return [
                'success' => true, 'action' => $action, 'user_id' => $id, 'revision' => $revision, 'expires' => $expires,
                'roles' => $roles, 'items' => $count, 'post_ids' => array_column($selection['items'] ?? [], 'post_id'),
                'more' => $selection['more'] ?? false,
            ];
        }
        if (!hash_equals($revision, $data['revision'])) {
            return self::unavailable();
        }
        $manager = new UserRemediationManager();
        $result = match ($action) {
            'assign_default_role' => $manager->assign_default_role($id),
            'strip_capabilities' => $manager->strip_injected_capabilities($id),
            'delete_user' => $manager->delete_user($id, get_current_user_id(), $posts ?? []),
            'reassign_orphaned_posts' => PostAuthorRepair::apply($selection),
        };
        if (!empty($result['success'])) {
            $result['verification'] = 'verified';
            $result['message'] .= ' ' . __('Run another scan to check the finding.', 'webcare-pro-security');
        }
        return $result;
    }
}
