<?php
declare(strict_types=1);

namespace WebCareProScanner\WordPress;

use WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine;
use WebCareProScanner\Security\PrivateSnapshot;
use WebCareProScanner\Security\RotationInventory;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Save only core identity, profile text and access settings. Authentication material,
 * active sessions and third-party metadata never enter the recovery record.
 */
final class AccountRecovery {
    private const array PROFILE = ['nickname', 'first_name', 'last_name', 'description', 'locale'];
    private const array FIELDS = ['ID', 'user_login', 'user_email', 'user_nicename', 'user_registered', 'user_url', 'display_name'];

    public static function administrator(): bool {
        return !is_multisite() && get_current_user_id() > 0 && current_user_can('manage_options') && current_user_can('list_users');
    }

    public static function editable(int $id, bool $deleting = false): bool {
        if (!self::administrator() || $id <= 1 || $id === get_current_user_id()
            || !current_user_can('edit_user', $id) || !current_user_can('promote_user', $id)
            || ($deleting && (!current_user_can('delete_user', $id) || !current_user_can('create_users')))) {
            return false;
        }
        $user = get_userdata($id);
        if (!$user) {
            return false;
        }
        if (in_array('administrator', $user->roles, true)) {
            $admins = get_users(['role' => 'administrator', 'number' => 2, 'fields' => 'ID']);
            if (count($admins) < 2) {
                return false;
            }
        }
        return true;
    }

    private static function identity(\WP_User $user): array {
        $row = [];
        foreach (self::FIELDS as $field) {
            $row[$field] = $field === 'ID' ? (int) $user->ID : (string) $user->$field;
        }
        return $row;
    }

    /** Recheck the current role catalog and the actor's grant authority at the point of use. */
    private static function allowed(array $caps, array $roles): bool {
        if (!current_user_can('promote_users') || count($caps) > 128 || count($roles) > 32) {
            return false;
        }
        $catalog = wp_roles()->roles;
        // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Respect the core editable_roles filter on admin, REST and WP-CLI requests.
        $editable = apply_filters('editable_roles', $catalog);
        foreach ($roles as $role) {
            if (!is_string($role) || !isset($catalog[$role], $editable[$role]) || ($caps[$role] ?? false) !== true) {
                return false;
            }
        }
        foreach ($caps as $key => $granted) {
            if (!is_string($key) || !is_bool($granted) || (isset($catalog[$key]) && !in_array($key, $roles, true))
                || (!isset($catalog[$key]) && $granted && !current_user_can($key))) {
                return false;
            }
        }
        return true;
    }

    public static function save(string $dir, int $id, string $action, array $expected = []): ?array {
        $deleting = $action === 'delete_account';
        if ($dir === '' || !self::editable($id, $deleting)) {
            return null;
        }
        $user = get_userdata($id);
        if (!$user || !in_array($action, ['delete_account', 'assign_role', 'strip_capabilities'], true)) {
            return null;
        }
        $roles = array_values($user->roles);
        $profile = [];
        $caps = $user->caps;
        if ($deleting) {
            // A deleted profile cannot regain arbitrary direct grants or stale login credentials.
            $caps = array_fill_keys($roles, true);
            foreach (self::PROFILE as $field) {
                $value = get_user_meta($id, $field, true);
                if (!is_string($value) || strlen($value) > 32768) {
                    return null;
                }
                $profile[$field] = $value;
            }
        }
        if (!self::allowed($caps, $roles) || (!$deleting && !self::allowed($expected, array_keys($expected)))) {
            return null;
        }
        $file = 'user_' . $id . '_' . gmdate('Ymd_His') . '_' . bin2hex(random_bytes(10)) . '.json';
        $data = [
            'backup_file' => $file, 'user_id' => $id, 'user' => self::identity($user), 'created_at' => time(),
            'action_context' => $action, 'profile' => $profile, 'roles' => $roles, 'caps' => $caps, 'expected' => $expected,
        ];
        return PrivateSnapshot::write($dir . '/' . $file, $data) ? $data : null;
    }

    public static function read(string $dir, string $file): ?array {
        if (!self::administrator() || $dir === '' || RotationInventory::format('remediation-backups/' . $file) !== 'account') {
            return null;
        }
        $record = PrivateSnapshot::read($dir . '/' . $file);
        return $record && isset($record['user']['user_login'], $record['user']['user_email'], $record['created_at'])
            && is_array($record['caps'] ?? null) && is_array($record['expected'] ?? null)
            && is_array($record['profile'] ?? null) ? $record : null;
    }

    /** @phpstan-impure The live account and current grant permissions are read on every call. */
    public static function state(array $data): string {
        $id = $data['user_id'];
        if (!self::administrator() || $id <= 1 || $id === get_current_user_id() || !self::allowed($data['caps'], $data['roles'])) {
            return 'unavailable';
        }
        $live = get_userdata($id);
        if ($data['action_context'] === 'delete_account') {
            if ($live && self::identity($live) === $data['user'] && RecoveredAccount::pending($id)) {
                return 'reset_required';
            }
            if ($live || get_user_by('login', $data['user']['user_login']) || get_user_by('email', $data['user']['user_email'])) {
                return 'occupied';
            }
            return current_user_can('create_users') ? 'missing' : 'unavailable';
        }
        if (!$live || self::identity($live) !== $data['user'] || !self::editable($id)) {
            return 'changed';
        }
        if ($live->caps === $data['caps']) {
            return 'matches';
        }
        return $live->caps === $data['expected'] ? 'access' : 'changed';
    }

    /** Change only the capabilities record for this exact account and refresh WordPress's derived level. */
    public static function change_access(array $data, bool $restore = false): bool {
        global $wpdb;
        $id = $data['user_id'];
        $before = $restore ? $data['expected'] : $data['caps'];
        $after = $restore ? $data['caps'] : $data['expected'];
        $user = get_userdata($id);
        if (!$user || !self::editable($id) || self::identity($user) !== $data['user'] || $user->caps !== $before
            || !self::allowed($after, $restore ? $data['roles'] : array_keys($after))) {
            return false;
        }
        $key = $wpdb->prefix . 'capabilities';
        $stored = get_user_meta($id, $key, true);
        if (($stored === '' ? [] : $stored) !== $before) {
            return false;
        }
        if ($before !== $after && !RuntimeSqlRaspEngine::update_internal_user_meta($id, $key, $after, $before)) {
            return false;
        }
        clean_user_cache($id);
        $fresh = get_userdata($id);
        if (!$fresh || self::identity($fresh) !== $data['user'] || $fresh->caps !== $after) {
            return false;
        }
        $fresh->update_user_level_from_caps();
        return get_user_meta($id, $key, true) === $after;
    }

    /** @phpstan-impure WordPress updates the database error after each query. */
    private static function read_failed(): bool {
        global $wpdb;
        return $wpdb->last_error !== '';
    }

    private static function transactional(): bool {
        global $wpdb;
        foreach ([$wpdb->users, $wpdb->usermeta] as $table) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Refuse a non-transactional restore.
            $engine = $wpdb->get_var($wpdb->prepare('SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s', $table));
            if (strtolower((string) $engine) !== 'innodb') {
                return false;
            }
        }
        return true;
    }

    /** Bound the work in wp_delete_user and rule out resources that need their own editor. */
    public static function transferable_posts(int $id): ?array {
        global $wpdb;
        if (!self::editable($id, true) || !current_user_can('edit_others_posts') || !current_user_can('edit_others_pages')
            || !self::transactional()) {
            return null;
        }
        $user = get_userdata($id);
        if (!$user || !is_email($user->user_email) || !self::allowed(array_fill_keys($user->roles, true), $user->roles)) {
            return null;
        }
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Links need a separate ownership decision.
        $link = $wpdb->get_var($wpdb->prepare('SELECT link_id FROM %i WHERE link_owner = %d LIMIT 1', $wpdb->links, $id));
        if ($link !== null || self::read_failed()) {
            return null;
        }
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Include every post type WordPress would transfer with this account.
        $posts = $wpdb->get_results($wpdb->prepare(
            'SELECT ID, post_type, post_modified_gmt, OCTET_LENGTH(post_content) AS bytes FROM %i WHERE post_author = %d ORDER BY ID LIMIT 101',
            $wpdb->posts, $id
        ), ARRAY_A);
        if (!is_array($posts) || self::read_failed() || count($posts) > 100) {
            return null;
        }
        foreach ($posts as $post) {
            if (!in_array($post['post_type'], ['post', 'page', 'revision', 'attachment'], true)
                || (int) $post['bytes'] > 524288 || \WebCareProScanner\Core\MemoryGuard::get_remaining_budget_bytes(0.65) < 12582912
                || !current_user_can('edit_post', (int) $post['ID'])) {
                return null;
            }
        }
        return $posts;
    }

    public static function transferred(int $source, int $recipient, array $posts): bool {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Verify there are no new orphaned references.
        $left = $wpdb->get_var($wpdb->prepare('SELECT ID FROM %i WHERE post_author = %d LIMIT 1', $wpdb->posts, $source));
        if ($left !== null || self::read_failed()) {
            return false;
        }
        foreach ($posts as $post) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Confirm the approved recipient for each bounded record.
            $author = $wpdb->get_var($wpdb->prepare('SELECT post_author FROM %i WHERE ID = %d AND post_type = %s', $wpdb->posts, $post['ID'], $post['post_type']));
            if ((int) $author !== $recipient) {
                return false;
            }
        }
        return true;
    }

    /** Recreate only an unoccupied identity. Never replace a row or restore a password, session or direct grant. */
    public static function recreate(array $data): bool {
        global $wpdb;
        if (self::state($data) !== 'missing' || !is_email($data['user']['user_email']) || empty($data['user']['user_login'])
            || $data['caps'] !== array_fill_keys($data['roles'], true)) {
            return false;
        }
        $id = $data['user_id'];
        $fields = array_intersect_key($data['user'], array_flip(self::FIELDS));
        $fields['user_pass'] = wp_hash_password(wp_generate_password(64, true, true));
        $fields['user_activation_key'] = '';
        $fields['user_status'] = 0;
        $meta = array_intersect_key($data['profile'], array_flip(self::PROFILE));
        $meta[RecoveredAccount::RESET] = '1';
        $meta[$wpdb->prefix . 'capabilities'] = maybe_serialize($data['caps']);
        $level = 0;
        foreach ($data['roles'] as $role) {
            $role_caps = wp_roles()->roles[$role]['capabilities'] ?? [];
            for ($i = 10; $i > $level; --$i) {
                if (!empty($role_caps['level_' . $i])) {
                    $level = $i;
                    break;
                }
            }
        }
        $meta[$wpdb->prefix . 'user_level'] = (string) $level;
        if (!self::transactional()) {
            return false;
        }
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Restore profile and eligible roles together or roll back both.
        if ($wpdb->query('START TRANSACTION') === false) {
            return false;
        }
        $committed = false;
        try {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Lock the original identifier and refuse any reused login or address.
            $conflict = $wpdb->get_var($wpdb->prepare('SELECT ID FROM %i WHERE ID = %d OR user_login = %s OR user_email = %s LIMIT 1 FOR UPDATE',
                $wpdb->users, $id, $fields['user_login'], $fields['user_email']));
            if ($conflict !== null || self::read_failed()) {
                return false;
            }
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Pre-existing orphan metadata could carry old credentials or capabilities.
            $orphan = $wpdb->get_var($wpdb->prepare('SELECT umeta_id FROM %i WHERE user_id = %d LIMIT 1 FOR UPDATE', $wpdb->usermeta, $id));
            if ($orphan !== null || $wpdb->last_error !== '' || self::state($data) !== 'missing') {
                return false;
            }
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- An insert-only recovery preserves the original numeric ID. Core treats an explicit ID as an update.
            if ($wpdb->insert($wpdb->users, $fields) !== 1) {
                return false;
            }
            foreach ($meta as $key => $value) {
                $entry = ['user_id' => $id, 'meta_key' => $key, 'meta_value' => $value]; // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Fixed list of core profile fields.
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Insert-only restoration inside the same transaction.
                if ($wpdb->insert($wpdb->usermeta, $entry) !== 1) {
                    return false;
                }
            }
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Commit only after all inserts succeeded.
            $committed = $wpdb->query('COMMIT') !== false;
        } finally {
            if (!$committed) {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- An incomplete account must not become active.
                $wpdb->query('ROLLBACK');
            }
        }
        clean_user_cache($id);
        $restored = get_userdata($id);
        if (!$committed || !$restored || !RecoveredAccount::pending($id) || self::identity($restored) !== $data['user'] || $restored->caps !== $data['caps']
            || $restored->user_pass !== $fields['user_pass'] || $restored->user_activation_key !== '') {
            return false;
        }
        foreach ($data['profile'] as $key => $value) {
            if (get_user_meta($id, $key, true) !== $value) {
                return false;
            }
        }
        return true;
    }
}
