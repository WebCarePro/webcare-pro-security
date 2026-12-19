<?php
namespace WebCareProScanner\Database;

if (!defined('ABSPATH')) {
    exit;
}

class DatabaseRemediationManager {

    private $backup_dir;

    public function __construct() {
        if (class_exists('\\WebCareProScanner\\Firewall\\Core\\WafVaultManager')) {
            $resolved = \WebCareProScanner\Firewall\Core\WafVaultManager::resolve_isolated_subdir('remediation-backups');
            $this->backup_dir = $resolved['dir'];
        } else {
            $base = untrailingslashit(WP_CONTENT_DIR);
            $this->backup_dir = wp_normalize_path($base . '/webcare-waf/remediation-backups');
        }
        $this->ensure_backup_directory();
    }

    /**
     * Ensure backup directory exists and is heavily locked down.
     */
    private function ensure_backup_directory() {
        if ($this->backup_dir === '') {
            return;
        }
        if (class_exists('\\WebCareProScanner\\Firewall\\Core\\WafVaultManager')) {
            \WebCareProScanner\Firewall\Core\WafVaultManager::ensure_subdir_secured($this->backup_dir);
            return;
        }

        if (!is_dir($this->backup_dir)) {
            wp_mkdir_p($this->backup_dir);
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($this->backup_dir, 0750);

        $htaccess = $this->backup_dir . '/.htaccess';
        if (!file_exists($htaccess)) {
            $rules = "# Block all public access\nOptions -Indexes\n<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n";
            @file_put_contents($htaccess, $rules);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($htaccess, 0600);
        }

        $index = $this->backup_dir . '/index.html';
        if (!file_exists($index)) {
            @file_put_contents($index, "<!-- Directory listing disabled. -->");
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            @chmod($index, 0600);
        }
    }

    /**
     * Validate table and column names to prevent SQL injection.
     */
    private function validate_identifier($name) {
        return (bool) preg_match('/^[a-zA-Z0-9_]+$/', $name);
    }

    /**
     * Validate table belongs strictly to WordPress prefix to prevent cross-database tampering.
     */
    private function validate_table_name($table) {
        global $wpdb;
        $prefix = $wpdb->prefix ?? null;
        return is_string($prefix) && $prefix !== '' && is_string($table)
            && preg_match('/^[a-zA-Z0-9_]+$/D', $table) === 1 && str_starts_with($table, $prefix);
    }

    /**
     * Retrieve primary key and column metadata for a database table.
     */
    public function get_primary_key($table) {
        global $wpdb;
        if (!$this->validate_table_name($table)) {
            return null;
        }

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $cols = $wpdb->get_results("SHOW COLUMNS FROM `{$table}`");
        if (empty($cols)) {
            return null;
        }

        foreach ($cols as $col) {
            if ($col->Key === 'PRI') {
                return $col->Field;
            }
        }

        // Fallback: check for standard id column names
        foreach ($cols as $col) {
            if (in_array(strtolower($col->Field), ['id', 'comment_id', 'post_id', 'user_id', 'option_id'], true)) {
                return $col->Field;
            }
        }

        return null;
    }

    /**
     * Fetch a single database row by primary key or ID.
     */
    public function get_row($table, $row_id) {
        global $wpdb;
        if (!$this->validate_table_name($table)) {
            return null;
        }

        $pk = $this->get_primary_key($table);
        if (!$pk) {
            return null;
        }

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        return $wpdb->get_row($wpdb->prepare("SELECT * FROM `{$table}` WHERE `{$pk}` = %s", $row_id), ARRAY_A);
    }

    /**
     * Create an auto-backup snapshot of a database row before remediation.
     */
    public function create_row_backup($table, $pk, $row_id, $column = '', $action = 'delete_row', $issue_id = null) {
        if ($this->backup_dir === '') {
            return false;
        }
        $row_data = $this->get_row($table, $row_id);
        if (!$row_data) {
            return false;
        }

        $rand = function_exists('wp_generate_password') ? wp_generate_password(6, false) : bin2hex(random_bytes(3));
        $safe_table = preg_replace('/[^A-Za-z0-9_]/', '', (string) $table) ?: 'tbl';
        $safe_row   = preg_replace('/[^A-Za-z0-9_-]/', '', (string) $row_id);
        if ($safe_row === '' || $safe_row !== (string) $row_id) {
            $safe_row = substr(hash('sha256', (string) $row_id), 0, 12);
        }
        $backup_id = 'db_' . $safe_table . '_' . $safe_row . '_' . gmdate('Ymd_His') . '_' . $rand;
        $backup_file = $this->backup_dir . '/' . $backup_id . '.json';

        $payload = [
            'backup_id'    => $backup_id,
            'type'         => 'database_row',
            'action'       => $action,
            'table'        => $table,
            'primary_key'  => $pk,
            'row_id'       => $row_id,
            'column'       => $column,
            'issue_id'     => $issue_id,
            'created_at'   => function_exists('current_time') ? current_time('mysql') : gmdate('Y-m-d H:i:s'),
            'user_id'      => function_exists('get_current_user_id') ? get_current_user_id() : 0,
            'data'         => $row_data,
        ];

        $encoded = function_exists('wp_json_encode') ? wp_json_encode($payload, JSON_PRETTY_PRINT) : json_encode($payload, JSON_PRETTY_PRINT);
        if (!is_string($encoded)) {
            return false;
        }
        if (class_exists(\WebCareProScanner\Security\SecretVault::class)) {
            try {
                $encoded = \WebCareProScanner\Security\SecretVault::encrypt($encoded);
            } catch (\Throwable) {
                return false;
            }
        }
        $tmp_file = $backup_file . '.tmp.' . bin2hex(random_bytes(4));
        $written = @file_put_contents($tmp_file, $encoded, LOCK_EX);
        if ($written === false) {
            return false;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($tmp_file, 0600);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename
        if (!@rename($tmp_file, $backup_file)) {
            wp_delete_file($tmp_file);
            return false;
        }

        return [
            'backup_id'   => $backup_id,
            'backup_file' => $backup_file,
            'data'        => $row_data,
        ];
    }

    /**
     * Safely delete a database row with pre-action auto-backup.
     */
    public function delete_row_with_backup($table, $row_id, $column = '', $issue_id = null) {
        global $wpdb;

        if (!$this->validate_table_name($table)) {
            return ['success' => false, 'message' => 'Invalid table identifier or table does not belong to WordPress database prefix.'];
        }

        // Safety Shield: Prohibit deleting primary administrator or current active user from users/usermeta
        $current_user_id = function_exists('get_current_user_id') ? (int) get_current_user_id() : 0;
        if ($table === $wpdb->users) {
            if ((int) $row_id === 1 || ($current_user_id > 0 && (int) $row_id === $current_user_id)) {
                return ['success' => false, 'message' => 'Safety Violation: Deleting the primary administrator account is strictly prohibited.'];
            }
        } elseif ($table === $wpdb->usermeta) {
            $row_data = $this->get_row($table, $row_id);
            $target_uid = isset($row_data['user_id']) ? (int) $row_data['user_id'] : 0;
            if ($target_uid === 1 || ($current_user_id > 0 && $target_uid === $current_user_id)) {
                return ['success' => false, 'message' => 'Safety Violation: Deleting user metadata for an active administrator is strictly prohibited.'];
            }
        }

        $pk = $this->get_primary_key($table);
        if (!$pk) {
            return ['success' => false, 'message' => "Cannot determine primary key for table '{$table}'."];
        }

        // 1. Create instant snapshot auto-backup
        $backup = $this->create_row_backup($table, $pk, $row_id, $column, 'delete_row', $issue_id);
        if (!$backup) {
            return ['success' => false, 'message' => 'Failed to create pre-deletion auto-backup snapshot. Deletion aborted for safety.'];
        }

        // 2. Perform deletion
        // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $deleted = $wpdb->delete($table, [$pk => $row_id]);
        if ($deleted === false) {
            return ['success' => false, 'message' => "Database query failed: {$wpdb->last_error}"];
        }

        // 3. Mark scan issue as repaired if provided
        if ($issue_id) {
            \WebCareProScanner\Vault\SqliteVault::updateFinding((int) $issue_id, ['status' => 'repaired']);
        }

        // Also resolve any open finding matching this exact table + row boundary (never match ID 1 against 10/21).
        \WebCareProScanner\Vault\SqliteVault::updateFindingsWhere([
            'status'     => 'open',
            'path_likes' => ["{$table}.%[ID: {$row_id}]%"],
        ], ['status' => 'repaired']);

        return [
            'success'     => true,
            'message'     => "Row #{$row_id} deleted successfully from '{$table}'. An auto-backup snapshot was saved to the Quarantine Vault.",
            'backup_id'   => $backup['backup_id'],
            'backup_file' => $backup['backup_file'],
            'table'       => $table,
            'row_id'      => $row_id,
        ];
    }

    /**
     * Safely cleanse / sanitize an infected column in a row with pre-action auto-backup.
     */
    public function cleanse_field_with_backup($table, $column, $row_id, $issue_id = null) {
        global $wpdb;

        if (!$this->validate_table_name($table) || !$this->validate_identifier($column)) {
            return ['success' => false, 'message' => 'Invalid table or column identifier.'];
        }

        // Safety Shield: Prohibit modifying primary administrator or current active user from users/usermeta
        $current_user_id = function_exists('get_current_user_id') ? (int) get_current_user_id() : 0;
        if ($table === $wpdb->users) {
            if ((int) $row_id === 1 || ($current_user_id > 0 && (int) $row_id === $current_user_id)) {
                return ['success' => false, 'message' => 'Safety Violation: Modifying the primary administrator account is strictly prohibited.'];
            }
        } elseif ($table === $wpdb->usermeta) {
            $row_data = $this->get_row($table, $row_id);
            $target_uid = isset($row_data['user_id']) ? (int) $row_data['user_id'] : 0;
            if ($target_uid === 1 || ($current_user_id > 0 && $target_uid === $current_user_id)) {
                return ['success' => false, 'message' => 'Safety Violation: Modifying user metadata for an active administrator is strictly prohibited.'];
            }
        }

        $pk = $this->get_primary_key($table);
        if (!$pk) {
            return ['success' => false, 'message' => "Cannot determine primary key for table '{$table}'."];
        }

        // 1. Create instant snapshot auto-backup
        $backup = $this->create_row_backup($table, $pk, $row_id, $column, 'cleanse_field', $issue_id);
        if (!$backup) {
            return ['success' => false, 'message' => 'Failed to create pre-cleanse auto-backup snapshot. Operation aborted for safety.'];
        }

        // 2. Set field to empty string / safe default
        // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $updated = $wpdb->update($table, [$column => ''], [$pk => $row_id]);
        if ($updated === false) {
            return ['success' => false, 'message' => "Database update failed: {$wpdb->last_error}"];
        }

        // 3. Mark scan issue as repaired
        if ($issue_id) {
            \WebCareProScanner\Vault\SqliteVault::updateFinding((int) $issue_id, ['status' => 'repaired']);
        }

        return [
            'success'     => true,
            'message'     => "Column '{$column}' in row #{$row_id} has been sanitized. An auto-backup snapshot was saved to the Quarantine Vault.",
            'backup_id'   => $backup['backup_id'],
            'backup_file' => $backup['backup_file'],
            'table'       => $table,
            'column'      => $column,
            'row_id'      => $row_id,
        ];
    }

    /**
     * Restore a deleted database row or cleansed field from an auto-backup snapshot.
     */
    public function restore_backup($backup_id) {
        if ($this->backup_dir === '') {
            return ['success' => false, 'message' => __('Private backup storage is unavailable.', 'webcare-pro-security')];
        }
        global $wpdb;

        $safe_id = function_exists('sanitize_file_name') ? sanitize_file_name($backup_id) : preg_replace('/[^a-zA-Z0-9_\-]/', '', $backup_id);
        $file = $this->backup_dir . '/' . $safe_id . '.json';
        if (!file_exists($file)) {
            return ['success' => false, 'message' => 'Backup snapshot file not found in Quarantine Vault.'];
        }

        $raw = @file_get_contents($file);
        $data = json_decode($raw, true);
        if (empty($data) || empty($data['table']) || empty($data['data'])) {
            return ['success' => false, 'message' => 'Invalid or corrupt backup snapshot payload.'];
        }

        $table = $data['table'];
        $pk = $data['primary_key'] ?? $this->get_primary_key($table);
        $row_id = $data['row_id'];
        $row_data = $data['data'];

        if (!$this->validate_identifier($table)) {
            return ['success' => false, 'message' => 'Invalid table identifier in backup.'];
        }

        // Check if row already exists
        $existing = $this->get_row($table, $row_id);
        if ($existing) {
            // Update existing row
            // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            $res = $wpdb->update($table, $row_data, [$pk => $row_id]);
        } else {
            // Re-insert row
            // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            $res = $wpdb->insert($table, $row_data);
        }

        if ($res === false) {
            return ['success' => false, 'message' => "Failed to restore database row: {$wpdb->last_error}"];
        }

        if (class_exists('\\WebCareProScanner\\Notifications\\NotificationDispatcher')) {
            \WebCareProScanner\Notifications\NotificationDispatcher::trigger('backup_db_restored', [
                'severity' => 'critical',
                /* translators: 1: row ID, 2: table name */
                'message'  => sprintf(__('Database snapshot restored: Row #%1$d in table "%2$s" restored to pre-remediation state.', 'webcare-pro-security'), $row_id, $table),
                'details'  => [
                    'Table Name' => $table,
                    'Row ID'     => $row_id,
                    'Backup ID'  => $safe_id,
                ],
            ]);
        }

        return [
            'success' => true,
            'message' => "Successfully restored row #{$row_id} in table '{$table}' from auto-backup snapshot.",
            'table'   => $table,
            'row_id'  => $row_id,
        ];
    }
}
