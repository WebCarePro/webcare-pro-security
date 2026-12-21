<?php
declare(strict_types=1);

namespace WebCareProScanner\Quarantine;

use WebCareProScanner\Filesystem\PathValidator;
use WebCareProScanner\Firewall\Core\WafVaultManager;

if (!defined('ABSPATH')) {
    exit;
}

/** Read-only preflight. The manager repeats it under the destination lock. */
final class RestoreReview {
    public static function inspect(array $record, string $directory, ?string $archive, bool $overwrite = false): array {
        $path = (string) ($record['original_path'] ?? '');
        $digest = (string) ($record['sha256'] ?? '');
        $size = (int) ($record['file_size'] ?? -1);
        if (($record['status'] ?? '') !== 'quarantined' || (int) ($record['id'] ?? 0) < 1
            || $size < 0 || !preg_match('/^[a-f0-9]{64}$/D', $digest)) {
            return self::blocked(__('The vault needs a quarantined file with a recorded fingerprint. Refresh the list and review the record.', 'webcare-pro-security'));
        }
        if (!PathValidator::allows_direct_remediation($path) || !PathValidator::is_safe_write_target($path, ABSPATH)) {
            return self::blocked(__('Use WordPress or your host to recover managed or executable files. The private copy will stay in the vault.', 'webcare-pro-security'));
        }
        clearstatcache(true, $path);
        if (is_link($path) || (file_exists($path) && (!$overwrite || !is_file($path)))) {
            return self::blocked(__('The original location is occupied. Review the existing file before trying again. Nothing was replaced.', 'webcare-pro-security'), true);
        }
        if ($archive === null || !is_file($archive) || is_link($archive) || !is_readable($archive)
            || !PathValidator::is_inside_root($archive, $directory, true)
            || !WafVaultManager::is_path_outside_docroot($directory)) {
            return self::blocked(__('The private copy is missing or its isolation could not be verified. Check vault storage before restoring.', 'webcare-pro-security'));
        }
        $metadata = \WebCareProScanner\Security\SecretVault::inspect_vault_file($archive);
        if (empty($metadata['valid']) || ($metadata['orig_sha256'] ?? '') !== $digest || ($metadata['file_size'] ?? -1) !== $size) {
            return self::blocked(__('The backup details do not match this file record. Check the private copy before restoring.', 'webcare-pro-security'));
        }
        $copy = @lstat($archive);
        $vault = @stat($directory);
        $parent = @stat(dirname($path));
        if (!$copy || !$vault || $copy['size'] <= 0 || ($copy['mode'] & 0077) !== 0
            || ($vault['mode'] & 0027) !== 0 || $copy['uid'] !== $vault['uid']
            || (function_exists('posix_geteuid') && $copy['uid'] !== posix_geteuid())) {
            return self::blocked(__('Check the owner and private permissions of the vault and backup before restoring.', 'webcare-pro-security'));
        }
        if (!$parent || !is_dir(dirname($path)) || !wp_is_writable(dirname($path)) || !wp_is_writable($directory)
            || $parent['dev'] !== $vault['dev'] || (!$overwrite && !function_exists('link'))) {
            return self::blocked(__('The original folder and private vault must be writable on the same filesystem for an atomic restore. Ask your host to check them.', 'webcare-pro-security'));
        }
        $free = function_exists('disk_free_space') ? @disk_free_space($directory) : false;
        $prior = $overwrite && is_file($path) ? @filesize($path) : 0;
        if ($free === false || $prior === false || $free < $size + $prior + 1048576) {
            return self::blocked(__('Free space for a private staging copy and rollback could not be confirmed.', 'webcare-pro-security'));
        }
        $revision = wp_json_encode([
            (int) $record['id'], $path, $digest, $size, $record['quarantined_at_gmt'] ?? '',
            $record['file_perms'] ?? '', basename($archive), $copy['ino'], $copy['mtime'], $copy['size'],
            $parent['dev'], $parent['ino'],
        ]);
        if (!is_string($revision)) {
            return self::blocked(__('The file record could not be verified. Refresh the list.', 'webcare-pro-security'));
        }
        return [
            'success' => true,
            'id' => (int) $record['id'],
            'original_path' => self::display_path($path),
            'file_size' => $size,
            'sha256' => $digest,
            'quarantined_at' => (string) ($record['quarantined_at'] ?? ''),
            'revision' => hash('sha256', $revision),
            'checked_at' => gmdate('c'),
        ];
    }

    /** Never return the installation directory in a restore preview. */
    public static function display_path(string $path): string {
        $root = trailingslashit(wp_normalize_path(realpath(ABSPATH) ?: ABSPATH));
        $normalized = wp_normalize_path($path);
        return str_starts_with($normalized, $root) ? substr($normalized, strlen($root)) : basename($normalized);
    }

    /** @phpstan-impure The file may change between the commit and the vault readback. */
    public static function matches(string $destination, string $expected, int $size): bool {
        clearstatcache(true, $destination);
        return !is_link($destination) && is_file($destination)
            && @filesize($destination) === $size && @hash_file('sha256', $destination) === $expected;
    }

    private static function blocked(string $message, bool $conflict = false): array {
        return ['success' => false, 'message' => $message, 'conflict' => $conflict];
    }
}
