<?php
declare(strict_types=1);

namespace WebCareProScanner\Security;

use WebCareProScanner\Core\MemoryGuard;

if (!defined('ABSPATH')) {
    exit;
}

/** Authenticated, bounded recovery records, identified by a fixed private relative name. */
final class PrivateSnapshot {
    public static function read(string $path): ?array {
        try {
            $name = self::name($path);
            $bytes = RotationFile::read($path);
            if (MemoryGuard::get_remaining_budget_bytes(0.65) < 9 * strlen($bytes) + 2097152) {
                return null;
            }
            $plain = SecretVault::decrypt_required($bytes);
            return is_string($plain) ? self::decode($name, $plain) : null;
        } catch (\Throwable) {
            return null;
        }
    }

    public static function write(string $path, array $payload): bool {
        try {
            $name = self::name($path);
            $exists = file_exists($path);
            if (is_link($path) || ($exists && RotationInventory::format($name) !== 'manifest')
                || MemoryGuard::get_remaining_budget_bytes(0.65) < 16 * 1048576) {
                return false;
            }
            $json = json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES, 16);
            if (strlen($json) > 3 * 1048576 - 256 || MemoryGuard::get_remaining_budget_bytes(0.65) < 12 * strlen($json)
                || self::decode($name, $json) !== $payload) {
                return false;
            }
            $sealed = SecretVault::encrypt($json);
            if (SecretVault::decrypt_required($sealed) !== $json) {
                return false;
            }
            $expected = $exists ? RotationFile::digest($path) : null;
            RotationFile::write($path, $sealed, null, $expected);
            return self::read($path) === $payload;
        } catch (\Throwable) {
            return false;
        }
    }

    private static function name(string $path): string {
        $root = RotationInventory::root();
        if (!str_starts_with($path, $root . '/') || !RotationInventory::private_path(dirname($path), true)) {
            throw new \RuntimeException('storage');
        }
        return substr($path, strlen($root) + 1);
    }

    public static function decode(string $name, string $plain): ?array {
        $data = json_decode($plain, true, 16, JSON_THROW_ON_ERROR);
        if (!is_array($data)) {
            return null;
        }
        $valid = match (RotationInventory::format($name)) {
            'manifest' => ($data['tx_id'] ?? null) === basename(dirname($name))
                && is_string($data['status'] ?? null) && is_array($data['items'] ?? null)
                && array_is_list($data['items']) && count($data['items']) <= RotationInventory::MAX_FILES,
            'account' => ($data['backup_file'] ?? null) === basename($name)
                && is_int($data['user_id'] ?? null) && $data['user_id'] > 0
                && str_starts_with(basename($name), 'user_' . $data['user_id'] . '_')
                && is_array($data['user'] ?? null) && is_array($data['roles'] ?? null)
                && (int) ($data['user']['ID'] ?? 0) === $data['user_id'],
            'row' => ($data['backup_id'] ?? null) === basename($name, '.json')
                && ($data['type'] ?? null) === 'database_row' && is_array($data['data'] ?? null)
                && ($data['action'] ?? null) === 'cleanse_field'
                && is_int($data['issue_id'] ?? null) && $data['issue_id'] > 0
                && is_int($data['row_id'] ?? null) && $data['row_id'] > 0
                && is_string($data['table'] ?? null) && is_string($data['column'] ?? null)
                && in_array($data['primary_key'] ?? '', ['ID', 'comment_ID'], true)
                && (int) ($data['data'][$data['primary_key']] ?? 0) === $data['row_id']
                && is_string($data['data']['content'] ?? null) && $data['data']['content'] !== ''
                && strlen($data['data']['content']) <= 524288,
            default => false,
        };
        return $valid ? $data : null;
    }
}
