<?php
declare(strict_types=1);

namespace WebCareProScanner\Findings;

use WebCareProScanner\Filesystem\PathValidator;
use WebCareProScanner\Vault\PrivateJobState;
use WebCareProScanner\Vault\SqliteVault;
use WebCareProScanner\Vault\VaultLocator;

if (!defined('ABSPATH')) {
    exit;
}

/** A decision applies to one saved finding. Future matches require the same bytes, path, check and type. */
final class FindingReview {
    private const int MAX_RULES = 100;
    private const int MAX_FILE = 8388608;
    private static ?string $version = null;
    private static array $rules = [];

    private static function allowed(): bool {
        return !is_multisite() && get_current_user_id() > 0 && current_user_can('manage_options');
    }

    public static function listing(): array|\WP_Error {
        if (!self::allowed()) {
            return self::denied();
        }
        return PrivateJobState::locked(PrivateJobState::FINDINGS, static function (PrivateJobState $ledger, array $data): array {
            return [
                'success' => true,
                'rules' => self::active($data),
                'history' => $data['history'] ?? [],
            ];
        }) ?? self::busy();
    }

    public static function review(array $input): array|\WP_Error {
        if (!self::allowed()) {
            return self::denied();
        }
        $action = $input['action'] ?? null;
        if ($action === 'revoke' && count($input) === 2 && is_string($input['rule'] ?? null)
            && preg_match('/^[0-9a-f]{32}$/D', $input['rule'])) {
            return self::revoke($input['rule']);
        }

        if (!in_array($action, ['preview', 'ignore', 'reopen', 'week', 'month'], true)
            || !is_int($input['scan_id'] ?? null) || $input['scan_id'] < 1
            || !is_int($input['finding'] ?? null) || $input['finding'] < 1
            || array_diff_key($input, array_flip(['action', 'scan_id', 'finding', 'revision']))) {
            return new \WP_Error('invalid_finding', __('Select one saved finding.', 'webcare-pro-security'), ['status' => 400]);
        }

        try {
            return PrivateJobState::locked(PrivateJobState::FINDINGS, static function (PrivateJobState $ledger, array $data) use ($input, $action) {
                $id = $input['finding'];
                $scan = $input['scan_id'];
                $row = SqliteVault::getFinding($id);
                $run = SqliteVault::getScan($scan);
                if (!$row || ($row['scan_id'] ?? null) !== $scan || !in_array($row['status'] ?? null, ['open', 'ignored'], true)
                    || !in_array($run['status'] ?? null, ['completed', 'aborted', 'failed', 'interrupted', 'cancelled'], true)) {
                    return self::stale();
                }
                $ignored = $row['status'] === 'ignored';
                $file = !$ignored ? self::file($row) : null;
                $now = time();
                $revision = $input['revision'] ?? '';
                $until = $now + 300;
                if ($action !== 'preview') {
                    if (!is_string($revision) || !preg_match('/^([0-9]{10})\.[a-f0-9]{64}$/D', $revision, $match)) {
                        return self::stale();
                    }
                    $until = (int) $match[1];
                }
                $key = wp_json_encode(['finding_review', get_current_user_id(), $until, $row, $file, $data['sequence'] ?? 0]);
                if (!is_string($key)) {
                    return self::busy();
                }
                $token = $until . '.' . wp_hash($key, 'auth', 'sha256');
                $rules = self::active($data);
                $matching = null;
                if ($file) {
                    foreach ($rules as $rule) {
                        if (self::same($row, $rule, $file)) {
                            $matching = $rule['expires_at'];
                            break;
                        }
                    }
                }
                if ($action === 'preview') {
                    return [
                        'success' => true, 'finding' => $id, 'scan_id' => $scan, 'status' => $row['status'],
                        'engine' => $row['engine'], 'type' => $row['type'], 'file' => $file, 'revision' => $token,
                        'expires_at' => $matching, 'allow_future' => !$matching && $file !== null && count($rules) < self::MAX_RULES,
                    ];
                }

                $timed = $action === 'week' || $action === 'month';
                if (!self::allowed() || ($action === 'reopen') !== $ignored || $until <= $now || $until > $now + 300
                    || !hash_equals($token, $revision) || ($timed && (!$file || $matching || count($rules) >= self::MAX_RULES))) {
                    return self::stale();
                }
                $event = ['finding' => $id, 'scan_id' => $scan, 'action' => $action, 'at' => $now, 'actor' => get_current_user_id()];
                if ($timed) {
                    $event['expires_at'] = $now + ($action === 'week' ? 7 : 30) * DAY_IN_SECONDS;
                    array_unshift($rules, $event + $file + [
                        'id' => bin2hex(random_bytes(16)), 'engine' => $row['engine'], 'type' => $row['type'],
                    ]);
                }
                $status = $ignored ? 'open' : 'ignored';
                $expected = ['scan_id' => $scan, 'id' => $id, 'status' => $row['status']];
                if (SqliteVault::updateFindingsWhere($expected, ['status' => $status]) !== 1) {
                    return self::stale();
                }
                $saved = false;
                try {
                    $saved = self::confirm($scan, $id, $status) && self::record($ledger, $data, $rules, $event);
                } finally {
                    if (!$saved) {
                        $expected['status'] = $status;
                        if (SqliteVault::updateFindingsWhere($expected, ['status' => $row['status']]) === 1) {
                            self::confirm($scan, $id, $row['status']);
                        }
                    }
                }
                if (!$saved) {
                    return self::busy();
                }
                return ['success' => true, 'status' => $status, 'finding' => $id, 'scan_id' => $scan, 'expires_at' => $event['expires_at'] ?? null];
            }) ?? self::busy();
        } catch (\RuntimeException) {
            return self::busy();
        }
    }

    private static function confirm(int $scan, int $id, string $to): bool {
        $open = 0;
        $verified = false;
        foreach (SqliteVault::iterateScanFindings($scan) as $finding) {
            if ($finding['status'] === 'open') {
                ++$open;
            }
            if ($finding['id'] === $id && $finding['status'] === $to) {
                $verified = true;
            }
        }
        return $verified && SqliteVault::updateScan($scan, ['issues_found' => $open])
            && (SqliteVault::getScan($scan)['issues_found'] ?? null) === $open;
    }

    private static function revoke(string $id): array|\WP_Error {
        return PrivateJobState::locked(PrivateJobState::FINDINGS, static function (PrivateJobState $ledger, array $data) use ($id) {
            $rules = self::active($data);
            foreach ($rules as $index => $rule) {
                if ($rule['id'] === $id && self::allowed()) {
                    unset($rules[$index]);
                    $event = [
                        'finding' => $rule['finding'], 'scan_id' => $rule['scan_id'], 'action' => 'revoke',
                        'at' => time(), 'actor' => get_current_user_id(),
                    ];
                    return self::record($ledger, $data, array_values($rules), $event)
                        ? ['success' => true, 'revoked' => $id] : self::busy();
                }
            }
            return self::stale();
        }) ?? self::busy();
    }

    private static function record(PrivateJobState $ledger, array $data, array $rules, array $event): bool {
        self::$version = null;
        return $ledger->save([
            'rules' => $rules, 'sequence' => ($data['sequence'] ?? 0) + 1,
            'history' => array_slice([$event, ...($data['history'] ?? [])], 0, 25),
        ]);
    }

    private static function active(array $data): array {
        $now = time();
        return array_values(array_filter($data['rules'] ?? [], static fn ($rule) => ($rule['expires_at'] ?? 0) > $now));
    }

    /** Missing, busy or unreadable storage means continue checking. No write on the scan path. */
    public static function match(array $row): ?array {
        try {
            $path = VaultLocator::resolveRoot() . '/state/' . PrivateJobState::FINDINGS;
            clearstatcache(true, $path);
            if (is_link($path) || !is_file($path)) {
                return null;
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_stat -- Atomic replacement changes the inode.
            $stat = @stat($path);
            if (!$stat) {
                return null;
            }
            $version = $path . ':' . $stat['ino'] . ':' . $stat['mtime'] . ':' . $stat['size'];
            if (self::$version !== $version) {
                $rules = PrivateJobState::locked(PrivateJobState::FINDINGS, static fn ($file, $data) => self::active($data));
                if (!is_array($rules)) {
                    return null;
                }
                self::$rules = $rules;
                self::$version = $version;
            }
            foreach (self::$rules as $rule) {
                if (($row['engine'] ?? '') !== $rule['engine'] || ($row['type'] ?? '') !== $rule['type']
                    || $rule['expires_at'] <= time() || basename($row['file_path'] ?? '') !== basename($rule['path'])) {
                    continue;
                }
                $file = self::file($row);
                if ($file && self::same($row, $rule, $file)) {
                    return ['id' => $rule['id'], 'expires_at' => $rule['expires_at']];
                }
            }
        } catch (\RuntimeException) {
            return null;
        }
        return null;
    }

    private static function same(array $row, array $rule, array $file): bool {
        return $rule['type'] === $row['type'] && $rule['engine'] === $row['engine']
            && $rule['path'] === $file['path'] && hash_equals($rule['sha256'], $file['sha256']);
    }

    /** Timed exceptions are only available for regular local files under the content directory. */
    private static function file(array $row): ?array {
        $name = $row['file_path'] ?? '';
        if (!is_string($name) || $name === '' || strlen($name) > 1024 || str_contains($name, "\0") || str_contains($name, '://')
            || !preg_match('/^[a-z0-9_.-]{1,96}$/Di', $row['engine'] ?? '') || !preg_match('/^[a-z0-9_.-]{1,96}$/Di', $row['type'] ?? '')) {
            return null;
        }
        $file = PathValidator::is_absolute_path($name) ? $name : ABSPATH . $name;
        $actual = realpath($file);
        if ($actual === false || wp_normalize_path($actual) !== wp_normalize_path($file) || is_link($file)
            || !PathValidator::is_safe_readable_file($actual, WP_CONTENT_DIR)
            || !PathValidator::is_safe_readable_file($actual, ABSPATH)
            || in_array(strtolower(basename($actual)), ['wp-config.php', '.htaccess', '.user.ini', 'webcare-policy.php'], true)) {
            return null;
        }
        $path = PathValidator::get_relative_path($actual);
        clearstatcache(true, $actual);
        $size = filesize($actual);
        if ($size === false || $size > self::MAX_FILE || $path === '' || strlen($path) > 480 || str_contains($path, '..')) {
            return null;
        }
        $digest = hash_file('sha256', $actual);
        return $digest ? ['path' => $path, 'sha256' => $digest] : null;
    }

    private static function denied(): \WP_Error {
        return new \WP_Error('finding_denied', __('You cannot change this finding.', 'webcare-pro-security'), ['status' => 403]);
    }

    private static function stale(): \WP_Error {
        return new \WP_Error('finding_changed', __('The review changed or expired. Refresh the scan and review it again.', 'webcare-pro-security'), ['status' => 409]);
    }

    private static function busy(): \WP_Error {
        return new \WP_Error('finding_unconfirmed', __('The finding or exception could not be verified. Check the scan and Exceptions before retrying.', 'webcare-pro-security'), ['status' => 503]);
    }
}
