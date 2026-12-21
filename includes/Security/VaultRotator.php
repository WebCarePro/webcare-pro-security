<?php
declare(strict_types=1);

namespace WebCareProScanner\Security;

use WebCareProScanner\System\SettingsManager;

if (!defined('ABSPATH')) {
    exit;
}

/** Each call performs at most one archive transformation or one settings transaction. */
final class VaultRotator {
    public const array OPERATIONS = ['preview', 'start', 'step', 'rollback', 'finish', 'claim', 'recover'];
    private const array COMPLETE = ['verified', 'rolled_back', 'cancelled'];

    public static function run(string $operation, string $token = ''): array|\WP_Error {
        if (is_multisite() || get_current_user_id() < 1 || !current_user_can('manage_options')) {
            return self::failure('permission');
        }
        if ($operation !== 'status' && !in_array($operation, self::OPERATIONS, true)) {
            return self::failure('operation');
        }
        try {
            if (!SecretVault::is_using_external_key()) {
                return self::failure('key');
            }
            $journal = new RotationJournal(RotationInventory::root());
            return $journal->run($operation === 'start', static function (array $job) use ($operation, $token, $journal): array {
                if ($operation === 'status') {
                    return self::summary($job);
                }

                $actor = get_current_user_id();
                if ($operation === 'preview' || $operation === 'start') {
                    if (($job['phase'] ?? 'idle') !== 'idle' || RotationRecovery::needed($job)) {
                        throw new \RuntimeException('changed');
                    }
                    return self::begin($journal, $token, $operation === 'preview', $job['id'] ?? '');
                }
                if (!$job || !hash_equals($job['id'], $token)) {
                    throw new \RuntimeException('changed');
                }
                if ($operation === 'recover') {
                    RotationRecovery::restore($job);
                    $journal->checkpoint($job);
                    return self::summary($job);
                }
                if ($job['phase'] === 'idle' || RotationRecovery::needed($job)) {
                    throw new \RuntimeException('changed');
                }
                if ($operation === 'claim') {
                    $job['actor'] = $actor;
                } elseif ($actor !== $job['actor']) {
                    throw new \RuntimeException('permission');
                } elseif ($operation === 'rollback') {
                    self::rollback($job);
                } elseif ($operation === 'finish' && in_array($job['phase'], self::COMPLETE, true)) {
                    self::finish($job);
                } elseif ($operation === 'step') {
                    self::advance($journal, $job);
                } else {
                    throw new \RuntimeException('operation');
                }

                $journal->checkpoint($job);
                return self::summary($job);
            });
        } catch (\Throwable $error) {
            return self::failure($error instanceof \OverflowException ? 'capacity' : $error->getMessage());
        }
    }

    /** Token binds the exact file set, encrypted credential projection, keyring, owner and previous receipt. */
    private static function begin(RotationJournal $journal, string $token, bool $preview, string $last): array {
        $original = VaultKeyring::snapshot();
        $before = VaultCredentials::read();
        VaultCredentials::verify($before);
        $files = RotationInventory::collect($journal->root);
        $bytes = 0;
        $largest = 0;
        $groups = [];
        foreach ($files as $name => $item) {
            $bytes += $item['size'];
            $largest = max($largest, $item['size']);
            $group = explode('/', $name, 2)[0];
            $groups[$group] = ($groups[$group] ?? 0) + 1;
        }
        $required = $bytes * 2 + $largest + 16777216;
        $free = @disk_free_space($journal->root);
        if ($free === false || $free < $required) {
            throw new \RuntimeException('space');
        }
        $totals = [
            'credentials' => VaultCredentials::count($before), 'archives' => count($files),
            'bytes' => $bytes, 'groups' => $groups, 'required_bytes' => $required,
        ];
        $actor = get_current_user_id();
        $identity = hash('sha256', json_encode(
            [$actor, $journal->root, $last, $original, $before, $files],
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES
        ));
        $key = hash_hkdf('sha256', SecretVault::get_key(), 32, 'webcare-pro-security:vault:preview');
        $window = intdiv(time(), 300);
        $proof = static fn(int $slot): string => hash_hmac('sha256', $identity . '/' . $slot, $key);
        if ($preview) {
            if (VaultKeyring::sequence() >= VaultKeyring::MAX_KEYS - 1) {
                throw new \RuntimeException('capacity');
            }
            return ['phase' => 'preview', 'token' => $proof($window), 'totals' => $totals];
        }
        if (!hash_equals($proof($window), $token) && !hash_equals($proof($window - 1), $token)) {
            throw new \RuntimeException('stale');
        }

        $keys = VaultKeyring::prepare($original);
        $job = $keys + [
            'id' => bin2hex(random_bytes(16)), 'phase' => 'staging', 'actor' => $actor, 'started' => time(),
            'original' => $original, 'before' => $before, 'files' => $files, 'cursor' => 0, 'totals' => $totals,
            'after' => VaultCredentials::rekey($before, VaultKeyring::key(null, $keys['candidate'])),
        ];
        $journal->checkpoint($job);
        return self::summary($job);
    }

    /** A bounded allowlist is the only public result. No file names, ciphertext or account identifiers. */
    private static function summary(array $job): array {
        $needs_recovery = RotationRecovery::needed($job);
        $phase = $job['phase'] ?? 'idle';
        return [
            'phase' => $phase, 'job' => $job['id'] ?? '', 'needs_recovery' => $needs_recovery,
            'generation' => $needs_recovery ? null : VaultKeyring::sequence(),
            'owned' => $phase === 'idle' || $job['actor'] === get_current_user_id(),
            'source' => (getenv('WEBCARE_VAULT_KEY') || (defined('WEBCARE_VAULT_KEY') && WEBCARE_VAULT_KEY))
                ? 'dedicated' : 'wordpress',
            'cursor' => $job['cursor'] ?? 0, 'totals' => $job['totals'] ?? null,
            'result' => $job['result'] ?? '', 'checked' => $job['checked'] ?? null,
            'started' => $job['started'] ?? null,
        ];
    }

    private static function move(array &$job, string $phase): void {
        $job['phase'] = $phase;
        $job['cursor'] = 0;
    }

    private static function advance(RotationJournal $journal, array &$job): void {
        $phase = $job['phase'];
        if ($phase === 'committing') {
            self::commit($journal, $job);
        } elseif ($phase === 'reverting') {
            self::revert($job);
        } elseif ($phase === 'cleaning') {
            self::clean($journal, $job);
        } elseif (in_array($phase, ['staging', 'publishing', 'checking', 'undoing', 'checking_undo'], true)) {
            self::archive($journal, $job);
        } else {
            throw new \RuntimeException('operation');
        }
    }

    private static function archive(RotationJournal $journal, array &$job): void {
        $phase = $job['phase'];
        $position = $job['cursor'];
        $name = array_keys($job['files'])[$position] ?? '';
        $new_key = VaultKeyring::key(null, $job['candidate']);
        if ($name !== '') {
            $item = $job['files'][$name];
            $base = $journal->base($job, $position);
            $path = RotationInventory::path($journal->root, $name);
            if ($phase === 'staging') {
                $job['files'][$name]['after'] = RotationFile::stage($journal->root, $name, $item, $base, $new_key);
            } elseif ($phase === 'publishing' || $phase === 'undoing') {
                $undo = $phase === 'undoing';
                $from = $undo ? 'after' : 'before';
                $to = $undo ? 'before' : 'after';
                $digest = RotationFile::digest($path);
                if ($digest !== $item[$to]) {
                    if ($digest !== $item[$from] || RotationFile::digest($base . '.before') !== $item['before']) {
                        throw new \RuntimeException('changed');
                    }
                    $copy = $base . '.' . $to;
                    RotationFile::verify($copy, $name, $undo ? null : $new_key);
                    RotationFile::write($path, '', $copy, $digest, $item[$to]);
                }
            } else {
                $undo = $phase === 'checking_undo';
                if (RotationFile::digest($path) !== $item[$undo ? 'before' : 'after']) {
                    throw new \RuntimeException('changed');
                }
                RotationFile::verify($path, $name, $undo ? null : $new_key);
            }
            ++$job['cursor'];
        }
        if ($job['cursor'] < count($job['files'])) {
            return;
        }
        switch ($phase) {
            case 'staging':
                self::move($job, 'committing');
                break;
            case 'publishing':
                self::move($job, 'checking');
                break;
            case 'undoing':
                self::move($job, 'reverting');
                break;
            default:
                self::verify($journal, $job, $phase === 'checking_undo');
        }
    }

    private static function compare(RotationJournal $journal, array $job, string $side, bool $allow_new = false): void {
        $live = RotationInventory::collect($journal->root);
        if (!$allow_new && count($live) !== count($job['files'])) {
            throw new \RuntimeException('changed');
        }
        foreach ($job['files'] as $name => $item) {
            if (($live[$name]['before'] ?? '') !== $item[$side]) {
                throw new \RuntimeException('changed');
            }
        }
    }

    /** The committing checkpoint already exists. A lost HTTP response cannot repeat the SQL write. */
    private static function commit(RotationJournal $journal, array &$job): void {
        if (VaultKeyring::snapshot() === $job['original']) {
            self::compare($journal, $job, 'before');
            $index = 0;
            foreach ($job['files'] as $item) {
                $base = $journal->base($job, $index++);
                if (RotationFile::digest($base . '.before') !== $item['before']
                    || RotationFile::digest($base . '.after') !== $item['after']) {
                    throw new \RuntimeException('changed');
                }
            }
            if (!SettingsManager::publish_vault_rotation($job['original'], $job['candidate'], $job['before'], $job['after'])) {
                throw new \RuntimeException('publish');
            }
        }
        if (VaultKeyring::snapshot() !== $job['candidate'] || VaultCredentials::read() !== $job['after']) {
            throw new \RuntimeException('changed');
        }
        VaultCredentials::verify($job['after'], VaultKeyring::key());
        self::move($job, 'publishing');
    }

    private static function rollback(array &$job): void {
        if (!in_array($job['phase'], ['staging', 'committing', 'publishing', 'checking', 'verified'], true)) {
            throw new \RuntimeException('operation');
        }
        if (VaultKeyring::snapshot() === $job['original']) {
            // Publication never began. A changed source must not prevent cancellation.
            self::move($job, 'cancelled');
            return;
        }
        if (VaultKeyring::snapshot() !== $job['candidate']) {
            throw new \RuntimeException('changed');
        }
        unset($job['checked']);
        self::move($job, 'undoing');
    }

    /** Restore unchanged credentials byte for byte, keeping subsequent owner edits intact. */
    private static function revert(array &$job): void {
        if (VaultKeyring::snapshot() === $job['candidate']) {
            $current = VaultCredentials::read();
            $restored = $current;
            foreach ($current as $name => $value) {
                if (is_array($value)) {
                    foreach ($value as $field => $cipher) {
                        if ($cipher === ($job['after'][$name][$field] ?? null)) {
                            $restored[$name][$field] = $job['before'][$name][$field];
                        }
                    }
                } elseif ($value === ($job['after'][$name] ?? null)) {
                    $restored[$name] = $job['before'][$name];
                }
            }
            VaultCredentials::verify($restored, null, $job['recovery']);
            if (!SettingsManager::publish_vault_rotation($job['candidate'], $job['recovery'], $current, $restored)) {
                throw new \RuntimeException('publish');
            }
        }
        if (VaultKeyring::snapshot() !== $job['recovery']) {
            throw new \RuntimeException('changed');
        }
        self::move($job, 'checking_undo');
    }

    /** Only after reopening every live target and re-reading the complete inventory may we say verified. */
    private static function verify(RotationJournal $journal, array &$job, bool $undo): void {
        self::compare($journal, $job, $undo ? 'before' : 'after', $undo);
        $live = VaultCredentials::read();
        if (VaultKeyring::snapshot() !== $job[$undo ? 'recovery' : 'candidate'] || (!$undo && $live !== $job['after'])) {
            throw new \RuntimeException('changed');
        }
        if ($undo) {
            foreach ($live as $name => $value) {
                foreach ((array) $value as $field => $cipher) {
                    if ($cipher === (((array) ($job['after'][$name] ?? []))[$field] ?? null)) {
                        throw new \RuntimeException('changed');
                    }
                }
            }
        }
        VaultCredentials::verify($live, $undo ? null : VaultKeyring::key());
        $probe = bin2hex(random_bytes(32));
        $cipher = SecretVault::encrypt($probe);
        if (SecretVault::decrypt_required($cipher) !== $probe
            || SecretVault::decrypt_with_key($cipher, VaultKeyring::key(null, $job[$undo ? 'original' : 'candidate'])) !== $probe) {
            throw new \RuntimeException('integrity');
        }
        $job['checked'] = time();
        $job['phase'] = $undo ? 'rolled_back' : 'verified';
    }

    private static function finish(array &$job): void {
        $job['ring'] = VaultKeyring::snapshot();
        if ($job['phase'] !== 'cancelled') {
            VaultCredentials::verify(VaultCredentials::read());
        }
        $job['result'] = $job['phase'];
        self::move($job, 'cleaning');
    }

    private static function clean(RotationJournal $journal, array &$job): void {
        $count = count($job['files']);
        for ($i = 0; $i < 12 && $job['cursor'] < $count; ++$i) {
            $journal->release($job, $job['cursor']++);
        }
        if ($job['cursor'] === $count) {
            if (SecretVault::sync_directory_metadata($journal->directory) !== true) {
                throw new \RuntimeException('storage');
            }
            $job = array_intersect_key($job, array_flip(['id', 'started', 'checked', 'totals', 'result', 'ring']));
            self::move($job, 'idle');
        }
    }

    /** Never return raw exceptions from storage, SQL, archive processing or the provider environment. */
    private static function failure(string $reason): \WP_Error {
        $messages = [
            'permission' => __('Use the administrator who started this job, or take over the job as another administrator.', 'webcare-pro-security'),
            'operation' => __('This action is unavailable at the current step. Refresh the vault status.', 'webcare-pro-security'),
            'key' => __('Keep the original server secret or WordPress salts available before rotating vault data.', 'webcare-pro-security'),
            'journal' => __('Cannot read the saved recovery record. Check the original server secret and private store. Restore a matching backup before continuing.', 'webcare-pro-security'),
            'stale' => __('This preview expired or its contents changed. Preview again before starting.', 'webcare-pro-security'),
            'changed' => __('The vault changed. Refresh status and pause other repairs or credential edits. Retry with the matching copies or undo the job.', 'webcare-pro-security'),
            'storage' => __('Check that the vault is outside public folders and its owner can read, write and sync private files.', 'webcare-pro-security'),
            'missing' => __('A saved recovery copy is missing. Restore the matching private files and retry.', 'webcare-pro-security'),
            'unknown' => __('An unrecognized file is in a protected archive folder. Check the private store before continuing.', 'webcare-pro-security'),
            'editing' => __('A repair is in progress. Finish or undo it before continuing.', 'webcare-pro-security'),
            'space' => __('There is too little verified free space for recovery copies. Free space and retry.', 'webcare-pro-security'),
            'memory' => __('There is too little memory for this step. Retry in a fresh process with more memory.', 'webcare-pro-security'),
            'capacity' => __('The local rotation limit was reached. Review the archive size, count and generation limit before continuing.', 'webcare-pro-security'),
            'publish' => __('Could not confirm the settings transaction. Check database access and refresh status before retrying.', 'webcare-pro-security'),
            'busy' => __('Another vault request is running. Wait for it to finish and refresh status.', 'webcare-pro-security'),
            'integrity' => __('Could not verify all protected data. Check the original secret and private backup before retrying or undoing.', 'webcare-pro-security'),
        ];
        $code = isset($messages[$reason]) ? $reason : 'integrity';
        $status = match ($code) {
            'permission' => 403,
            'operation' => 400,
            'busy' => 423,
            default => 409,
        };
        return new \WP_Error('vault_' . $code, $messages[$code], ['status' => $status]);
    }
}
