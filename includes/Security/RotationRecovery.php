<?php
declare(strict_types=1);

namespace WebCareProScanner\Security;

use WebCareProScanner\System\SettingsManager;

if (!defined('ABSPATH')) {
    exit;
}

final class RotationRecovery {
    /** A readable but different ring may belong to a newer state. Never replace it. */
    public static function needed(array $job): bool {
        $raw = get_option(VaultKeyring::OPTION, '');
        $possible = self::expected($job);
        if (is_string($raw) && in_array($raw, $possible, true) && ($raw !== '' || !get_option(VaultKeyring::INITIALIZED))) {
            VaultKeyring::key(null, $raw);
            return false;
        }
        if (!$job || !is_string($raw)) {
            throw new \RuntimeException('journal');
        }
        if ($raw !== '') {
            try {
                VaultKeyring::key(null, $raw);
            } catch (\Throwable) {
                return true;
            }
            throw new \RuntimeException('changed');
        }
        return true;
    }

    public static function restore(array $job): void {
        $raw = get_option(VaultKeyring::OPTION, '');
        if (!self::needed($job)) {
            throw new \RuntimeException('changed');
        }
        $items = VaultCredentials::read();
        $choices = self::expected($job);
        $target = $choices[0];
        // A crash may have left either side of the fenced database commit live.
        if (count($choices) > 1) {
            if ($items === $job['after']) {
                $target = $job['candidate'];
            } elseif ($items !== $job['before']) {
                throw new \RuntimeException('changed');
            }
        }
        if ($target === '') {
            throw new \RuntimeException('journal');
        }
        VaultKeyring::key(null, $target);
        VaultCredentials::verify($items, null, $target);
        if (!SettingsManager::publish_vault_rotation($raw, $target, $items, $items)
            || VaultKeyring::snapshot() !== $target || VaultCredentials::read() !== $items) {
            throw new \RuntimeException('publish');
        }
        VaultCredentials::verify($items);
    }

    private static function expected(array $job): array {
        if (!$job) {
            return [''];
        }
        return match ($job['phase']) {
            'idle', 'cleaning' => [$job['ring']],
            'staging', 'cancelled' => [$job['original']],
            'committing' => [$job['original'], $job['candidate']],
            'publishing', 'checking', 'verified', 'undoing' => [$job['candidate']],
            'reverting' => [$job['recovery'], $job['candidate']],
            'checking_undo', 'rolled_back' => [$job['recovery']],
            default => throw new \RuntimeException('journal'),
        };
    }
}
