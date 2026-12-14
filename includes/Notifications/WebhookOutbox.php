<?php
declare(strict_types=1);

namespace WebCareProScanner\Notifications;

use WebCareProScanner\Vault\PrivateJobState;

if (!defined('ABSPATH')) {
    exit;
}

/** Durable, at-least-once delivery. Never hold the file lock during HTTP. */
final class WebhookOutbox {
    private const int CAPACITY = 50;
    private const int ATTEMPTS = 3;
    private const int LEASE_SECONDS = 60;

    public static function enqueue(string $event, array $references): bool {
        if (!$references || count($references) > self::CAPACITY) {
            return false;
        }
        $accepted = PrivateJobState::locked(PrivateJobState::ALERTS, static function (PrivateJobState $file, array $state) use ($event, $references): bool {
            $now = time();
            self::prune($state, $now);
            // Never displace an earlier alert or silently queue only some recipients.
            if (count($state['jobs']) + count($references) > self::CAPACITY) {
                $state['full'] = ($state['full'] ?? 0) + count($references);
                $file->save($state);
                return false;
            }
            foreach ($references as $platform => $digest) {
                $state['jobs'][bin2hex(random_bytes(16))] = [
                    'event' => $event, 'platform' => $platform, 'destination' => $digest,
                    'created' => $now, 'due' => $now, 'attempts' => 0,
                ];
            }
            return $file->save($state);
        });
        return $accepted === true && self::schedule(5);
    }

    private static function prune(array &$state, int $now): void {
        $state['jobs'] ??= [];
        foreach ($state['jobs'] as $id => $job) {
            if ($job['due'] <= $now && ($job['attempts'] >= self::ATTEMPTS || $job['created'] <= $now - DAY_IN_SECONDS)) {
                unset($state['jobs'][$id]);
                $state['expired'] = ($state['expired'] ?? 0) + 1;
            }
        }
    }

    public static function claim(): ?array {
        return PrivateJobState::locked(PrivateJobState::ALERTS, static function (PrivateJobState $file, array $state): ?array {
            $now = time();
            $before = count($state['jobs'] ?? []);
            self::prune($state, $now);
            foreach ($state['jobs'] as $id => $job) {
                if ($job['due'] > $now) {
                    continue;
                }
                $job['lease'] = bin2hex(random_bytes(16));
                $job['due'] = $now + self::LEASE_SECONDS;
                ++$job['attempts'];
                $state['jobs'][$id] = $job;
                return $file->save($state) ? ['id' => $id] + $job : null;
            }
            if (count($state['jobs']) !== $before) {
                $file->save($state);
            }
            return null;
        });
    }

    public static function finish(array $claim, string $outcome): bool {
        return PrivateJobState::locked(PrivateJobState::ALERTS, static function (PrivateJobState $file, array $state) use ($claim, $outcome): bool {
            $id = $claim['id'];
            $job = $state['jobs'][$id] ?? null;
            if (!$job || !isset($job['lease']) || !hash_equals($job['lease'], $claim['lease'])
                || !in_array($outcome, ['sent', 'revoked', 'failed', 'retry'], true)) {
                return false;
            }
            if ($outcome === 'retry' && $job['attempts'] < self::ATTEMPTS) {
                unset($job['lease']);
                $job['due'] = time() + 30 * (2 ** ($job['attempts'] - 1)) + random_int(0, 10);
                $state['jobs'][$id] = $job;
            } else {
                unset($state['jobs'][$id]);
                $outcome = $outcome === 'retry' ? 'failed' : $outcome;
            }
            $state[$outcome] = ($state[$outcome] ?? 0) + 1;
            return $file->save($state);
        }) === true;
    }

    public static function status(): array {
        $status = PrivateJobState::locked(PrivateJobState::ALERTS, static function (PrivateJobState $file, array $state): array {
            $counts = array_intersect_key($state, array_flip(['full', 'sent', 'revoked', 'failed', 'retry', 'expired']));
            return ['available' => true, 'pending' => count($state['jobs'] ?? [])] + $counts;
        }) ?? ['available' => false];
        // WordPress cron filters may call other services. Release the queue lock before invoking them.
        $status['scheduled'] = wp_next_scheduled(WebhookService::CRON_HOOK_DISPATCH_QUEUE) !== false;
        return $status;
    }

    public static function schedule(int $delay): bool {
        $hook = WebhookService::CRON_HOOK_DISPATCH_QUEUE;
        return wp_next_scheduled($hook) !== false || wp_schedule_single_event(time() + $delay, $hook) === true;
    }

    /** An admin visit can restore a missing cron event after an interrupted enqueue. */
    public static function recover(): void {
        if (wp_next_scheduled(WebhookService::CRON_HOOK_DISPATCH_QUEUE) === false && !empty(self::status()['pending'])) {
            self::schedule(5);
        }
    }
}
