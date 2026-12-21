<?php
declare(strict_types=1);

namespace WebCareProScanner\System;

if (!defined('ABSPATH')) {
    exit;
}

/** A step is saved only after both its settings and the matching progress record were acknowledged. */
final class WizardProgress {
    private const string OPTION = 'webcareproscan_wizard_progress';
    public const array LIMITS = ['calm' => 3, 'express' => 6, 'developer' => 14];

    /** @return array{mode:string,next:int,saved:list<int>,revision:int} */
    public static function read(): array {
        $row = get_option(self::OPTION, []);
        $mode = is_string($row['mode'] ?? null) && isset(self::LIMITS[$row['mode']]) ? $row['mode'] : 'calm';
        $next = max(1, min(self::LIMITS[$mode], (int) ($row['next'] ?? 1)));
        $saved = array_values(array_filter((array) ($row['saved'] ?? []),
            static fn($step): bool => is_int($step) && $step >= 1 && $step <= self::LIMITS[$mode]));
        return ['mode' => $mode, 'next' => $next, 'saved' => $saved, 'revision' => max(0, (int) ($row['revision'] ?? 0))];
    }

    /**
     * @param array<string,mixed> $params
     * @return array{mode:string,next:int,saved:list<int>,revision:int}|\WP_Error
     */
    public static function prepare(array $params): array|\WP_Error {
        $current = self::read();
        $mode = $params['wizard_mode'] ?? null;
        $step = $params['saved_step'] ?? null;
        $next = $params['current_step'] ?? null;
        $intermediate = $params['is_intermediate_step'] ?? null;
        if (!is_string($mode) || !isset(self::LIMITS[$mode]) || !is_bool($intermediate)
            || !is_int($step) || !is_int($next) || $step < 1 || $next > self::LIMITS[$mode]
            || ($intermediate ? $next !== $step + 1 : ($step !== self::LIMITS[$mode] || $next !== $step))) {
            return new \WP_Error('wizard_step', __('Choose a valid setup step.', 'webcare-pro-security'), ['status' => 400]);
        }
        if (($params['wizard_revision'] ?? null) !== $current['revision']) {
            return new \WP_Error('wizard_changed', __('Setup changed in another request. Review the saved choices before continuing.', 'webcare-pro-security'), ['status' => 409]);
        }
        $saved = $mode === $current['mode'] ? $current['saved'] : [];
        if (!in_array($step, $saved, true)) {
            $saved[] = $step;
        }
        return ['mode' => $mode, 'next' => $next, 'saved' => $saved, 'revision' => $current['revision'] + 1];
    }

    /** @param array{mode:string,next:int,saved:list<int>,revision:int} $progress */
    public static function commit(array $progress, bool $complete): bool {
        if (self::read()['revision'] !== $progress['revision'] - 1) {
            return false;
        }
        update_option(self::OPTION, $progress, false);
        if (self::read() !== $progress) {
            return false;
        }
        if ($complete) {
            update_option('webcareproscan_wizard_completed', true, false);
            return (bool) get_option('webcareproscan_wizard_completed', false);
        }
        return true;
    }
}
