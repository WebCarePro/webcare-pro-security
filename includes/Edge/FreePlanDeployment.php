<?php
declare(strict_types=1);

namespace WebCareProScanner\Edge;

use WebCareProScanner\Cloudflare\CloudflareService;
use WebCareProScanner\Cloudflare\OwnedRulesetWriter as Writer;
use WebCareProScanner\Core\PrivacyGate;
use WebCareProScanner\System\SettingsManager;
use WebCareProScanner\Vault\PrivateJobState;

if (!defined('ABSPATH')) {
    exit;
}

/** Serialize this site's combined deployments. Never return provider bodies or credentials. */
final class FreePlanDeployment {
    private const array LIMITS = [Writer::RATE_LIMIT => 1, Writer::CUSTOM => 4, Writer::TRANSFORM => 10];
    private const array METADATA = ['id', 'version', 'last_updated', 'categories'];
    private const array FIELDS = ['ref', 'action', 'description', 'expression', 'enabled', 'ratelimit', 'action_parameters'];

    public static function run(string $zone, array $definitions, string $action): array {
        $settings = SettingsManager::get_settings();
        $zone = trim($zone) ?: trim((string) ($settings['cloudflare_zone_id'] ?? ''));
        if (!self::allowed($zone) || !in_array($action, ['check', 'apply', 'rollback'], true)) {
            return self::failure('check_zone_and_consent');
        }
        try {
            $response = CloudflareService::request('zones/' . rawurlencode($zone));
        } catch (\Throwable) {
            return self::failure('zone_unverified');
        }
        $info = $response['result'] ?? [];
        if (empty($response['success']) || ($info['id'] ?? '') !== $zone) {
            return self::failure('zone_unverified');
        }
        $host = wp_parse_url(home_url('/'), PHP_URL_HOST);
        if (!is_string($host) || CloudflareClient::siteHostExpression() === 'false' || !is_string($info['name'] ?? null)
            || strcasecmp(rtrim($host, '.'), rtrim($info['name'], '.')) !== 0) {
            return self::failure('zone_wide_rate_limit_scope');
        }
        if (($info['status'] ?? '') !== 'active' || ($info['paused'] ?? null) !== false
            || !in_array(strtolower((string) ($info['plan']['name'] ?? '')), ['free', 'free website'], true)) {
            return self::failure('active_free_plan_unverified');
        }
        $prefix = Writer::reference_prefix($zone, $action === 'apply');
        if ($action === 'check') {
            return self::plan($zone, $prefix, $definitions)['summary'];
        }
        if ($prefix === null) {
            return self::failure('ownership_unverified');
        }

        $result = PrivateJobState::locked(PrivateJobState::EDGE, static function (PrivateJobState $file, array $journal) use ($zone, $prefix, $definitions, $action): array {
            if ($action === 'rollback') {
                return self::restore($file, $journal, $zone, $prefix);
            }
            if ($journal && (($journal['status'] ?? '') !== 'complete' || $journal['zone'] !== $zone || $journal['owner'] !== $prefix)) {
                return self::failure('rollback_required');
            }
            $plan = self::plan($zone, $prefix, $definitions);
            if (!$plan['summary']['success'] || !$plan['steps']) {
                return $plan['summary'];
            }
            $journal = ['status' => 'pending', 'zone' => $zone, 'owner' => $prefix, 'time' => time(), 'entries' => []];
            $snapshots = $plan['snapshots'];
            foreach ($plan['steps'] as $step) {
                $phase = $step['phase'];
                $key = $step['key'];
                $step['ruleset'] = $snapshots[$phase]['id'];
                $journal['entries'][] = $step;
                if (!$file->save($journal)) {
                    if (count($journal['entries']) === 1) {
                        return self::failure('checkpoint_failed', $phase);
                    }
                    array_pop($journal['entries']);
                    return self::abort($file, $journal, $phase);
                }
                if (!self::allowed($zone)) {
                    return self::abort($file, $journal, $phase);
                }
                try {
                    $result = Writer::sync($zone, $phase, [$key => $step['after']], $snapshots[$phase]);
                } catch (\Throwable) {
                    return self::abort($file, $journal, $phase);
                }
                if (empty($result['success'])) {
                    return self::abort($file, $journal, $phase);
                }
                $snapshots[$phase] = ['id' => $result['id'], 'rules' => $result['rules']];
                $actual = self::find($result['rules'], $prefix . $key);
                if (!$actual || !self::matches($actual, $step['after'])) {
                    return self::abort($file, $journal, $phase);
                }
                $last = array_key_last($journal['entries']);
                $journal['entries'][$last]['ruleset'] = $result['id'];
                $journal['entries'][$last]['id'] = $actual['id'];
                $journal['entries'][$last]['verified'] = $actual;
                if (!$file->save($journal)) {
                    return self::abort($file, $journal, $phase);
                }
            }
            foreach ($snapshots as $phase => $snapshot) {
                if (self::snapshot($zone, $phase) !== $snapshot) {
                    return self::abort($file, $journal, $phase);
                }
            }
            $journal['status'] = 'complete';
            if (!$file->save($journal)) {
                return self::abort($file, $journal, 'checkpoint');
            }
            return $plan['summary'];
        });
        return $result ?? self::failure('private_storage_or_lock_unavailable');
    }

    public static function allowed(string $zone): bool {
        $settings = SettingsManager::get_settings();
        return $zone !== '' && $zone === ($settings['cloudflare_zone_id'] ?? '')
            && !empty($settings['cloudflare_enabled']) && !empty($settings['cloudflare_api_token'])
            && PrivacyGate::is_channel_allowed(PrivacyGate::CHANNEL_CLOUDFLARE_EDGE, $settings);
    }

    private static function snapshot(string $zone, string $phase): ?array {
        try {
            $response = CloudflareService::request('zones/' . rawurlencode($zone) . '/rulesets/phases/' . $phase . '/entrypoint');
        } catch (\Throwable) {
            return null;
        }
        if ((int) ($response['http_code'] ?? 0) === 404 && (int) ($response['errors'][0]['code'] ?? 0) === 10003) {
            return ['id' => '', 'rules' => []];
        }
        $id = $response['result']['id'] ?? null;
        $rules = $response['result']['rules'] ?? null;
        if (empty($response['success']) || !is_string($id) || $id === '' || !is_array($rules) || !array_is_list($rules)) {
            return null;
        }
        $ids = [];
        $refs = [];
        foreach ($rules as $rule) {
            if (!is_array($rule) || !is_string($rule['id'] ?? null) || $rule['id'] === '' || isset($ids[$rule['id']])) {
                return null;
            }
            $ids[$rule['id']] = true;
            if (isset($rule['ref'])) {
                if (!is_string($rule['ref']) || isset($refs[$rule['ref']])) {
                    return null;
                }
                $refs[$rule['ref']] = true;
            }
        }
        return ['id' => $id, 'rules' => $rules];
    }

    private static function find(array $rules, string $ref): ?array {
        foreach ($rules as $rule) {
            if (($rule['ref'] ?? null) === $ref) {
                return $rule;
            }
        }
        return null;
    }

    private static function fields(array $rule): array {
        return array_diff_key($rule, array_flip(self::METADATA));
    }

    private static function matches(array $rule, array $desired): bool {
        return self::ordered(self::fields($rule)) === self::ordered($desired);
    }

    private static function ordered(array $fields): array {
        if (!array_is_list($fields)) {
            ksort($fields);
        }
        foreach ($fields as $name => $value) {
            if (is_array($value)) {
                $fields[$name] = self::ordered($value);
            }
        }
        return $fields;
    }

    /** Read all phases before the first mutation. Missing permissions never mean an empty ruleset. */
    private static function plan(string $zone, ?string $prefix, array $definitions): array {
        $steps = [];
        $snapshots = [];
        $summary = ['success' => true, 'changes' => []];
        foreach (self::LIMITS as $phase => $limit) {
            $snapshot = self::snapshot($zone, $phase);
            if ($snapshot === null) {
                return ['summary' => self::failure('preflight_read_failed', $phase)];
            }
            $snapshots[$phase] = $snapshot;
            $rules = $snapshot['rules'];
            $used = count($rules);
            foreach ($rules as $existing) {
                $owned = Writer::owned_suffix($existing, $prefix, $phase);
                if ($owned !== null && isset($definitions[$phase][$owned]) && ($existing['ref'] ?? '') !== $prefix . $owned) {
                    return ['summary' => self::failure('ownership_unverified', $phase)];
                }
            }
            if ($phase === Writer::TRANSFORM) {
                foreach (['http_request_transform', 'http_response_headers_transform'] as $other) {
                    $extra = self::snapshot($zone, $other);
                    if ($extra === null) {
                        return ['summary' => self::failure('preflight_read_failed', $other)];
                    }
                    $used += count($extra['rules']);
                }
                foreach ($rules as $rule) {
                    if ($prefix === null || ($rule['ref'] ?? '') !== $prefix . 'origin_secret_header') {
                        $headers = $rule['action_parameters']['headers'] ?? [];
                        if (!is_array($headers) || array_intersect(['x-webcare-origin-secret', 'x-origin-secret'], array_map('strtolower', array_keys($headers)))) {
                            return ['summary' => self::failure('origin_header_conflict', $phase)];
                        }
                    }
                }
            }
            $add = 0;
            foreach ($definitions[$phase] as $key => $after) {
                $after['ref'] = $prefix . $key;
                $before = $prefix === null ? null : self::find($rules, $after['ref']);
                if ($before !== null && self::matches($before, $after)) {
                    continue;
                }
                if ($before !== null && (array_diff(array_keys(self::fields($before)), self::FIELDS)
                    || array_diff(array_keys(self::fields($before)), array_keys($after)))) {
                    return ['summary' => self::failure('unexpected_rule_fields', $phase)];
                }
                $add += (int) ($before === null);
                $summary['changes'][] = ['phase' => $phase, 'slot' => $key, 'operation' => $before ? 'update' : 'add'];
                $steps[] = ['phase' => $phase, 'key' => $key, 'id' => $before['id'] ?? null,
                    'before' => $before ? self::fields($before) : null, 'after' => $after];
            }
            if ($add && $used + $add > $limit) {
                return ['summary' => self::failure('preflight_slots_unavailable', $phase)];
            }
        }
        return ['summary' => $summary, 'steps' => $steps, 'snapshots' => $snapshots];
    }

    private static function abort(PrivateJobState $file, array $journal, string $phase): array {
        $restored = self::restore($file, $journal, $journal['zone'], $journal['owner']);
        return self::failure('deployment_incomplete', $phase) + ['rollback' => $restored['success'] ? 'verified' : 'pending'];
    }

    /** Reverse only the exact changes still owned by this install. Leave conflicts for review. */
    private static function restore(PrivateJobState $file, array $journal, string $zone, string $prefix): array {
        if (($journal['zone'] ?? '') !== $zone || ($journal['owner'] ?? '') !== $prefix) {
            return self::failure('matching_journal_unavailable');
        }
        $journal['status'] = 'pending';
        if (!$file->save($journal)) {
            return self::failure('checkpoint_failed');
        }
        foreach (array_reverse($journal['entries'], true) as $index => $entry) {
            $phase = $entry['phase'];
            $key = $entry['key'];
            if (!self::allowed($zone) || Writer::reference_prefix($zone) !== $prefix) {
                return self::failure('check_zone_and_consent');
            }
            $current = self::snapshot($zone, $phase);
            if (!$current || ($entry['ruleset'] !== '' && $current['id'] !== $entry['ruleset'])) {
                continue;
            }
            $rule = self::find($current['rules'], $prefix . $key);
            if ($rule === null) {
                if ($entry['before'] !== null || ($entry['id'] && in_array($entry['id'], array_column($current['rules'], 'id'), true))) {
                    continue;
                }
            } else {
                if ($entry['id'] !== $rule['id']) {
                    continue;
                }
                if ($entry['before'] === null || !self::matches($rule, $entry['before'])) {
                    if (isset($entry['verified']) ? self::ordered($entry['verified']) !== self::ordered($rule) : !self::matches($rule, $entry['after'])) {
                        continue;
                    }
                    try {
                        $undo = Writer::sync($zone, $phase, [$key => $entry['before']], $current);
                    } catch (\Throwable) {
                        continue;
                    }
                    if (empty($undo['success'])) {
                        continue;
                    }
                }
            }
            unset($journal['entries'][$index]);
            if (!$file->save($journal)) {
                return self::failure('checkpoint_failed');
            }
        }
        if ($journal['entries'] || !$file->save([])) {
            return self::failure('rollback_pending');
        }
        return ['success' => true, 'rollback' => 'verified'];
    }

    private static function failure(string $reason, string $phase = ''): array {
        return ['success' => false, 'reason' => $reason, 'phase' => $phase];
    }
}
