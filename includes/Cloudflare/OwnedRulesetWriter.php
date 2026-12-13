<?php
declare(strict_types=1);

namespace WebCareProScanner\Cloudflare;

final class OwnedRulesetWriter {
    public const string CUSTOM = 'http_request_firewall_custom';
    public const string RATE_LIMIT = 'http_ratelimit';
    public const string TRANSFORM = 'http_request_late_transform';

    public static function reference_prefix(string $zone, bool $create = false): ?string {
        $option = 'webcareproscan_cf_rule_owner';
        $owner = get_option($option, '');
        if ($owner === '' && $create) {
            add_option($option, bin2hex(random_bytes(16)), '', false);
            $owner = get_option($option, '');
        }
        return is_string($owner) && preg_match('/^[a-f0-9]{32}$/D', $owner)
            ? 'webcareproscan_' . substr(hash_hmac('sha256', $zone, $owner), 0, 24) . '_' : null;
    }

    /** @param array<string, array|null> $changes Rule definitions by stable suffix. Null removes that rule. */
    public static function sync(string $zone, string $phase, array $changes, ?array $expected = null): array {
        $failure = ['success' => false, 'message' => __('Cloudflare rule changes could not be verified. Refresh the rules before retrying.', 'webcare-pro-security')];
        $prefix = self::reference_prefix($zone, true);
        if ($prefix === null || !in_array($phase, [self::CUSTOM, self::RATE_LIMIT, self::TRANSFORM], true)
            || ($phase === self::TRANSFORM && ($expected === null || array_keys($changes) !== ['origin_secret_header']))) {
            return $failure;
        }
        $base = 'zones/' . rawurlencode($zone) . '/rulesets';
        $entrypoint = $base . '/phases/' . $phase . '/entrypoint';
        $initial = CloudflareService::request($entrypoint);
        if (!empty($initial['success'])) {
            $ruleset = $initial['result'] ?? [];
            if ($expected !== null && (($ruleset['id'] ?? null) !== $expected['id'] || ($ruleset['rules'] ?? null) !== $expected['rules'])) {
                return $failure;
            }
        } elseif ((int) ($initial['http_code'] ?? 0) === 404 && (int) ($initial['errors'][0]['code'] ?? 0) === 10003) {
            if ($expected !== null && $expected['id'] !== '') {
                return $failure;
            }
            if (array_filter($changes, static fn(?array $rule): bool => $rule !== null) === []) {
                return ['success' => true, 'rules' => []];
            }
            $created = CloudflareService::request($base, 'POST', ['name' => 'zone', 'kind' => 'zone', 'phase' => $phase, 'rules' => []]);
            if (empty($created['success'])) {
                return $failure;
            }
            $ruleset = $created['result'] ?? [];
            if (!empty($ruleset['rules'])) {
                return $failure;
            }
        } else {
            return $failure + ['errors' => $initial['errors'] ?? []];
        }

        $ruleset_id = $ruleset['id'] ?? '';
        $rules = $ruleset['rules'] ?? [];
        if (!is_string($ruleset_id) || $ruleset_id === '' || !is_array($rules)) {
            return $failure;
        }
        $targets = [];
        $planned_count = count($rules);
        foreach ($rules as $rule) {
            if (!is_array($rule)) {
                return $failure;
            }
            $suffix = self::owned_suffix($rule, $prefix, $phase);
            if ($suffix !== null && array_key_exists($suffix, $changes)) {
                if (isset($targets[$suffix]) || empty($rule['id'])) {
                    return $failure;
                }
                $targets[$suffix] = $rule;
                $planned_count -= (int) ($changes[$suffix] === null);
            }
        }
        foreach ($changes as $suffix => $rule) {
            $planned_count += (int) ($rule !== null && !isset($targets[$suffix]));
        }
        if ($phase === self::CUSTOM && $planned_count > 4 && $planned_count > count($rules)) {
            return ['success' => false, 'message' => __('There is no free managed rule slot after reserving one slot for the site owner.', 'webcare-pro-security')];
        }

        $rule_endpoint = $base . '/' . rawurlencode($ruleset_id) . '/rules';
        // Remove selected owned rules first so their slots are available for any new rules.
        uasort($changes, static fn(?array $a, ?array $b): int => (int) ($a !== null) <=> (int) ($b !== null));
        foreach ($changes as $suffix => $desired) {
            $existing = $targets[$suffix] ?? null;
            if ($desired === null && $existing === null) {
                continue;
            }
            if ($desired !== null) {
                $desired['ref'] = $prefix . $suffix;
            }
            if ($desired !== null && $existing !== null && self::has_fields($existing, $desired)) {
                continue;
            }

            $method = $desired === null ? 'DELETE' : ($existing === null ? 'POST' : 'PATCH');
            $endpoint = $existing === null ? $rule_endpoint : $rule_endpoint . '/' . rawurlencode((string) $existing['id']);
            $unchanged = array_values(array_filter($rules, static fn(array $rule): bool =>
                self::owned_suffix($rule, $prefix, $phase) !== (string) $suffix));
            $result = CloudflareService::request($endpoint, $method, $desired);
            if (empty($result['success'])) {
                return $failure + ['errors' => $result['errors'] ?? []];
            }
            $readback = CloudflareService::request($entrypoint);
            $rules = $readback['result']['rules'] ?? null;
            if (empty($readback['success']) || ($readback['result']['id'] ?? null) !== $ruleset_id || !is_array($rules)) {
                return $failure;
            }
            $untouched = [];
            $matching = [];
            foreach ($rules as $rule) {
                if (!is_array($rule)) {
                    return $failure;
                }
                $current_suffix = self::owned_suffix($rule, $prefix, $phase);
                if ($current_suffix === (string) $suffix) {
                    $matching[] = $rule;
                } else {
                    $untouched[] = $rule;
                }
            }
            if ($untouched !== $unchanged || ($desired === null ? $matching !== []
                : count($matching) !== 1 || empty($matching[0]['id'])
                    || ($existing !== null && $matching[0]['id'] !== $existing['id'])
                    || !self::has_fields($matching[0], $desired))) {
                return $failure;
            }
        }
        return ['success' => true, 'id' => $ruleset_id, 'rules' => $rules];
    }

    public static function owned_suffix(array $rule, ?string $prefix, string $phase): ?string {
        $ref = (string) ($rule['ref'] ?? '');
        if ($prefix !== null && str_starts_with($ref, $prefix)) {
            return substr($ref, strlen($prefix));
        }
        // Compound sync also records Cloudflare rule IDs. A description alone cannot confer ownership.
        if ($phase === self::CUSTOM && in_array($rule['id'] ?? null, (array) get_option('webcareproscan_cf_managed_rule_ids', []), true)
            && preg_match('/^\[WebCare Pro(?: Security)?\]\s+Rule\s+([1-4]):/i', (string) ($rule['description'] ?? ''), $match)) {
            return $match[1];
        }
        return null;
    }

    private static function has_fields(array $actual, array $expected): bool {
        if (array_is_list($expected) && $actual !== $expected) {
            return false;
        }
        foreach ($expected as $key => $value) {
            $field = $actual[$key] ?? null;
            if (is_array($value) && is_array($field) ? !self::has_fields($field, $value) : $field !== $value) {
                return false;
            }
        }
        return true;
    }
}
