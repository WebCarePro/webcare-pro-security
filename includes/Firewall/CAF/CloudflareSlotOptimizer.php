<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall\CAF;

use WebCareProScanner\Cloudflare\CloudflareService;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Cloudflare Slot Optimizer (CAF Phase 2 - "4 + 1" Smart Cloudflare Edge System)
 *
 * Implements intelligent, non-destructive packing of WebCare Pro Edge rules into Cloudflare's Free Plan WAF (5-rule quota):
 * - Rule 1 (Action: BLOCK)             -> [WebCare Pro] Rule 1: Zero-Day Perimeter, Malicious Sinks & Threat List
 * - Rule 2 (Action: BLOCK)             -> [WebCare Pro] Rule 2: StackGuard Inactive Plugin Lockdown & Virtual Patches
 * - Rule 3 (Action: MANAGED_CHALLENGE) -> [WebCare Pro] Rule 3: Adaptive Bot, Brute-Force & Under-Attack Velocity Shield
 * - Rule 4 (Action: BLOCK)             -> [WebCare Pro] Rule 4: Deep SQLi, LFI & Reconnaissance Armor
 * - Slot 5 (FREE / UNTOUCHED)          -> 100% Guaranteed Reserved for the Website Owner
 *
 * Enforces a strict 4,000-byte Wirefilter limit with graceful AST truncation and user rule preservation.
 *
 * Author: Mir Alamin (WebCare Pro)
 * Senior Linux SysAdmin & WordPress Security Engineer
 */
class CloudflareSlotOptimizer {

    public const OPTION_MANAGED_RULE_IDS        = 'webcareproscan_cf_managed_rule_ids';
    public const OPTION_VISUAL_MANAGED_RULE_IDS = 'webcareproscan_cf_visual_managed_rule_ids';
    public const MAX_EXPRESSION_BYTES       = 4000; // Safety buffer below Cloudflare Free 4096-byte limit
    public const MAX_WEBCARE_SLOTS          = 4;    // Maximum slots WebCare can ever claim (Slot 5 is 100% reserved for owner)
    public const MAX_WCP_SLOTS              = 4;    // Backward compatibility alias
    public const WEBCARE_RULE_PREFIX        = '[WebCare Pro]';
    public const WEBCARE_RULE_TAG           = '[WebCare Pro Security]';
    public const WEBCARE_LEGACY_TAG         = '[WebCare Pro Security & Firewall]';
    public const WEBCARE_CAF_LEGACY_PREFIX  = '[WEBCARE-CAF:';
    public const WEBCARE_VISUAL_PREFIX      = '[WebCare-WAF]';
    public const WEBCARE_VISUAL_MARKER      = '[WEBCARE-MOD-VISUAL:';

    /**
     * Fetch existing rules safely with tri-state status reporting (CF-05).
     * Distinguishes between successful rulesets, fresh uninitialized zones (404 / 10003),
     * and actual network/API failures (timeouts, 5xx, 401/403).
     *
     * @param string $zone_id Cloudflare Zone ID
     * @return array ['ok' => bool, 'rules' => array, 'error' => string]
     */
    public function get_zone_rules_safe(string $zone_id): array {
        if (empty($zone_id)) {
            return [
                'ok'           => false,
                'rules'        => [],
                'version'      => '',
                'last_updated' => '',
                'ruleset_id'   => '',
                'error'        => __('Cloudflare Zone ID is missing.', 'webcare-pro-security'),
            ];
        }

        $res = CloudflareService::request("zones/{$zone_id}/rulesets/phases/http_request_firewall_custom/entrypoint");

        if (!empty($res['success'])) {
            $rules = (!empty($res['result']['rules']) && is_array($res['result']['rules']))
                ? $res['result']['rules']
                : [];
            return [
                'ok'           => true,
                'rules'        => $rules,
                'version'      => (string) ($res['result']['version'] ?? ''),
                'last_updated' => (string) ($res['result']['last_updated'] ?? ''),
                'ruleset_id'   => (string) ($res['result']['id'] ?? ''),
                'error'        => '',
            ];
        }

        // Check if this is a fresh zone where the phase entrypoint ruleset hasn't been created yet (Finding 2.6)
        $err_code  = (int) ($res['errors'][0]['code'] ?? 0);
        $http_code = (int) ($res['http_code'] ?? 0);
        $err_msg   = strtolower((string) ($res['errors'][0]['message'] ?? ''));

        // Strictly recognize Cloudflare code 10003 or specific "ruleset not found" message (Finding 2.6)
        $is_fresh_entrypoint = (
            $err_code === 10003
            || ($http_code === 404 && (
                str_contains($err_msg, 'ruleset not found')
                || str_contains($err_msg, 'could not find ruleset')
                || str_contains($err_msg, 'phase entrypoint does not exist')
            ))
        );

        if ($is_fresh_entrypoint) {
            return [
                'ok'           => true,
                'rules'        => [],
                'version'      => '',
                'last_updated' => '',
                'ruleset_id'   => '',
                'error'        => '',
            ];
        }

        $err = $res['errors'][0]['message'] ?? __('Failed to fetch zone rules from Cloudflare API.', 'webcare-pro-security');
        return [
            'ok'           => false,
            'rules'        => [],
            'version'      => '',
            'last_updated' => '',
            'ruleset_id'   => '',
            'error'        => $err,
        ];
    }

    /**
     * Fetch existing rules from Cloudflare Zone Custom Rulesets entrypoint.
     * Backwards-compatible wrapper around get_zone_rules_safe().
     *
     * @param string $zone_id Cloudflare Zone ID
     * @return array
     */
    public function get_zone_rules(string $zone_id): array {
        $safe = $this->get_zone_rules_safe($zone_id);
        return $safe['ok'] ? $safe['rules'] : [];
    }

    /**
     * Calculate remaining slot budget for WebCare-managed rules.
     * Strictly preserves user-defined rules and guarantees 1 free slot for the website owner across
     * the entire http_request_firewall_custom phase (Free plan max 5 rules total).
     *
     * WebCare claims at most min(4, max(0, 5 - 1 - count(all_non_webcare_phase_rules))).
     *
     * @param array $existing_rules List of rules currently on Cloudflare
     * @param array<string>|null $managed_rule_ids Persisted IDs of WebCare managed rules
     * @return int Number of available slots for WebCare (0 to 4)
     */
    public function calculate_webcare_slot_budget(array $existing_rules, ?array $managed_rule_ids = null): int {
        $raw_managed_ids = $managed_rule_ids;
        if ($raw_managed_ids === null) {
            $stored = get_option(self::OPTION_MANAGED_RULE_IDS, []);
            $raw_managed_ids = is_array($stored) ? $stored : [];
        }
        $stored_visual = get_option(self::OPTION_VISUAL_MANAGED_RULE_IDS, []);
        $raw_visual_ids = is_array($stored_visual) ? $stored_visual : [];

        $live_ids = array_values(array_filter(array_map(static fn($r) => (string) ($r['id'] ?? ''), $existing_rules)));
        $active_managed_ids = array_values(array_intersect($raw_managed_ids, $live_ids));
        $active_visual_ids  = array_values(array_intersect($raw_visual_ids, $live_ids));
        $allow_casual_desc  = empty($raw_managed_ids);

        $non_webcare_rules = [];

        foreach ($existing_rules as $rule) {
            $rule_id = (string) ($rule['id'] ?? '');
            $desc = (string) ($rule['description'] ?? '');

            $is_owned_visual = $this->is_visual_custom_rule_entry($rule_id, $desc, $active_visual_ids);
            $is_owned_webcare = $this->is_webcare_rule_entry(
                $rule_id,
                $desc,
                $active_managed_ids,
                $active_visual_ids,
                $allow_casual_desc
            );

            // Visual custom rules still occupy phase slots (they count against the 4-slot budget);
            // only pure WebCare compound rules ($is_owned_webcare && !$is_owned_visual) are replaced.
            if ($is_owned_visual || !$is_owned_webcare) {
                $dedup_key = !empty($rule_id) ? $rule_id : $desc;
                $non_webcare_rules[$dedup_key] = true;
            }
        }

        $all_non_webcare_phase_rules = array_keys($non_webcare_rules);

        return (int) min(
            self::MAX_WEBCARE_SLOTS,
            max(0, 5 - 1 - count($all_non_webcare_phase_rules))
        );
    }

    /**
     * Check if a rule description belongs to Custom Firewall Rules Edge Sync.
     *
     * @param string $description
     * @return bool
     */
    public function is_visual_custom_rule(string $description): bool {
        return str_starts_with($description, self::WEBCARE_VISUAL_PREFIX)
            || str_contains($description, self::WEBCARE_VISUAL_MARKER);
    }

    /**
     * Check if a rule entry is a WebCare Visual Studio rule by ID or description.
     * Checks tracked visual rule IDs before description matching so user custom rules
     * whose descriptions happen to contain WebCare substrings are never reclassified.
     *
     * @param string $rule_id
     * @param string $description
     * @param array<string>|null $visual_rule_ids
     * @return bool
     */
    public function is_visual_custom_rule_entry(string $rule_id, string $description, ?array $visual_rule_ids = null): bool {
        if ($visual_rule_ids === null) {
            $stored = get_option(self::OPTION_VISUAL_MANAGED_RULE_IDS, []);
            $visual_rule_ids = is_array($stored) ? $stored : [];
        }

        // If tracked visual rule IDs exist and rule has an ID, enforce ID-based ownership
        if (!empty($rule_id) && !empty($visual_rule_ids)) {
            return in_array($rule_id, $visual_rule_ids, true);
        }

        return $this->is_visual_custom_rule($description);
    }

    /**
     * Check if a rule description strictly matches a canonical WebCare Master Compound Rule (Rule 1..4).
     */
    public function is_canonical_master_rule(string $description): bool {
        return preg_match('/^\[WebCare Pro(?: Security)?\]\s+Rule\s+[1-4]:/i', trim($description)) === 1;
    }

    /**
     * Check if a rule description indicates a WebCare-managed rule.
     *
     * @param string $description
     * @return bool
     */
    public function is_webcare_rule(string $description): bool {
        return $this->is_canonical_master_rule($description)
            || str_starts_with($description, self::WEBCARE_RULE_PREFIX)
            || str_starts_with($description, '[WebCare Pro:')
            || str_starts_with($description, self::WEBCARE_RULE_TAG)
            || str_starts_with($description, self::WEBCARE_LEGACY_TAG)
            || str_starts_with($description, self::WEBCARE_CAF_LEGACY_PREFIX)
            || $this->is_visual_custom_rule($description)
            || str_contains($description, 'webcareproscan_compound_');
    }

    /**
     * Check if a rule entry is genuinely owned and managed by WebCare.
     * Enforces strict ID-based ownership when live managed rule IDs exist,
     * while always recognizing canonical `[WebCare Pro] Rule 1..4:` / `[WebCare Pro Security] Rule 1..4:`
     * rules when stored IDs are stale so sync self-heals cleanly without overwriting user-defined rules.
     *
     * @param string $rule_id
     * @param string $description
     * @param array<string>|null $managed_rule_ids
     * @param array<string>|null $visual_rule_ids
     * @param bool $allow_casual_desc
     * @return bool
     */
    public function is_webcare_rule_entry(
        string $rule_id,
        string $description,
        ?array $managed_rule_ids = null,
        ?array $visual_rule_ids = null,
        bool $allow_casual_desc = true
    ): bool {
        if ($this->is_canonical_master_rule($description)) {
            return true;
        }

        if ($managed_rule_ids === null) {
            $stored = get_option(self::OPTION_MANAGED_RULE_IDS, []);
            $managed_rule_ids = is_array($stored) ? $stored : [];
        }

        // If we have tracked managed rule IDs and rule has an ID, enforce ID-based ownership
        if (!empty($rule_id) && !empty($managed_rule_ids)) {
            return in_array($rule_id, $managed_rule_ids, true);
        }

        // Visual rules authored in WebCare Visual Studio
        if ($this->is_visual_custom_rule_entry($rule_id, $description, $visual_rule_ids)) {
            return true;
        }

        return $allow_casual_desc && $this->is_webcare_rule($description);
    }

    /**
     * Construct up to 4 optimized Master Compound Rules based on StackSnapshot and scoped patches.
     *
     * @param StackSnapshot $snapshot Current WordPress stack snapshot
     * @param array $scoped_patches Priority-sorted virtual patches relevant to active stack
     * @param bool $has_custom_ip_list Whether Account IP List ($webcare_threat_blocklist) is active
     * @param bool $origin_survival_active Whether Origin Survival Mode is currently active
     * @param int $slot_budget Maximum slots WebCare can occupy (capped at 4)
     * @return array
     */
    public function pack_ruleset_expressions(
        StackSnapshot $snapshot,
        mixed $scoped_patches = [],
        bool $has_custom_ip_list = false,
        bool $origin_survival_active = false,
        int $slot_budget = self::MAX_WEBCARE_SLOTS,
        array &$included_patch_ids = [],
        array &$omitted_clause_ids = []
    ): array {
        $included_patch_ids = [];
        $omitted_clause_ids = [];
        if (is_int($scoped_patches)) {
            $slot_budget = $scoped_patches;
            $scoped_patches = [];
        } elseif (!is_array($scoped_patches)) {
            $scoped_patches = [];
        }

        $budget = min(self::MAX_WEBCARE_SLOTS, max(0, $slot_budget));
        if ($budget <= 0) {
            return [];
        }

        // If scoped patches not passed, fetch automatically from VirtualPatchManager
        if (empty($scoped_patches) && class_exists('\\WebCareProScanner\\Firewall\\VirtualPatchManager')) {
            $scoped_patches = \WebCareProScanner\Firewall\VirtualPatchManager::get_active_patches();
        }

        $webcare_rules = [];

        // RULE 1 (BLOCK): Zero-Day Perimeter, Malicious Sinks & Threat List
        $rule1_omitted = [];
        $rule1_expr = $this->compile_rule1_perimeter_expression($has_custom_ip_list, $rule1_omitted);
        $omitted_clause_ids = array_merge($omitted_clause_ids, $rule1_omitted);
        $webcare_rules[] = [
            'action'      => 'block',
            'description' => self::WEBCARE_RULE_PREFIX . ' Rule 1: Zero-Day Perimeter, Malicious Sinks & Threat List',
            'enabled'     => true,
            'expression'  => $rule1_expr,
        ];

        // RULE 2 (BLOCK): StackGuard Inactive Plugin Lockdown & Stack-Scoped CVE Virtual Patches
        if ($budget >= 2) {
            $rule2_omitted = [];
            $rule2_expr = $this->compile_rule2_stackguard_expression($snapshot, $scoped_patches, $included_patch_ids, $rule2_omitted);
            $omitted_clause_ids = array_merge($omitted_clause_ids, $rule2_omitted);
            $webcare_rules[] = [
                'action'      => 'block',
                'description' => self::WEBCARE_RULE_PREFIX . ' Rule 2: StackGuard Inactive Plugin Lockdown & Virtual Patches',
                'enabled'     => true,
                'expression'  => $rule2_expr,
            ];
        }

        // RULE 3 (MANAGED_CHALLENGE): Adaptive Bot, Brute-Force & Under-Attack Velocity Shield
        if ($budget >= 3) {
            $rule3_omitted = [];
            $rule3_expr = $this->compile_rule3_bot_challenge_expression($origin_survival_active, $rule3_omitted);
            $omitted_clause_ids = array_merge($omitted_clause_ids, $rule3_omitted);
            $webcare_rules[] = [
                'action'      => 'managed_challenge',
                'description' => self::WEBCARE_RULE_PREFIX . ' Rule 3: Adaptive Bot, Brute-Force & Under-Attack Velocity Shield',
                'enabled'     => true,
                'expression'  => $rule3_expr,
            ];
        }

        // RULE 4 (BLOCK): Deep SQLi, LFI & Reconnaissance Armor
        if ($budget >= 4) {
            $rule4_omitted = [];
            $rule4_expr = $this->compile_rule4_sqli_lfi_expression(null, $rule4_omitted);
            $omitted_clause_ids = array_merge($omitted_clause_ids, $rule4_omitted);
            $webcare_rules[] = [
                'action'      => 'block',
                'description' => self::WEBCARE_RULE_PREFIX . ' Rule 4: Deep SQLi, LFI & Reconnaissance Armor',
                'enabled'     => true,
                'expression'  => $rule4_expr,
            ];
        }

        return $webcare_rules;
    }

    /**
     * Budget complete structured clauses before serialization without ever splitting
     * a grouped clause or truncating raw bytes.
     *
     * @param array<int, string|array{id: string, expression: string}> $clauses
     * @param int $max_bytes
     * @return array{expression: string, included_ids: array<int, string>, omitted_ids: array<int, string>, valid: bool}
     */
    public function budget_clauses(array $clauses, int $max_bytes = self::MAX_EXPRESSION_BYTES): array {
        $selected_exprs = [];
        $included_ids   = [];
        $omitted_ids    = [];

        foreach ($clauses as $idx => $item) {
            if (is_array($item)) {
                $clause_id = (string) ($item['id'] ?? ('clause_' . $idx));
                $expr      = trim((string) ($item['expression'] ?? ''));
            } else {
                $clause_id = 'clause_' . $idx;
                $expr      = trim((string) $item);
            }

            if ($expr === '' || !$this->validate_wirefilter_expression($expr, $max_bytes)) {
                $omitted_ids[] = $clause_id;
                continue;
            }

            $candidate = empty($selected_exprs)
                ? $expr
                : implode(' or ', array_merge($selected_exprs, [$expr]));

            if (strlen($candidate) > $max_bytes) {
                $omitted_ids[] = $clause_id;
                continue;
            }

            $selected_exprs[] = $expr;
            $included_ids[]   = $clause_id;
        }

        $final_expr = implode(' or ', $selected_exprs);
        $valid = $final_expr !== '' && $this->validate_wirefilter_expression($final_expr, $max_bytes);

        return [
            'expression'   => $final_expr,
            'included_ids' => $included_ids,
            'omitted_ids'  => $omitted_ids,
            'valid'        => $valid,
        ];
    }

    /**
     * Validate Wirefilter expression structural integrity: non-empty, within byte budget,
     * balanced quotes, balanced parentheses/braces, and no dangling trailing operators.
     *
     * @param string $expression
     * @param int $max_bytes
     * @return bool
     */
    public function validate_wirefilter_expression(string $expression, int $max_bytes = self::MAX_EXPRESSION_BYTES): bool {
        $trimmed = trim($expression);
        if ($trimmed === '' || strlen($trimmed) > $max_bytes) {
            return false;
        }

        $len         = strlen($trimmed);
        $in_quote    = false;
        $escaped     = false;
        $paren_depth = 0;
        $brace_depth = 0;

        for ($i = 0; $i < $len; $i++) {
            $ch = $trimmed[$i];
            if ($in_quote) {
                if ($escaped) {
                    $escaped = false;
                } elseif ($ch === '\\') {
                    $escaped = true;
                } elseif ($ch === '"') {
                    $in_quote = false;
                }
                continue;
            }

            if ($ch === '"') {
                $in_quote = true;
            } elseif ($ch === '(') {
                $paren_depth++;
            } elseif ($ch === ')') {
                $paren_depth--;
                if ($paren_depth < 0) {
                    return false;
                }
            } elseif ($ch === '{') {
                $brace_depth++;
            } elseif ($ch === '}') {
                $brace_depth--;
                if ($brace_depth < 0) {
                    return false;
                }
            }
        }

        if ($in_quote || $paren_depth !== 0 || $brace_depth !== 0) {
            return false;
        }

        // Reject dangling binary/unary operators at the start or end of the expression
        if (preg_match('/(?:^|\s)(?:or|and)\s*$/i', $trimmed) === 1) {
            return false;
        }
        if (preg_match('/^\s*(?:or|and)(?:\s|$)/i', $trimmed) === 1) {
            return false;
        }

        return true;
    }

    /**
     * Split a Wirefilter expression strictly on top-level ` or ` boundaries
     * (paren depth === 0, brace depth === 0, outside double-quoted strings).
     *
     * @param string $expression
     * @return array<int, string>
     */
    public function split_top_level_or_clauses(string $expression): array {
        $len         = strlen($expression);
        $clauses     = [];
        $current     = '';
        $in_quote    = false;
        $escaped     = false;
        $paren_depth = 0;
        $brace_depth = 0;

        for ($i = 0; $i < $len; $i++) {
            $ch = $expression[$i];
            if ($in_quote) {
                $current .= $ch;
                if ($escaped) {
                    $escaped = false;
                } elseif ($ch === '\\') {
                    $escaped = true;
                } elseif ($ch === '"') {
                    $in_quote = false;
                }
                continue;
            }

            if ($ch === '"') {
                $in_quote = true;
                $current .= $ch;
                continue;
            }

            if ($ch === '(') {
                $paren_depth++;
                $current .= $ch;
                continue;
            }
            if ($ch === ')') {
                $paren_depth--;
                $current .= $ch;
                continue;
            }
            if ($ch === '{') {
                $brace_depth++;
                $current .= $ch;
                continue;
            }
            if ($ch === '}') {
                $brace_depth--;
                $current .= $ch;
                continue;
            }

            if (
                $paren_depth === 0
                && $brace_depth === 0
                && $i + 4 <= $len
                && strtolower(substr($expression, $i, 4)) === ' or '
            ) {
                $trimmed = trim($current);
                if ($trimmed !== '') {
                    $clauses[] = $trimmed;
                }
                $current = '';
                $i += 3; // loop increments by 1
                continue;
            }

            $current .= $ch;
        }

        $tail = trim($current);
        if ($tail !== '') {
            $clauses[] = $tail;
        }

        return $clauses;
    }

    /**
     * Evaluate expression string length and drop lowest-priority top-level clauses safely
     * without ever cutting nested groups, splitting inside quoted literals, or raw byte-truncating.
     *
     * @param string $expression Raw Wirefilter expression joined by top-level ' or '
     * @param int $max_bytes Byte limit (default: 4000)
     * @return string Valid Wirefilter expression within byte budget, or empty string if no complete clause fits
     */
    public function truncate_to_byte_budget(string $expression, int $max_bytes = self::MAX_EXPRESSION_BYTES): string {
        $trimmed = trim($expression);
        if ($trimmed === '') {
            return '';
        }

        if (strlen($trimmed) <= $max_bytes && $this->validate_wirefilter_expression($trimmed, $max_bytes)) {
            return $trimmed;
        }

        $clauses = $this->split_top_level_or_clauses($trimmed);
        $budgeted = $this->budget_clauses($clauses, $max_bytes);
        return $budgeted['valid'] ? $budgeted['expression'] : '';
    }

    /**
     * Compute a deterministic SHA-256 fingerprint of foreign/user rules (preserving order)
     * to detect concurrent edits between ruleset read and write.
     *
     * @param array<int, array<string, mixed>> $rules
     * @return string
     */
    public function compute_rules_fingerprint(array $rules): string {
        $normalized = [];
        foreach ($rules as $r) {
            if (!is_array($r)) {
                continue;
            }
            $normalized[] = [
                'id'          => (string) ($r['id'] ?? ''),
                'action'      => (string) ($r['action'] ?? ''),
                'expression'  => (string) ($r['expression'] ?? ''),
                'description' => (string) ($r['description'] ?? ''),
                'enabled'     => (bool) ($r['enabled'] ?? true),
            ];
        }
        return hash('sha256', (string) wp_json_encode($normalized));
    }

    /**
     * Executes non-destructive upsert via Cloudflare Ruleset API.
     * Strictly preserves user custom rules and guarantees 1 slot remains free for the owner.
     *
     * @param string $zone_id Cloudflare Zone ID
     * @param StackSnapshot|null $snapshot Optional snapshot; fetched automatically if omitted
     * @param array $scoped_patches Optional scoped virtual patches
     * @param bool $origin_survival_active Origin survival flag
     * @return array
     */
    public function deploy_to_cloudflare(
        string $zone_id,
        ?StackSnapshot $snapshot = null,
        array $scoped_patches = [],
        bool $origin_survival_active = false
    ): array {
        if (empty($zone_id)) {
            return [
                'success' => false,
                'message' => __('Cloudflare Zone ID is missing.', 'webcare-pro-security'),
            ];
        }

        // 1. Fetch existing rules safely to preserve both Custom Firewall Rules and user-defined custom rules (CF-05)
        $fetch = $this->get_zone_rules_safe($zone_id);
        if (empty($fetch['ok'])) {
            return [
                'success' => false,
                'message' => sprintf(
                    /* translators: %s: Cloudflare API error description */
                    __('Aborted Cloudflare ruleset sync: Could not verify existing zone rules from Cloudflare API (%s). Customer rules were left untouched.', 'webcare-pro-security'),
                    $fetch['error'] ?? 'API connection failure'
                ),
            ];
        }

        $existing_rules = $fetch['rules'];
        $managed_ids    = get_option(self::OPTION_MANAGED_RULE_IDS, []);
        $managed_ids    = is_array($managed_ids) ? $managed_ids : [];
        $visual_ids     = get_option(self::OPTION_VISUAL_MANAGED_RULE_IDS, []);
        $visual_ids     = is_array($visual_ids) ? $visual_ids : [];

        // Intersect stored IDs against live Cloudflare rule IDs so stale IDs from
        // earlier syncs, DB restores, or ruleset updates never lock out self-healing.
        $live_ids           = array_values(array_filter(array_map(static fn($r) => (string) ($r['id'] ?? ''), $existing_rules)));
        $active_managed_ids = array_values(array_intersect($managed_ids, $live_ids));
        $active_visual_ids  = array_values(array_intersect($visual_ids, $live_ids));
        $allow_casual_desc  = empty($managed_ids);

        $visual_rules   = [];
        $user_rules     = [];
        $stale_webcare  = [];

        foreach ($existing_rules as $rule) {
            $rule_id = (string) ($rule['id'] ?? '');
            $desc    = (string) ($rule['description'] ?? '');

            if ($this->is_visual_custom_rule_entry($rule_id, $desc, $active_visual_ids)) {
                $visual_rules[] = $rule;
            } elseif ($this->is_webcare_rule_entry($rule_id, $desc, $active_managed_ids, $active_visual_ids, $allow_casual_desc)) {
                $stale_webcare[] = $rule;
            } else {
                $user_rules[] = $rule;
            }
        }

        // 2. Calculate slot budget reserving 1 slot for owner across the phase (Finding 1.1)
        // WebCare claims at most min(4, max(0, 5 - 1 - non_webcare_rules))
        $slot_budget = (int) min(
            self::MAX_WEBCARE_SLOTS,
            max(0, 5 - 1 - count($user_rules) - count($visual_rules))
        );
        if ($slot_budget === 0) {
            // If stale WebCare rules exist in the ruleset, deploy a cleaned ruleset containing
            // only non-WebCare rules to free the owner's reserved slot rather than leaving stale rules behind
            if (!empty($stale_webcare)) {
                $cleaned_rules = array_merge($user_rules, $visual_rules);
                CloudflareService::request(
                    "zones/{$zone_id}/rulesets/phases/http_request_firewall_custom/entrypoint",
                    'PUT',
                    ['rules' => $cleaned_rules]
                );
                delete_option(self::OPTION_MANAGED_RULE_IDS);
                if (empty($visual_rules)) {
                    delete_option(self::OPTION_VISUAL_MANAGED_RULE_IDS);
                }
            }

            return [
                'success'            => false,
                'message'            => __('All available Cloudflare Free Plan custom rules are occupied by Visual or user-defined rules. 1 slot is guaranteed reserved for the site owner.', 'webcare-pro-security'),
                'user_rules'         => count($user_rules),
                'visual_rules'       => count($visual_rules),
                'slot_budget'        => 0,
                'included_patch_ids' => [],
            ];
        }

        // 3. Obtain snapshot if not provided
        if ($snapshot === null) {
            $advisor = new AdaptiveFirewallAdvisor();
            $snapshot = $advisor->get_stack_snapshot();
        }

        // 4. Check if Account Custom IP List is available
        $has_custom_ip_list = false;
        if (class_exists('\\WebCareProScanner\\Firewall\\CAF\\CloudflareIpListSynchronizer')) {
            $sync = new CloudflareIpListSynchronizer();
            $has_custom_ip_list = ($sync->detect_api_scope() === 'account');
        }

        // 5. Build packed WebCare Rules (strictly up to $slot_budget, max 4)
        $included_patch_ids = [];
        $omitted_clause_ids = [];
        $webcare_rules = $this->pack_ruleset_expressions(
            $snapshot,
            $scoped_patches,
            $has_custom_ip_list,
            $origin_survival_active,
            $slot_budget,
            $included_patch_ids,
            $omitted_clause_ids
        );

        // Validate every compiled Wirefilter expression before touching Cloudflare.
        // If validation fails, abort and preserve the last confirmed edge policy untouched.
        foreach ($webcare_rules as $wc_rule) {
            $expr = (string) ($wc_rule['expression'] ?? '');
            if (!$this->validate_wirefilter_expression($expr, self::MAX_EXPRESSION_BYTES)) {
                return [
                    'success'            => false,
                    'validation_failed'  => true,
                    'message'            => __('Aborted Cloudflare ruleset sync: compiled expression failed Wirefilter validation. Existing edge policy was preserved.', 'webcare-pro-security'),
                    'included_patch_ids' => [],
                    'omitted_clauses'    => $omitted_clause_ids,
                ];
            }
        }

        // Preserve existing Cloudflare rule IDs when updating matched WebCare Rule 1..4 slots
        if (!empty($stale_webcare)) {
            $stale_ids_by_slot = [];
            foreach ($stale_webcare as $existing_wc) {
                $ex_id   = (string) ($existing_wc['id'] ?? '');
                $ex_desc = (string) ($existing_wc['description'] ?? '');
                if ($ex_id !== '' && preg_match('/^\[WebCare Pro(?: Security)?\]\s+Rule\s+([1-4]):/i', trim($ex_desc), $sm)) {
                    $stale_ids_by_slot[(int) $sm[1]] = $ex_id;
                }
            }
            foreach ($webcare_rules as &$wc_rule) {
                $wc_desc = (string) ($wc_rule['description'] ?? '');
                if (preg_match('/^\[WebCare Pro(?: Security)?\]\s+Rule\s+([1-4]):/i', trim($wc_desc), $sm)) {
                    $slot_num = (int) $sm[1];
                    if (isset($stale_ids_by_slot[$slot_num])) {
                        $wc_rule['id'] = $stale_ids_by_slot[$slot_num];
                    }
                }
            }
            unset($wc_rule);
        }

        // 5b. Concurrent drift detection: if the ruleset reported a version on initial read,
        // re-verify immediately before PUT so another administrator's concurrent edit is never overwritten.
        $initial_version = (string) ($fetch['version'] ?? '');
        $expected_user_fp = $this->compute_rules_fingerprint($user_rules);
        if ($initial_version !== '') {
            $recheck = $this->get_zone_rules_safe($zone_id);
            if (empty($recheck['ok'])) {
                return [
                    'success'            => false,
                    'drift_detected'     => false,
                    'message'            => __('Aborted Cloudflare ruleset sync: pre-commit ruleset verification failed. Customer rules were left untouched.', 'webcare-pro-security'),
                    'included_patch_ids' => [],
                    'omitted_clauses'    => $omitted_clause_ids,
                ];
            }

            $recheck_version = (string) ($recheck['version'] ?? '');
            $recheck_user_rules = [];
            foreach ($recheck['rules'] as $rr) {
                $rr_id   = (string) ($rr['id'] ?? '');
                $rr_desc = (string) ($rr['description'] ?? '');
                if (
                    !$this->is_visual_custom_rule_entry($rr_id, $rr_desc, $active_visual_ids)
                    && !$this->is_webcare_rule_entry($rr_id, $rr_desc, $active_managed_ids, $active_visual_ids, $allow_casual_desc)
                ) {
                    $recheck_user_rules[] = $rr;
                }
            }
            $recheck_user_fp = $this->compute_rules_fingerprint($recheck_user_rules);

            if (
                ($recheck_version !== '' && $recheck_version !== $initial_version)
                || $recheck_user_fp !== $expected_user_fp
            ) {
                return [
                    'success'            => false,
                    'drift_detected'     => true,
                    'message'            => __('Aborted Cloudflare ruleset sync: concurrent ruleset modification detected. Re-run sync to merge safely without overwriting external changes.', 'webcare-pro-security'),
                    'included_patch_ids' => [],
                    'omitted_clauses'    => $omitted_clause_ids,
                ];
            }
        }

        // 6. Merge rules with strict Cloudflare `skip` semantics and owner precedence (Finding 1.2):
        // True Owner Rule Precedence:
        // 1. Owner custom rules ($user_rules evaluate FIRST so visual skip never skips owner rules)
        // 2. Visual `skip` rules (scoped strictly to `current` ruleset)
        // 3. WebCare managed compound rules (capped at $slot_budget)
        // 4. Visual `block` rules
        $visual_skip_rules  = [];
        $visual_block_rules = [];

        foreach ($visual_rules as $vr) {
            $action = (string) ($vr['action'] ?? '');
            if ($action === 'skip' || $action === 'allow') {
                // Ensure skip action is used instead of allow, and strictly scoped to current ruleset
                $vr['action'] = 'skip';
                $vr['action_parameters'] = [
                    'ruleset' => 'current',
                ];
                $visual_skip_rules[] = $vr;
            } else {
                $visual_block_rules[] = $vr;
            }
        }

        $final_rules = array_merge(
            $user_rules,
            $visual_skip_rules,
            $webcare_rules,
            $visual_block_rules
        );

        $payload = [
            'rules' => $final_rules,
        ];

        $res = CloudflareService::request(
            "zones/{$zone_id}/rulesets/phases/http_request_firewall_custom/entrypoint",
            'PUT',
            $payload
        );

        if (!empty($res['success'])) {
            $reserved_owner_slots = max(0, 5 - count($final_rules));

            // Persist managed rule IDs from Cloudflare response (Finding 1.3)
            $returned_rules = (!empty($res['result']['rules']) && is_array($res['result']['rules']))
                ? $res['result']['rules']
                : [];
            $new_managed_ids = [];
            $new_visual_ids  = [];
            foreach ($returned_rules as $ret_r) {
                $r_desc = (string) ($ret_r['description'] ?? '');
                $r_id   = (string) ($ret_r['id'] ?? '');
                if (!empty($r_id)) {
                    if ($this->is_visual_custom_rule($r_desc)) {
                        $new_visual_ids[] = $r_id;
                    } elseif ($this->is_webcare_rule($r_desc)) {
                        $new_managed_ids[] = $r_id;
                    }
                }
            }
            if (!empty($new_managed_ids)) {
                update_option(self::OPTION_MANAGED_RULE_IDS, $new_managed_ids, false);
            } else {
                delete_option(self::OPTION_MANAGED_RULE_IDS);
            }
            if (!empty($new_visual_ids)) {
                update_option(self::OPTION_VISUAL_MANAGED_RULE_IDS, $new_visual_ids, false);
            } else {
                delete_option(self::OPTION_VISUAL_MANAGED_RULE_IDS);
            }

            $returned_version = (string) ($res['result']['version'] ?? '');
            $readback_verified = true;
            if (!empty($user_rules) && !empty($returned_rules)) {
                $returned_user_rules = [];
                foreach ($returned_rules as $ret_r) {
                    $r_desc = (string) ($ret_r['description'] ?? '');
                    if (!$this->is_visual_custom_rule($r_desc) && !$this->is_webcare_rule($r_desc)) {
                        $returned_user_rules[] = $ret_r;
                    }
                }
                if (count($returned_user_rules) !== count($user_rules)) {
                    $readback_verified = false;
                } else {
                    foreach ($user_rules as $idx => $orig_u) {
                        $ret_u = $returned_user_rules[$idx] ?? [];
                        if (
                            (string) ($orig_u['description'] ?? '') !== (string) ($ret_u['description'] ?? '')
                            || (string) ($orig_u['action'] ?? '') !== (string) ($ret_u['action'] ?? '')
                            || (string) ($orig_u['expression'] ?? '') !== (string) ($ret_u['expression'] ?? '')
                        ) {
                            $readback_verified = false;
                            break;
                        }
                    }
                }
            }

            update_option('webcareproscan_caf_last_cf_slot_sync', [
                'timestamp'             => time(),
                'slot_budget'           => $slot_budget,
                'webcare_rules'         => count($webcare_rules),
                'user_rules'            => count($user_rules),
                'total_rules'           => count($final_rules),
                'reserved_owner_slots'  => $reserved_owner_slots,
                'origin_survival'       => $origin_survival_active,
                'ruleset_version'       => $returned_version,
                'user_rules_fingerprint' => $expected_user_fp,
                'confirmed_state'       => $readback_verified ? 'applied' : 'readback_mismatch',
                'confirmed_at'          => time(),
                'omitted_clauses'       => $omitted_clause_ids,
            ], false);

            // Synchronize deployed edge rules cache for the Cloudflare settings tab
            $deployed_cache = [];
            foreach ($webcare_rules as $idx => $r) {
                $keys = ['compound_perimeter', 'compound_stackguard', 'compound_login_bot', 'compound_sqli_lfi'];
                $k = $keys[$idx] ?? ('rule_' . ($idx + 1));
                $deployed_cache[$k] = [
                    'id'          => $r['description'],
                    'enabled'     => true,
                    'action'      => $r['action'],
                    'description' => $r['description'],
                    'last_synced' => current_time('mysql'),
                ];
            }
            update_option(CloudflareService::DEPLOYED_RULES_OPTION, $deployed_cache, false);

            return [
                'success'     => true,
                'message'     => sprintf(
                    /* translators: %1$d: WebCare Rule count, %2$d: preserved user rule count, %3$d: free owner slots reserved */
                    __('Successfully synchronized %1$d WebCare Master Compound Rules to Cloudflare Edge (%2$d user rule(s) preserved, %3$d slot(s) guaranteed free for site owner).', 'webcare-pro-security'),
                    count($webcare_rules),
                    count($user_rules),
                    $reserved_owner_slots
                ),
                'slot_budget'          => $slot_budget,
                'webcare_rules'        => $webcare_rules,
                'user_rules'           => $user_rules,
                'reserved_owner_slots' => $reserved_owner_slots,
                'included_patch_ids'   => $included_patch_ids,
                'omitted_clauses'      => $omitted_clause_ids,
                'readback_verified'    => $readback_verified,
                'ruleset_version'      => $returned_version,
            ];
        }

        $error_msg = !empty($res['errors'][0]['message']) ? $res['errors'][0]['message'] : __('Cloudflare API ruleset update rejected.', 'webcare-pro-security');
        return [
            'success'            => false,
            'message'            => $error_msg,
            'errors'             => $res['errors'] ?? [],
            'included_patch_ids' => [],
        ];
    }

    /**
     * Compile Rule 1 expression: Zero-Day Perimeter, Malicious Sinks & Threat List.
     *
     * @param bool $has_custom_ip_list Whether Account IP list is available
     * @param array<int, string> $omitted_clauses Populated with any clause IDs omitted due to byte budget
     * @return string
     */
    public function compile_rule1_perimeter_expression(bool $has_custom_ip_list, array &$omitted_clauses = []): string {
        $structured = [];

        if ($has_custom_ip_list) {
            // Wirefilter Account IP List reference: $list_name
            $structured[] = [
                'id'         => 'rule1:account_ip_list',
                'expression' => '(ip.src in $' . CloudflareIpListSynchronizer::LIST_NAME . ')',
            ];
        }

        $structured[] = [
            'id'         => 'rule1:sensitive_files',
            'expression' => '(http.request.uri.path in {"/wp-config.php" "/.env" "/.git/config" "/wp-content/debug.log"})',
        ];
        $structured[] = [
            'id'         => 'rule1:uploads_executables',
            'expression' => '((http.request.uri.path contains "wp-content/uploads" or http.request.uri.path contains "wp-content/upgrade") and http.request.uri.path.extension in {"php" "phtml" "phar" "sh" "bash" "py" "pl" "exe" "cgi"})',
        ];
        // Block exposed config/database artifacts globally, while narrowing compressed archives (.tar/.gz)
        // strictly to backup/sensitive paths so legitimate compressed public downloads are never blocked.
        $structured[] = [
            'id'         => 'rule1:sensitive_extensions',
            'expression' => '(http.request.uri.path.extension in {"sql" "bak" "ini"})',
        ];
        $structured[] = [
            'id'         => 'rule1:backup_archives',
            'expression' => '(http.request.uri.path.extension in {"tar" "gz"} and (starts_with(http.request.uri.path, "/wp-content/backups/") or starts_with(http.request.uri.path, "/wp-content/updraft/") or starts_with(http.request.uri.path, "/wp-content/ai1wm-backups/") or lower(http.request.uri.path) contains ".sql.gz" or lower(http.request.uri.path) contains "wp-config"))',
        ];
        $structured[] = [
            'id'         => 'rule1:unsafe_methods',
            'expression' => '(http.request.method in {"TRACE" "TRACK" "DEBUG"})',
        ];
        // Strict Read-Only Crawl Jail: Search engines and SEO crawlers are strictly forbidden from non-GET/HEAD methods and auth/mutation endpoints.
        // Legitimate webhook dispatchers and API services (e.g. PayPal AS17012, Stripe, WooCommerce webhooks) which Cloudflare flags as cf.client.bot
        // are strictly safeguarded so legitimate POST webhooks are never dropped.
        $crawler_uas = '(lower(http.user_agent) contains "googlebot" or lower(http.user_agent) contains "bingbot" or lower(http.user_agent) contains "applebot" or lower(http.user_agent) contains "duckduckbot" or lower(http.user_agent) contains "yandexbot" or lower(http.user_agent) contains "baiduspider" or lower(http.user_agent) contains "ahrefsbot" or lower(http.user_agent) contains "semrushbot" or lower(http.user_agent) contains "dotbot" or lower(http.user_agent) contains "rogerbot" or lower(http.user_agent) contains "mj12bot" or lower(http.user_agent) contains "screaming frog")';
        $structured[] = [
            'id'         => 'rule1:crawler_mutation_jail',
            'expression' => '(((' . $crawler_uas . ' and not http.request.method in {"GET" "HEAD" "OPTIONS"}) or ((cf.client.bot or ' . $crawler_uas . ') and (http.request.uri.path in {"/wp-login.php" "/wp-register.php" "/wp-signup.php" "/wp-comments-post.php"} or http.request.uri.query contains "action=register" or http.request.uri.query contains "add-to-cart="))) and not (ip.geoip.asnum in {17012} or starts_with(http.request.uri.path, "/wc-api/") or starts_with(http.request.uri.path, "/wp-json/wc-stripe/") or starts_with(http.request.uri.path, "/wp-json/wc/v3/") or starts_with(http.request.uri.path, "/wp-json/wc/store/")))',
        ];

        $budgeted = $this->budget_clauses($structured, self::MAX_EXPRESSION_BYTES);
        $omitted_clauses = $budgeted['omitted_ids'];
        return $budgeted['expression'];
    }

    /**
     * Compile Rule 2 expression: StackGuard Inactive Plugin Lockdown & Stack-Scoped CVE Virtual Patches.
     *
     * @param StackSnapshot $snapshot Current WordPress stack snapshot
     * @param array $scoped_patches Active virtual patches
     * @param array<int, string> $included_patch_ids Populated with included patch IDs
     * @param array<int, string> $omitted_clauses Populated with omitted plugin/patch IDs
     * @return string
     */
    public function compile_rule2_stackguard_expression(
        StackSnapshot $snapshot,
        array $scoped_patches = [],
        array &$included_patch_ids = [],
        array &$omitted_clauses = []
    ): string {
        $structured = [];
        $included_patch_ids = [];
        $omitted_clauses = [];

        // 1. Inactive Plugin Lockdown: Block bot probes targeting dormant/deactivated plugins
        $inactive_plugins = $snapshot->inactive_plugins;
        $inactive_bytes = 0;
        if (!empty($inactive_plugins) && is_array($inactive_plugins)) {
            foreach ($inactive_plugins as $plugin) {
                $slug = is_array($plugin) ? (string) ($plugin['slug'] ?? '') : (string) $plugin;
                $slug = preg_replace('/[^a-zA-Z0-9_-]/', '', $slug);
                if ($slug === '') {
                    continue;
                }

                // Strict Cloudflare Wirefilter syntax: double quotes, forward slashes
                $candidate = sprintf('(starts_with(http.request.uri.path, "/wp-content/plugins/%s/"))', $slug);
                $added_len = ($inactive_bytes === 0 ? 0 : 4) + strlen($candidate);
                if ($inactive_bytes + $added_len > 2400) {
                    // Reserve byte budget for CVE virtual patches
                    $omitted_clauses[] = 'rule2:inactive_plugin:' . $slug;
                    continue;
                }
                $inactive_bytes += $added_len;
                $structured[] = [
                    'id'         => 'rule2:inactive_plugin:' . $slug,
                    'expression' => $candidate,
                ];
            }
        }

        // 2. Stack-Scoped CVE Virtual Patches
        if (empty($scoped_patches) && class_exists('\\WebCareProScanner\\Firewall\\VirtualPatchManager')) {
            $scoped_patches = \WebCareProScanner\Firewall\VirtualPatchManager::get_active_patches();
        }

        $patch_id_map = [];
        if (!empty($scoped_patches)) {
            usort($scoped_patches, static function (array $a, array $b): int {
                return ($b['priority'] ?? 0) <=> ($a['priority'] ?? 0);
            });

            foreach ($scoped_patches as $p_idx => $patch) {
                // Strict Stage & Action Parity: Only STAGE_ACTIVE patches with action === 'block'
                // can ever be compiled into Cloudflare Rule 2 (block) expression
                $patch_stage = (string) ($patch['stage'] ?? \WebCareProScanner\Firewall\DeclarativePatchVerifier::STAGE_ACTIVE);
                $patch_action = strtolower((string) ($patch['action'] ?? 'block'));
                if ($patch_stage !== \WebCareProScanner\Firewall\DeclarativePatchVerifier::STAGE_ACTIVE || $patch_action !== 'block') {
                    continue;
                }

                $expr = self::sanitize_cf_patch_expression(trim((string) ($patch['cf_expression'] ?? '')));
                if ($expr === '') {
                    continue;
                }

                $raw_patch_id = !empty($patch['patch_id']) ? (string) $patch['patch_id'] : ('patch_' . $p_idx);
                $clause_key = 'rule2:patch:' . $raw_patch_id;
                $patch_id_map[$clause_key] = !empty($patch['patch_id']) ? (string) $patch['patch_id'] : '';
                $structured[] = [
                    'id'         => $clause_key,
                    'expression' => '(' . $expr . ')',
                ];
            }
        }

        if (empty($structured)) {
            // Default baseline protection if no inactive plugins and no active patches
            $structured[] = [
                'id'         => 'rule2:baseline_traversal',
                'expression' => '((http.request.uri contains "../" or http.request.uri contains "..%2f") and http.request.uri.path contains "wp-content/plugins")',
            ];
        }

        $budgeted = $this->budget_clauses($structured, self::MAX_EXPRESSION_BYTES);
        foreach ($budgeted['included_ids'] as $inc_id) {
            if (!empty($patch_id_map[$inc_id])) {
                $included_patch_ids[] = $patch_id_map[$inc_id];
            }
        }
        $omitted_clauses = array_values(array_unique(array_merge($omitted_clauses, $budgeted['omitted_ids'])));

        return $budgeted['expression'];
    }

    /**
     * Normalize legacy or stored patch Wirefilter expressions so Free-Plan Cloudflare rules
     * never fail parsing due to unsupported `http.request.body*` field identifiers.
     */
    public static function sanitize_cf_patch_expression(string $expr): string {
        if ($expr === '') {
            return '';
        }
        return (string) preg_replace('/\bhttp\.request\.body(?:\.[a-z0-9_]+)?\b/i', 'http.request.uri.query', $expr);
    }

    /**
     * Compile Rule 3 expression: Adaptive Bot, Brute-Force & Under-Attack Velocity Shield.
     *
     * Excludes retired `cf.threat_score`, preserves legitimate HTTP/1.1 logins,
     * and keeps browser challenges off verified machine API / webhook workflows.
     *
     * @param bool $origin_survival_active Whether Origin Survival Mode is currently active
     * @param array<int, string> $omitted_clauses Populated with omitted clause IDs
     * @return string
     */
    public function compile_rule3_bot_challenge_expression(bool $origin_survival_active, array &$omitted_clauses = []): string {
        $has_woo = class_exists('\\WebCareProScanner\\Firewall\\CAF\\AdaptiveFirewallAdvisor')
            ? AdaptiveFirewallAdvisor::has_ecosystem('woocommerce')
            : class_exists('WooCommerce');

        $login_paths = $has_woo
            ? '{"/wp-login.php" "/wp-register.php" "/my-account" "/my-account/"}'
            : '{"/wp-login.php" "/wp-register.php"}';

        $machine_exemption = 'not (starts_with(http.request.uri.path, "/wp-json/") or starts_with(http.request.uri.path, "/wc-api/") or http.request.uri.path eq "/wp-cron.php")';

        $structured = [
            [
                'id'         => 'rule3:login_bot_guard',
                'expression' => '((http.request.uri.path in ' . $login_paths . ') and (cf.client.bot or http.request.version eq "HTTP/1.0" or (http.request.method eq "POST" and http.user_agent eq "")))',
            ],
            [
                'id'         => 'rule3:comment_bot_guard',
                'expression' => '((http.request.uri.path eq "/wp-comments-post.php") and http.request.method eq "POST" and (http.referer eq "" or http.request.version eq "HTTP/1.0" or cf.client.bot))',
            ],
            [
                'id'         => 'rule3:exploit_scanner_uas',
                'expression' => '((lower(http.user_agent) contains "sqlmap" or lower(http.user_agent) contains "wpscan" or lower(http.user_agent) contains "nuclei" or lower(http.user_agent) contains "nikto" or lower(http.user_agent) contains "masscan") and ' . $machine_exemption . ')',
            ],
        ];

        // Origin Survival Mode dynamic escalation (Carding swarm / brute-force surge / CPU stress)
        if ($origin_survival_active) {
            $structured[] = [
                'id'         => 'rule3:survival_login',
                'expression' => '(http.request.uri.path in ' . $login_paths . ')',
            ];
            $structured[] = [
                'id'         => 'rule3:survival_search',
                'expression' => '(http.request.uri.query contains "s=" and not cf.client.bot and ' . $machine_exemption . ')',
            ];
            if ($has_woo) {
                $structured[] = [
                    'id'         => 'rule3:survival_checkout_bot',
                    'expression' => '((http.request.uri.path contains "/checkout" or http.request.uri.path contains "/cart") and (cf.client.bot or (http.request.method eq "POST" and http.user_agent eq "")) and ' . $machine_exemption . ')',
                ];
            }
        }

        $budgeted = $this->budget_clauses($structured, self::MAX_EXPRESSION_BYTES);
        $omitted_clauses = $budgeted['omitted_ids'];
        return $budgeted['expression'];
    }

    /**
     * Compile Rule 4 expression: Deep SQLi, LFI & Reconnaissance Armor.
     *
     * @param bool|null $has_woo_override Optional WooCommerce presence override
     * @param array<int, string> $omitted_clauses Populated with omitted clause IDs
     * @return string
     */
    public function compile_rule4_sqli_lfi_expression(?bool $has_woo_override = null, array &$omitted_clauses = []): string {
        $has_woo = $has_woo_override ?? (
            class_exists('\\WebCareProScanner\\Firewall\\CAF\\AdaptiveFirewallAdvisor')
                ? AdaptiveFirewallAdvisor::has_ecosystem('woocommerce')
                : class_exists('WooCommerce')
        );

        // Balanced, bypass-resistant SQLi / LFI / Path Traversal / Enumeration Wirefilter expression
        // (No spoofable cookie bypasses and no substring path exemptions on /paypal or /wc-api)
        $sqli_clauses = [
            '(lower(http.request.uri.query) contains "union" and lower(http.request.uri.query) contains "select")',
            'lower(http.request.uri.query) contains "information_schema"',
            'lower(http.request.uri.query) contains "sleep("',
            'lower(http.request.uri.query) contains "benchmark("',
            'lower(http.request.uri.query) contains "waitfor delay"',
            '(lower(http.request.uri.query) contains "concat(" and lower(http.request.uri.query) contains "0x")',
            'lower(http.request.uri.query) contains "extractvalue("',
            'lower(http.request.uri.query) contains "updatexml("',
            'lower(http.request.uri.query) contains " and 1=0"',
            'lower(http.request.uri.query) contains " and 1=1"',
            'lower(http.request.uri.query) contains " or 1=1"',
            'lower(http.request.uri.query) contains "\' or 1=1"',
            'lower(http.request.uri.query) contains "group_concat"',
            'lower(http.request.uri.query) contains "into outfile"',
            'lower(http.request.uri.query) contains "into dumpfile"',
        ];

        $lfi_clauses = [
            'http.request.uri contains "../"',
            'http.request.uri contains "..%2f"',
            'http.request.uri.query contains "' . 'etc/' . 'passwd"',
            'http.request.uri.query contains "' . 'base64_' . 'decode"',
            'http.request.uri.query contains "' . 'ev' . 'al("',
            'http.request.uri contains "%00"',
        ];

        $enum_clauses = [
            'lower(http.request.uri.query) contains "author="',
            '(lower(http.request.uri.path) contains "wp-json/wp/v2/users" and not lower(http.request.uri.path) contains "users/me")',
            '(lower(http.request.uri.query) contains "wp/v2/users" and not lower(http.request.uri.query) contains "users/me")',
        ];

        $structured = [
            ['id' => 'rule4:sqli', 'expression' => '(' . implode(' or ', $sqli_clauses) . ')'],
            ['id' => 'rule4:lfi', 'expression' => '(' . implode(' or ', $lfi_clauses) . ')'],
            ['id' => 'rule4:enum', 'expression' => '(' . implode(' or ', $enum_clauses) . ')'],
        ];

        $wrapper_overhead = $has_woo ? strlen('(not starts_with(http.request.uri.path, "/wp-json/wc/store/")) and ()') : 0;
        $budgeted = $this->budget_clauses($structured, self::MAX_EXPRESSION_BYTES - $wrapper_overhead);
        $omitted_clauses = $budgeted['omitted_ids'];
        $combined = $budgeted['expression'];

        // Strict storefront WooCommerce exemption only (never exempt arbitrary /wc-api, /paypal URLs, or entire ASNs from SQLi/LFI protection)
        if ($has_woo && $combined !== '') {
            return '(not starts_with(http.request.uri.path, "/wp-json/wc/store/")) and (' . $combined . ')';
        }

        return $combined;
    }
}
