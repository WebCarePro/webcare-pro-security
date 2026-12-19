<?php
declare(strict_types=1);

namespace WebCareProScanner\Scanner;

use WebCareProScanner\Findings\Finding;
use WebCareProScanner\Integrity\VendorSkeletonFilter;
use WebCareProScanner\Vault\VaultLocator;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * QuorumScorer
 *
 * Function-scoped 36-feature Monotonic 32-Tree Depth-4 GBDT (`intelligence/quorum-model.php`)
 * with verified Ed25519 loading and backward-compatible 18-axis linear fallback (`quorum-weights.php`).
 * Evaluates each execution scope (`Scope #0` top-level vs `Scope #1..K` callables) independently
 * and takes `max_k P(malicious | scope_k)` so admin guards in one method never mask an injected
 * top-level backdoor.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class QuorumScorer {

    /**
     * Legacy 18-axis linear feature names (preserved for linear fallback compatibility).
     *
     * @var list<string>
     */
    public const array FEATURE_NAMES = [
        'superglobal_source',
        'direct_code_exec_sink',
        'dynamic_var_fn_invoke',
        'callback_exec_sink',
        'non_php_include_dropper',
        'encoding_chain_depth',
        'bitwise_xor_not_invoke',
        'shannon_entropy_high',
        'long_unbroken_literal',
        'high_risk_path_zone',
        'js_skimmer_or_clickfix',
        'stealth_sabotage_hook',
        'corroborated_multi_axis',
        'db_option_source_only',
        'file_write_sink_only',
        'wp_capability_guard',
        'wp_nonce_or_sanitizer',
        'vendor_or_builder_context',
    ];

    public const string FEATURE_CONTRACT_VERSION = 'wcp_gbdt_v1.1';

    /**
     * Canonical 36-feature vector for Monotonic 32-Tree Depth-4 GBDT (`wcp_gbdt_v1`).
     * Indices 0..25 (+1 threat), 26..31 (-1 scope-verified dampeners), 32..35 (0 context).
     *
     * @var list<string>
     */
    public const array GBDT_FEATURE_NAMES = [
        'superglobal_source',             // 0  (+1)
        'direct_code_exec_sink',          // 1  (+1)
        'tainted_source_to_exec_flow',    // 2  (+1)
        'dynamic_var_fn_invoke',          // 3  (+1)
        'callback_exec_sink',             // 4  (+1)
        'reflection_or_create_fn',        // 5  (+1)
        'non_php_include_dropper',        // 6  (+1)
        'encoding_chain_depth',           // 7  (+1)
        'bitwise_xor_not_invoke',         // 8  (+1)
        'chr_ord_concat_density',         // 9  (+1)
        'shannon_entropy_max_window',     // 10 (+1)
        'long_unbroken_literal_kb',       // 11 (+1)
        'top_level_scope_exec',           // 12 (+1)
        'high_risk_path_zone',            // 13 (+1)
        'public_nopriv_entry_hook',       // 14 (+1)
        'rogue_admin_or_auth_bypass',     // 15 (+1)
        'stealth_sabotage_hook',          // 16 (+1)
        'arbitrary_file_write_tainted',   // 17 (+1)
        'tainted_raw_sql_sink',           // 18 (+1)
        'wp72_dangerous_html_tainted',    // 19 (+1)
        'wp72_abilities_secret_or_exec',  // 20 (+1)
        'js_skimmer_or_clickfix',         // 21 (+1)
        'suspicious_c2_egress_endpoint',  // 22 (+1)
        'chmod_immutable_or_self_heal',   // 23 (+1)
        'polyglot_binary_magic_header',   // 24 (+1)
        'corroborated_axis_count',        // 25 (+1)
        'same_scope_capability_guard',    // 26 (-1)
        'same_scope_nonce_guard',         // 27 (-1)
        'same_scope_strict_sanitizer',    // 28 (-1)
        'verified_ast_vendor_skeleton',   // 29 (-1)
        'db_option_source_only',          // 30 (-1)
        'static_template_write_only',     // 31 (-1)
        'token_count_log2',               // 32 (0)
        'comment_and_docblock_ratio',     // 33 (0)
        'oop_class_method_ratio',         // 34 (0)
        'file_location_tier',             // 35 (0)
    ];

    /**
     * Exact monotonicity contract for the 36-feature vector (`+1` non-decreasing, `-1` non-increasing, `0` unconstrained).
     *
     * @var list<int>
     */
    public const array GBDT_MONOTONE_CONSTRAINTS = [
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        -1, -1, -1, -1, -1, -1,
        0, 0, 0, 0,
    ];

    public static ?string $customWeightsPath    = null;
    public static ?string $customGbdtModelPath  = null;
    public static ?string $customPublicKeyHex   = null;

    /** @var array<string, mixed>|null */
    private static ?array $cachedModel     = null;
    /** @var array<string, mixed>|null */
    private static ?array $cachedGbdtModel = null;
    private static bool $gbdtModelLoaded   = false;

    public static function resetCache(): void {
        self::$cachedModel     = null;
        self::$cachedGbdtModel = null;
        self::$gbdtModelLoaded = false;
    }

    /**
     * Resolve path to OPcache-resident `quorum-weights.php`.
     */
    public static function resolveWeightsPath(): string {
        if (self::$customWeightsPath !== null && self::$customWeightsPath !== '') {
            return str_replace('\\', '/', self::$customWeightsPath);
        }

        if (class_exists(VaultLocator::class)) {
            $vaultWeights = rtrim(VaultLocator::getIntelligenceDir(), '/\\') . '/quorum-weights.php';
            if (is_file($vaultWeights) && is_readable($vaultWeights)) {
                return $vaultWeights;
            }
        }

        if (defined('WEBCAREPROSCAN_PATH')) {
            $bundled = rtrim(str_replace('\\', '/', (string) WEBCAREPROSCAN_PATH), '/') . '/intelligence/quorum-weights.php';
            if (is_file($bundled) && is_readable($bundled)) {
                return $bundled;
            }
        }

        return '';
    }

    /**
     * Resolve path to OPcache-resident 32-tree Monotonic GBDT (`quorum-model.php`).
     */
    public static function resolveGbdtModelPath(): string {
        if (self::$customGbdtModelPath !== null && self::$customGbdtModelPath !== '') {
            return str_replace('\\', '/', self::$customGbdtModelPath);
        }

        if (class_exists(VaultLocator::class)) {
            $vaultModel = rtrim(VaultLocator::getIntelligenceDir(), '/\\') . '/quorum-model.php';
            if (is_file($vaultModel) && is_readable($vaultModel)) {
                return $vaultModel;
            }
        }

        if (defined('WEBCAREPROSCAN_PATH')) {
            $bundled = rtrim(str_replace('\\', '/', (string) WEBCAREPROSCAN_PATH), '/') . '/intelligence/quorum-model.php';
            if (is_file($bundled) && is_readable($bundled)) {
                return $bundled;
            }
        }

        return '';
    }

    /** @param array<mixed> $model */
    private static function hasCompatibleContract(array $model): bool {
        // The wire format describes the trees. The signed contract describes their inputs.
        return ($model['format'] ?? null) === 'wcp_gbdt_v1'
            && ($model['feature_contract_version'] ?? null) === self::FEATURE_CONTRACT_VERSION;
    }

    /**
     * Load Ed25519-verified 32-tree Monotonic GBDT model (`wcp_gbdt_v1`), or null if absent/invalid.
     *
     * @return array<string, mixed>|null
     */
    public static function loadGbdtModel(): ?array {
        if (self::$gbdtModelLoaded) {
            return self::$cachedGbdtModel;
        }
        self::$gbdtModelLoaded = true;

        $path = self::resolveGbdtModelPath();
        if ($path === '' || !is_file($path) || !is_readable($path)) {
            return self::$cachedGbdtModel = null;
        }

        $isUnsignedTestOverride = defined('WEBCAREPROSCAN_TESTING')
            && WEBCAREPROSCAN_TESTING
            && self::$customGbdtModelPath !== null
            && self::$customGbdtModelPath !== ''
            && str_replace('\\', '/', self::$customGbdtModelPath) === $path
            && (self::$customPublicKeyHex === null || self::$customPublicKeyHex === '')
            && !is_file($path . '.sig');

        $pubKey = self::$customPublicKeyHex ?: CleanHashFilter::getPinnedPublicKeyHex();
        $loaded = SignedModelData::read($path, $pubKey, $isUnsignedTestOverride);
        if (
            !is_array($loaded)
            || !self::hasCompatibleContract($loaded)
            || empty($loaded['trees'])
            || !is_array($loaded['trees'])
            || !array_is_list($loaded['trees'])
            || count($loaded['trees']) > 64
        ) {
            return self::$cachedGbdtModel = null;
        }
        foreach ($loaded['trees'] as $tree) {
            if (!is_array($tree) || !self::isValidPackedTree($tree)) {
                return self::$cachedGbdtModel = null;
            }
        }

        $loaded['verified_signature'] = !$isUnsignedTestOverride;
        return self::$cachedGbdtModel = $loaded;
    }

    private static function isValidPackedTree(array $tree): bool {
        foreach (['feat', 'thresh', 'left', 'right', 'leaf_values'] as $field) {
            if (!is_array($tree[$field] ?? null) || !array_is_list($tree[$field])) {
                return false;
            }
        }
        $nodes = count($tree['feat']);
        $leaves = count($tree['leaf_values']);
        if ($nodes > 63 || $leaves !== $nodes + 1
            || count($tree['thresh']) !== $nodes || count($tree['left']) !== $nodes || count($tree['right']) !== $nodes) {
            return false;
        }
        $depth = [0 => 1];
        foreach ($tree['feat'] as $index => $feature) {
            if (!is_int($feature) || $feature < 0 || $feature >= count(self::GBDT_FEATURE_NAMES)
                || !is_numeric($tree['thresh'][$index]) || ($depth[$index] ?? 16) >= 16) {
                return false;
            }
            foreach ([$tree['left'][$index], $tree['right'][$index]] as $child) {
                if (!is_int($child) || $child < -$leaves || ($child >= 0 && ($child <= $index || $child >= $nodes))) {
                    return false;
                }
                if ($child >= 0) {
                    $depth[$child] = max($depth[$child] ?? 0, $depth[$index] + 1);
                }
            }
        }
        foreach ($tree['leaf_values'] as $value) {
            if (!is_numeric($value)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Return calibrated linear weights & thresholds (verified via Ed25519 when bundled, or safe built-in defaults).
     *
     * @return array{
     *   version: string,
     *   bias: float,
     *   weights: array<string, float>,
     *   critical_threshold: float,
     *   high_threshold: float,
     *   medium_threshold: float,
     *   verified_signature: bool
     * }
     */
    public static function loadModel(): array {
        if (self::$cachedModel !== null) {
            return self::$cachedModel;
        }

        $defaults = self::defaultModel();
        $path     = self::resolveWeightsPath();
        if ($path === '' || !is_file($path) || !is_readable($path)) {
            self::$cachedModel = $defaults;
            return self::$cachedModel;
        }

        $pubKey   = (self::$customPublicKeyHex !== null && self::$customPublicKeyHex !== '')
            ? self::$customPublicKeyHex
            : CleanHashFilter::getPinnedPublicKeyHex();
        $loaded = SignedModelData::read($path, $pubKey);
        if (!is_array($loaded) || empty($loaded['weights']) || !is_array($loaded['weights'])) {
            self::$cachedModel = $defaults;
            return self::$cachedModel;
        }

        $weights = $defaults['weights'];
        foreach (self::FEATURE_NAMES as $idx => $name) {
            if (isset($loaded['weights'][$name]) && is_numeric($loaded['weights'][$name])) {
                $val = (float) $loaded['weights'][$name];
                $weights[$name] = ($idx < 13) ? max(0.0, $val) : min(0.0, $val);
            }
        }

        self::$cachedModel = [
            'version'            => (string) ($loaded['version'] ?? '0.0.1'),
            'bias'               => isset($loaded['bias']) && is_numeric($loaded['bias']) ? (float) $loaded['bias'] : $defaults['bias'],
            'weights'            => $weights,
            'critical_threshold' => isset($loaded['critical_threshold']) && is_numeric($loaded['critical_threshold'])
                ? max(0.50, min(0.995, (float) $loaded['critical_threshold']))
                : $defaults['critical_threshold'],
            'high_threshold'     => isset($loaded['high_threshold']) && is_numeric($loaded['high_threshold'])
                ? max(0.35, min(0.95, (float) $loaded['high_threshold']))
                : $defaults['high_threshold'],
            'medium_threshold'   => isset($loaded['medium_threshold']) && is_numeric($loaded['medium_threshold'])
                ? max(0.20, min(0.85, (float) $loaded['medium_threshold']))
                : $defaults['medium_threshold'],
            'verified_signature' => true,
        ];

        return self::$cachedModel;
    }

    /**
     * Extract scope-isolated 36-feature vectors for each execution scope represented in `$findings`
     * (or a single context vector when `$findings` is empty).
     *
     * @param array<mixed>              $findings
     * @param string                 $filePath
     * @param ParsedFileContext|null $ctx
     * @return list<array{scope_id: int, is_top_level: bool, vector: list<float>}>
     */
    public static function extractScopeFeatureVectors36(
        array $findings,
        string $filePath,
        ?ParsedFileContext $ctx = null
    ): array {
        if (empty($findings)) {
            $vec = self::extractSingleScopeVector36([], $filePath, $ctx, 1);
            return [[
                'scope_id'     => 0,
                'is_top_level' => true,
                'vector'       => $vec,
            ]];
        }

        $grouped = [];
        foreach ($findings as $item) {
            if (!$item instanceof Finding) {
                continue;
            }
            $line    = ($item->line_number !== null && $item->line_number > 0) ? (int) $item->line_number : 1;
            $scopeId = 0;
            $isTop   = true;
            if ($ctx !== null) {
                $sc      = $ctx->scopeAtLine($line);
                $scopeId = $sc['scope_id'];
                $isTop   = $sc['is_top_level'];
            }
            if (!isset($grouped[$scopeId])) {
                $grouped[$scopeId] = [
                    'scope_id'     => $scopeId,
                    'is_top_level' => $isTop,
                    'min_line'     => $line,
                    'findings'     => [],
                ];
            } else {
                $grouped[$scopeId]['min_line'] = min($grouped[$scopeId]['min_line'], $line);
            }
            $grouped[$scopeId]['findings'][] = $item;
        }

        $out = [];
        foreach ($grouped as $bucket) {
            $out[] = [
                'scope_id'     => $bucket['scope_id'],
                'is_top_level' => $bucket['is_top_level'],
                'vector'       => self::extractSingleScopeVector36(
                    $bucket['findings'],
                    $filePath,
                    $ctx,
                    $bucket['min_line']
                ),
            ];
        }

        return $out;
    }

    /**
     * Deterministically extract the canonical 36-feature vector directly from bounded PHP/text source
     * matching Lab `extract_php_36_features()` (`wcp_gbdt_v1.1`), with location features (`13`, `35`)
     * strictly isolated from content features (`0..12`, `14..34`).
     *
     * @param ParsedFileContext $ctx
     * @param string            $filePath
     * @param int               $targetLine
     * @param bool              $wholeFileGuardSummary
     * @param bool              $includeVendorSkeletonLookup
     * @return list<float>
     */
    public static function extractCanonicalSourceVector36(
        ParsedFileContext $ctx,
        string $filePath,
        int $targetLine = 1,
        bool $wholeFileGuardSummary = true,
        bool $includeVendorSkeletonLookup = false
    ): array {
        $v        = array_fill(0, 36, 0.0);
        $normPath = strtolower(str_replace('\\', '/', $filePath));
        $isHighRisk = self::matchesAny($normPath, ParsedFileContext::HIGH_RISK_MARKERS);
        $isVendor   = !$isHighRisk && self::matchesAny($normPath, ParsedFileContext::VENDOR_BUILDER_MARKERS);

        $v[13] = $isHighRisk ? 1.0 : 0.0;
        if ($isHighRisk || str_contains($normPath, '/tmp/')) {
            $v[35] = 3.0;
        } elseif ($isVendor || str_contains($normPath, '/wp-includes/') || str_contains($normPath, '/wp-admin/')) {
            $v[35] = 0.0;
        } elseif (str_contains($normPath, '/wp-content/plugins/') || str_contains($normPath, '/wp-content/themes/')) {
            $v[35] = 1.0;
        } else {
            $v[35] = 2.0;
        }

        $raw      = $ctx->rawContent;
        $rawNorm  = str_contains($raw, "\r") ? str_replace(["\r\n", "\r"], "\n", $raw) : $raw;
        $rawSlice = substr($rawNorm, 0, 131072);
        $codeSlice = $rawSlice;

        $v[0] = preg_match('/\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|php:\/\/input/', $codeSlice) === 1 ? 1.0 : 0.0;
        $v[1] = preg_match('/(?<!->)(?<!::)(?<!\$)\b(?:eval|assert|exec|shell_exec|system|passthru|proc_open|popen|pcntl_exec)\s*\(/', $codeSlice) === 1 ? 1.0 : 0.0;
        $v[3] = preg_match('/(?<!->)(?<!::)\$[a-zA-Z_][a-zA-Z0-9_]*(?:\[[^\]]+\])?\s*\(/', $codeSlice) === 1 ? 1.0 : 0.0;
        $v[4] = preg_match('/\b(?:call_user_func|call_user_func_array|array_map|array_filter|array_walk|usort|preg_replace_callback)\s*\(/', $codeSlice) === 1 ? 1.0 : 0.0;
        $v[5] = preg_match('/\b(?:create_function|ReflectionFunction|ReflectionMethod)\b/', $codeSlice) === 1 ? 1.0 : 0.0;
        $v[6] = preg_match('/\b(?:include|include_once|require|require_once)\s*(?:\(\s*)?[^\n;]*(?:\.(?:jpg|jpeg|png|gif|ico|txt|css|log)|\$_(?:GET|POST|REQUEST))/i', $codeSlice) === 1 ? 1.0 : 0.0;

        $decodeCount = (int) preg_match_all('/\b(?:base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin|convert_uudecode)\s*\(/', $codeSlice);
        $v[7]        = (float) min(5, $decodeCount);
        $v[8]        = preg_match('/(?:\^|~)\s*\$[a-zA-Z_]|\bchr\s*\(/', $codeSlice) === 1 ? 1.0 : 0.0;

        $chrOrdCount = (int) preg_match_all('/\b(?:chr|ord)\s*\(/', $codeSlice);
        $v[9]        = round(min(5.0, $chrOrdCount / max(strlen($codeSlice) / 250.0, 1.0)), 4);

        // Feature 10: Peak 256-byte sliding-window Shannon entropy (step 128 across first 4096 bytes)
        $sample = substr($rawSlice, 0, 4096);
        $sLen   = strlen($sample);
        $bestEnt = 0.0;
        for ($start = 0; $start < $sLen; $start += 128) {
            $seg = substr($sample, $start, 256);
            if (strlen($seg) < 32) {
                continue;
            }
            $ent = ParsedFileContext::shannonEntropy($seg);
            if ($ent > $bestEnt) {
                $bestEnt = $ent;
            }
        }
        $v[10] = round($bestEnt, 4);

        // Feature 11: longest base64/unbroken literal in KB
        if (preg_match_all('/[\'"][A-Za-z0-9+\/=]{256,}[\'"]/', $codeSlice, $lm)) {
            $longest = 0;
            foreach ($lm[0] as $lit) {
                $len = strlen($lit);
                if ($len > $longest) {
                    $longest = $len;
                }
            }
            $v[11] = round($longest / 1024.0, 4);
        }

        $hasOop = preg_match('/\b(?:class|interface|trait|enum|public\s+function|private\s+function|protected\s+function)\b/', $codeSlice) === 1;
        if (($v[1] > 0.0 || $v[3] > 0.0) && !$hasOop && !str_contains($codeSlice, 'function ')) {
            $v[12] = 1.0;
        }

        $v[14] = preg_match('/wp_ajax_nopriv_[a-z0-9_-]+/', $codeSlice) === 1 ? 1.0 : 0.0;
        $v[15] = preg_match('/\b(?:wp_create_user|wp_insert_user|wp_set_auth_cookie|add_role)\b[\s\S]{0,400}administrator|\bwp_ajax_nopriv_[a-z0-9_-]+[\s\S]{0,200}wp_set_auth_cookie\b/is', $codeSlice) === 1 ? 1.0 : 0.0;
        $stealthPattern = '/\b(?:pre_user_query|all_plugins|site_transient_' . 'update_plugins)\b/';
        $v[16] = preg_match($stealthPattern, $codeSlice) === 1 ? 1.0 : 0.0;

        $hasFw = preg_match('/\b(?:file_put_contents|fwrite|move_uploaded_file|fopen)\s*\(/', $codeSlice) === 1;
        $v[17] = ($hasFw && $v[0] > 0.0) ? 1.0 : 0.0;
        $v[18] = preg_match('/\$wpdb->(?:query|get_results)\s*\([^)]{0,240}\$_(?:GET|POST|REQUEST)/', $codeSlice) === 1 ? 1.0 : 0.0;
        $v[2]  = (($v[1] > 0.0 || $v[3] > 0.0) && ($v[0] > 0.0 || $v[7] >= 1.0)) ? 1.0 : 0.0;

        $hasHtmlSink = str_contains($codeSlice, 'WP_HTML_Tag_Processor')
            || stripos($codeSlice, 'wp_interactivity_as_dangerous_html') !== false
            || stripos($codeSlice, 'asDangerousHTML') !== false;
        $v[19] = ($hasHtmlSink && $v[0] > 0.0) ? 1.0 : 0.0;

        $hasAbilityExec = (str_contains($codeSlice, 'wp_register_ability') && ($v[1] > 0.0 || $v[0] > 0.0))
            || (preg_match('/show_in_abilities[\'"]\s*=>\s*true/i', $codeSlice) === 1 && preg_match('/(?:secret|api_key|token|password|private_key)/i', $codeSlice) === 1);
        $v[20] = $hasAbilityExec ? 1.0 : 0.0;

        $v[21] = preg_match('/(?:cardnumber|card-num|cvv|payment_form|document\.write\s*\(\s*atob|fromCharCode|document\.cookie)/i', $codeSlice) === 1 ? 1.0 : 0.0;
        $v[22] = preg_match('/https?:\/\/(?:\d{1,3}\.){3}\d{1,3}[:\/]|pastebin\.com|transfer\.sh|ngrok/i', $codeSlice) === 1 ? 1.0 : 0.0;
        $v[23] = preg_match('/\bchmod\s*\([^,]+,\s*0?444\b|@?unlink\s*\(\s*__FILE__\s*\)/', $codeSlice) === 1 ? 1.0 : 0.0;

        $head8       = substr($raw, 0, 8);
        $hasBinMagic = str_starts_with($head8, 'GIF89a')
            || str_starts_with($head8, 'GIF87a')
            || str_starts_with($head8, "\x89PNG")
            || str_starts_with($head8, "\xFF\xD8\xFF")
            || str_starts_with($head8, "\x00\x00\x01\x00");
        $v[24] = ($hasBinMagic && (str_contains($raw, '<?php') || str_contains($raw, '<?='))) ? 1.0 : 0.0;

        $v[25] = (float) (
            ($v[0] > 0.0 ? 1 : 0)
            + (($v[1] > 0.0 || $v[3] > 0.0) ? 1 : 0)
            + (($v[7] > 0.0 || $v[8] > 0.0) ? 1 : 0)
            + (($v[17] > 0.0 || $v[18] > 0.0 || $v[22] > 0.0 || $v[15] > 0.0) ? 1 : 0)
        );

        // Dampeners 26..29 are strictly location-neutral and computed from comment-stripped code to prevent comment stuffing.
        $dampenerCode = $codeSlice;
        if (str_contains($codeSlice, '<?') && class_exists(\PhpToken::class)) {
            $stripped = '';
            foreach (\PhpToken::tokenize($codeSlice) as $tk) {
                if (!$tk->is([T_COMMENT, T_DOC_COMMENT])) {
                    $stripped .= $tk->text;
                }
            }
            $dampenerCode = $stripped;
        }
        if ($wholeFileGuardSummary && empty($ctx->topLevelScope['has_top_level_exec_token'])) {
            $v[26] = preg_match('/\b(?:current_user_can|user_can|is_super_admin)\s*\(/', $dampenerCode) === 1 ? 1.0 : 0.0;
            $v[27] = preg_match('/\b(?:wp_verify_nonce|check_ajax_referer|check_admin_referer)\s*\(/', $dampenerCode) === 1 ? 1.0 : 0.0;
            $v[28] = preg_match('/\b(?:sanitize_text_field|sanitize_key|absint|intval|wp_kses|esc_html|esc_attr)\s*\(/', $dampenerCode) === 1 ? 1.0 : 0.0;
        } else {
            $scopeInfo = $ctx->scopeAtLine($targetLine);
            $v[26]     = $scopeInfo['has_capability_guard'] ? 1.0 : 0.0;
            $v[27]     = $scopeInfo['has_nonce_guard'] ? 1.0 : 0.0;
            $v[28]     = $scopeInfo['has_sanitizer'] ? 1.0 : 0.0;
        }

        if (
            $includeVendorSkeletonLookup
            && empty($ctx->topLevelScope['has_top_level_exec_token'])
            && class_exists(VendorSkeletonFilter::class)
        ) {
            $skel = $ctx->computeAstSkeletonHash64();
            if ($skel !== '' && VendorSkeletonFilter::containsSkeleton64($skel)) {
                $v[29] = 1.0;
            }
        }

        $hasDbOption = preg_match('/\bget_(?:option|site_option|transient)\s*\(/', $codeSlice) === 1;
        $v[30]       = ($hasDbOption && $v[0] === 0.0 && $v[1] === 0.0) ? 1.0 : 0.0;
        $v[31]       = ($hasFw && $v[0] === 0.0 && $v[1] === 0.0 && $v[7] === 0.0) ? 1.0 : 0.0;

        $wordCount = (int) preg_match_all('/[A-Za-z0-9_$>-]+/', $codeSlice);
        $v[32]     = round(log(max($wordCount, 1), 2.0), 4);

        $commentsLen = 0;
        if (preg_match_all('/\/\/[^\n]*|\/\*.*?\*\//s', $codeSlice, $cm)) {
            foreach ($cm[0] as $cText) {
                $commentsLen += strlen($cText);
            }
        }
        $v[33] = round(min(1.0, $commentsLen / max(strlen($codeSlice), 1)), 4);

        $oopCount = (int) preg_match_all('/\b(?:class|interface|trait|enum|public\s+function|private\s+function|protected\s+function)\b/', $codeSlice);
        $v[34]    = round(min(1.0, $oopCount / max($wordCount / 30.0, 1.0)), 4);

        return $v;
    }

    /**
     * Extract a single 36-float feature vector (`0..35`) for a file + line scope + findings slice.
     *
     * @param array<mixed>              $findings
     * @param string                 $filePath
     * @param ParsedFileContext|null $ctx
     * @param int                    $targetLine
     * @return list<float>
     */
    public static function extractSingleScopeVector36(
        array $findings,
        string $filePath,
        ?ParsedFileContext $ctx = null,
        int $targetLine = 1
    ): array {
        $normPath   = strtolower(str_replace('\\', '/', $filePath));
        $isHighRisk = $ctx !== null
            ? $ctx->isHighRiskZone
            : self::matchesAny($normPath, ParsedFileContext::HIGH_RISK_MARKERS);
        $isVendor   = $ctx !== null
            ? $ctx->isVendorOrBuilderPath
            : (!$isHighRisk && self::matchesAny($normPath, ParsedFileContext::VENDOR_BUILDER_MARKERS));

        if ($ctx !== null) {
            $useWholeFileGuards = empty($findings) && empty($ctx->topLevelScope['has_top_level_exec_token']);
            $v                  = self::extractCanonicalSourceVector36(
                $ctx,
                $filePath,
                $targetLine,
                $useWholeFileGuards,
                true
            );
            // Retain static code-level enrichment on $commentStrippedCode (e.g., octal escapes / longer offsets)
            $code = $ctx->commentStrippedCode;
            if ($code !== '') {
                $chrToks = (int) preg_match_all('/chr\s*\(|\\\\x[0-9a-fA-F]{2}/', $code);
                if ($chrToks > 0 && $ctx->nonTriviaTokenCount > 0) {
                    $v[9] = max($v[9], round(min(5.0, ($chrToks / max(1, $ctx->nonTriviaTokenCount)) * 100.0), 4));
                }
            }
        } else {
            $v     = array_fill(0, 36, 0.0);
            $v[13] = $isHighRisk ? 1.0 : 0.0;
            if ($isHighRisk || str_contains($normPath, '/tmp/')) {
                $v[35] = 3.0;
            } elseif ($isVendor || str_contains($normPath, '/wp-includes/') || str_contains($normPath, '/wp-admin/')) {
                $v[35] = 0.0;
            } elseif (str_contains($normPath, '/wp-content/plugins/') || str_contains($normPath, '/wp-content/themes/')) {
                $v[35] = 1.0;
            } else {
                $v[35] = 2.0;
            }
        }

        // Merge upstream findings as additive corroboration signals
        $hasSuperglobal = $v[0] > 0.0;
        $hasDbOption    = $v[30] > 0.0;
        $hasDirectExec  = $v[1] > 0.0;
        $hasFileWrite   = ($ctx !== null && preg_match('/\b(?:file_put_contents|fwrite|move_uploaded_file|fopen)\s*\(/', substr($ctx->rawContent, 0, 131072)) === 1);
        $axes           = [];
        if ($v[0] > 0.0) {
            $axes['source'] = true;
        }
        if ($v[1] > 0.0 || $v[3] > 0.0) {
            $axes['exec'] = true;
        }
        if ($v[7] > 0.0 || $v[8] > 0.0) {
            $axes['obf'] = true;
        }
        if ($v[15] > 0.0 || $v[17] > 0.0 || $v[18] > 0.0 || $v[22] > 0.0) {
            $axes['impact'] = true;
        }

        foreach ($findings as $item) {
            if (!$item instanceof Finding) {
                continue;
            }
            $engine = strtolower((string) $item->engine);
            $type   = strtolower((string) $item->type);
            $desc   = strtolower((string) $item->description);
            $ev     = strtolower((string) $item->evidence);
            $blob   = $type . ' ' . $desc . ' ' . $ev;

            if (str_contains($engine, 'hash') || str_contains($type, 'known_malware_hash') || str_contains($type, 'timestomp_file_tamper')) {
                $v[1] = max($v[1], 1.0);
                $v[2] = 1.0;
                $axes['hash'] = true;
            }
            if (str_contains($type, 'rogue_user_ini') || str_contains($type, 'rogue_subdirectory_htaccess') || str_contains($type, 'executable_in_uploads')) {
                $v[13] = 1.0;
                $v[1]  = max($v[1], 1.0);
                $axes['config'] = true;
            }
            if (preg_match('/\$_(?:get|post|request|cookie|files|server)|filter_input|php:\/\/input|getallheaders/i', $blob) === 1) {
                $hasSuperglobal = true;
                $v[0]           = max($v[0], 1.0);
            }
            if (preg_match('/\b(?:get_option|get_transient|get_site_transient|get_post_meta|get_user_meta)\b/i', $blob) === 1) {
                $hasDbOption = true;
            }
            if (preg_match('/\b(?:eval|assert|system|exec|shell_exec|passthru|proc_open|popen|pcntl_exec|ffi::cdef|ld_preload|php:\/\/filter|convert\.iconv|socket reverse shell|encrypted c2)\b/i', $blob) === 1) {
                $hasDirectExec = true;
                $v[1]          = max($v[1], 1.0);
                $axes['exec']  = true;
            }
            if (str_contains($engine, 'taint') || str_contains($type, 'taint') || ($hasSuperglobal && $hasDirectExec)) {
                $v[2] = 1.0;
                $axes['taint'] = true;
            }
            if (str_contains($blob, 'variable-function') || str_contains($blob, 'variable function') || str_contains($blob, 'dynamic_call') || str_contains($blob, 'first-class callable')) {
                $v[3] = max($v[3], 1.0);
                $axes['varfn'] = true;
            }
            if (str_contains($blob, 'callback') || str_contains($blob, 'call_user_func') || str_contains($blob, 'ob_start') || str_contains($blob, 'array_map') || str_contains($blob, 'preg_replace_callback') || str_contains($blob, 'array_walk') || str_contains($blob, 'array_filter') || str_contains($blob, 'usort')) {
                $v[4] = max($v[4], 1.0);
                $axes['callback'] = true;
            }
            if (str_contains($blob, 'create_function') || str_contains($blob, 'reflectionfunction') || str_contains($blob, 'reflectionclass') || str_contains($blob, 'unserialize')) {
                $v[5] = 1.0;
                $axes['reflect'] = true;
            }
            if (str_contains($blob, 'steganographic') || str_contains($blob, 'non-php asset') || str_contains($blob, 'stream wrapper') || str_contains($type, 'embedded_php_in_asset') || str_contains($blob, 'executable php dropper') || str_contains($blob, 'executable file dropper')) {
                $v[6] = 1.0;
                $axes['dropper'] = true;
            }
            if (str_contains($engine, 'deobfuscator') || str_contains($type, 'obfuscated_malware_payload') || str_contains($blob, 'multi-layer') || str_contains($blob, 'unpacked payload')) {
                $v[7] = max($v[7], 2.0);
                $axes['deobf'] = true;
            }
            if (str_contains($blob, 'bitwise xor') || str_contains($blob, 'bitwise not') || str_contains($blob, 'unicode tag-plane') || str_contains($blob, 'trojan-source')) {
                $v[8] = 1.0;
                $axes['xor'] = true;
            }
            if (str_contains($blob, 'wp_insert_user') || str_contains($blob, 'wp_create_user') || str_contains($blob, 'wp_set_auth_cookie') || str_contains($blob, 'default_role') || str_contains($blob, 'users_can_register') || str_contains($blob, 'rogue admin')) {
                $v[15] = 1.0;
                $axes['auth'] = true;
            }
            if (str_contains($blob, 'plugin-hiding') || str_contains($blob, 'administrator-hiding') || str_contains($blob, 'zombie process') || str_contains($blob, 'doorway cloaker') || str_contains($blob, 'all_plugins') || str_contains($blob, 'pre_user_query')) {
                $v[16] = 1.0;
                $axes['stealth'] = true;
            }
            if (preg_match('/\b(?:file_put_contents|fwrite|move_uploaded_file|splfileobject)\b/i', $blob) === 1) {
                $hasFileWrite = true;
                if ($hasSuperglobal) {
                    $v[17] = 1.0;
                    $axes['write'] = true;
                }
            }
            if (str_contains($blob, 'wpdb->query') || str_contains($blob, 'wpdb->get_results') || str_contains($blob, 'sql injection') || str_contains($blob, 'unprepared sql')) {
                $v[18] = 1.0;
                $axes['sqli'] = true;
            }
            if (str_contains($blob, 'interactivity') || str_contains($blob, 'asdangeroushtml') || str_contains($blob, 'data-wp-html')) {
                $v[19] = 1.0;
                $axes['wp72_html'] = true;
            }
            if (str_contains($blob, 'show_in_abilities') || str_contains($blob, 'wp_register_ability')) {
                $v[20] = 1.0;
                $axes['wp72_abilities'] = true;
            }
            if (str_contains($engine, 'javascript') || str_contains($blob, 'magecart') || str_contains($blob, 'clickfix') || str_contains($blob, 'etherhiding') || str_contains($blob, 'cryptocurrency mining') || str_contains($blob, 'service worker') || str_contains($blob, 'cloaked redirect')) {
                $v[21] = max($v[21], 1.0);
                $axes['js'] = true;
            }
            if (str_contains($engine, 'url') || str_contains($blob, '.onion') || str_contains($blob, 'telegram') || str_contains($blob, 'discord webhook') || str_contains($blob, 'c2')) {
                $v[22] = 1.0;
                $axes['c2'] = true;
            }
            if (str_contains($blob, '0444') || str_contains($blob, 'self-heal') || str_contains($blob, 'reinfection')) {
                $v[23] = 1.0;
                $axes['selfheal'] = true;
            }
            if (str_contains($blob, 'polyglot') || str_contains($blob, 'gif89a')) {
                $v[24] = 1.0;
                $axes['polyglot'] = true;
            }
        }

        // Scope-isolated top-level / nopriv execution markers (Features 12, 14)
        $scopeInfo = $ctx !== null ? $ctx->scopeAtLine($targetLine) : [
            'scope_id'              => 0,
            'is_top_level'          => true,
            'is_public_nopriv_hook' => false,
            'has_capability_guard'  => false,
            'has_nonce_guard'       => false,
            'has_sanitizer'         => false,
        ];

        $hasDangerousSink = ($v[1] > 0.0 || $v[2] > 0.0 || $v[3] > 0.0 || $v[4] > 0.0 || $v[5] > 0.0 || $v[6] > 0.0 || $v[15] > 0.0 || $v[16] > 0.0 || $v[17] > 0.0 || $v[18] > 0.0);
        if (!empty($findings) && $scopeInfo['is_top_level'] && $hasDangerousSink) {
            $v[12] = 1.0;
            $axes['top_exec'] = true;
        }
        if ($scopeInfo['is_public_nopriv_hook']) {
            $v[14] = 1.0;
        }

        $hasAnyExecOrDyn = ($v[1] > 0.0 || $v[2] > 0.0 || $v[3] > 0.0 || $v[4] > 0.0 || $v[5] > 0.0 || $v[6] > 0.0);
        if ($hasDbOption && !$hasSuperglobal && !$hasAnyExecOrDyn) {
            $v[30] = 1.0;
        }
        if ($hasFileWrite && !$hasDirectExec && !$hasSuperglobal && $v[7] === 0.0 && !$hasAnyExecOrDyn) {
            $v[31] = 1.0;
        }

        $v[25] = max($v[25], (float) min(8, count($axes)));
        return $v;
    }

    /**
     * Evaluate a 36-feature vector through the verified 32-Tree Monotonic GBDT (`wcp_gbdt_v1`),
     * or through a strictly monotonic 36-feature built-in fallback if no signed model is present.
     *
     * @param array<int|string, float|int> $vec36
     * @param array<string, mixed>|null    $explicitModel
     * @return array{probability: float, logit: float, recommended_severity: string, model_version: string, engine: string}
     */
    public static function scoreGbdtVector(array $vec36, ?array $explicitModel = null): array {
        $vec = self::normalizeVector36($vec36);
        $model = $explicitModel ?? self::loadGbdtModel();

        if (
            is_array($model)
            && self::hasCompatibleContract($model)
            && !empty($model['trees'])
            && is_array($model['trees'])
            && array_is_list($model['trees'])
            && count($model['trees']) <= 64
        ) {
            $all_valid_trees = true;
            foreach ($model['trees'] as $tree) {
                if (!is_array($tree) || !self::isValidPackedTree($tree)) {
                    $all_valid_trees = false;
                    break;
                }
            }
            if ($all_valid_trees) {
                $z = isset($model['base_score']) && is_numeric($model['base_score']) ? (float) $model['base_score'] : -2.2;
                foreach ($model['trees'] as $tree) {
                    $z += self::evaluateSingleTree($tree, $vec);
                }
                $prob    = self::sigmoid($z);
                $critThr = isset($model['critical_threshold']) && is_numeric($model['critical_threshold']) ? (float) $model['critical_threshold'] : 0.85;
                $highThr = isset($model['high_threshold']) && is_numeric($model['high_threshold']) ? (float) $model['high_threshold'] : 0.65;
                $medThr  = isset($model['medium_threshold']) && is_numeric($model['medium_threshold']) ? (float) $model['medium_threshold'] : 0.42;

                return [
                    'probability'          => round($prob, 6),
                    'logit'                => round($z, 4),
                    'recommended_severity' => self::severityFromProbability($prob, $critThr, $highThr, $medThr),
                    'model_version'        => (string) ($model['version'] ?? '0.0.1-gbdt'),
                    'engine'               => 'gbdt_v1',
                ];
            }
        }

        // Built-in strictly monotonic 36-feature fallback (all +1 weights >= 0, all -1 weights <= 0)
        $w = [
            1.15, 2.95, 2.40, 1.55, 1.25, 1.45, 2.85, 0.95, 3.10, 0.85, 0.35, 0.25, 1.65,
            2.35, 1.30, 2.60, 2.45, 1.40, 2.20, 2.15, 1.90, 2.75, 1.10, 2.30, 2.80, 0.95,
            -2.10, -1.65, -1.10, -2.60, -2.85, -2.50,
            0.0, 0.0, 0.0, 0.0,
        ];
        $z = -2.45;
        for ($i = 0; $i < 36; $i++) {
            $z += $w[$i] * $vec[$i];
        }
        $prob = self::sigmoid($z);

        return [
            'probability'          => round($prob, 6),
            'logit'                => round($z, 4),
            'recommended_severity' => self::severityFromProbability($prob, 0.85, 0.65, 0.42),
            'model_version'        => '0.0.1-builtin-monotonic',
            'engine'               => 'monotonic_fallback',
        ];
    }

    /**
     * Evaluate all execution scopes present in `$findings` and return `max_k P(malicious | scope_k)`.
     *
     * @param array<mixed>              $findings
     * @param string                 $filePath
     * @param ParsedFileContext|null $ctx
     * @return array{
     *   probability: float,
     *   logit: float,
     *   recommended_severity: string,
     *   model_version: string,
     *   engine: string,
     *   winning_scope_id: int,
     *   winning_is_top_level: bool,
     *   all_scopes_guarded: bool
     * }
     */
    public static function scoreFindings(array $findings, string $filePath, ?ParsedFileContext $ctx = null): array {
        // If caller explicitly overrode linear $customWeightsPath (unit test), honor linear path
        if (self::$customWeightsPath !== null && self::$customWeightsPath !== '' && self::$customGbdtModelPath === null) {
            $lin = self::scoreFeatures(self::extractFeatures($findings, $filePath, $ctx));
            return [
                'probability'          => $lin['probability'],
                'logit'                => $lin['logit'],
                'recommended_severity' => $lin['recommended_severity'],
                'model_version'        => $lin['model_version'],
                'engine'               => 'linear_weights',
                'winning_scope_id'     => 0,
                'winning_is_top_level' => true,
                'all_scopes_guarded'   => false,
            ];
        }

        $scopeVecs        = self::extractScopeFeatureVectors36($findings, $filePath, $ctx);
        $gbdtModel        = self::loadGbdtModel();
        $best             = null;
        $allScopesGuarded = !empty($scopeVecs);

        foreach ($scopeVecs as $entry) {
            $vec = $entry['vector'];
            if (!($vec[26] >= 1.0 && ($vec[27] >= 1.0 || $vec[28] >= 1.0))) {
                $allScopesGuarded = false;
            }
            $scored = self::scoreGbdtVector($vec, $gbdtModel);
            if ($best === null || $scored['probability'] > $best['probability']) {
                $best = [
                    'probability'          => $scored['probability'],
                    'logit'                => $scored['logit'],
                    'recommended_severity' => $scored['recommended_severity'],
                    'model_version'        => $scored['model_version'],
                    'engine'               => $scored['engine'],
                    'winning_scope_id'     => $entry['scope_id'],
                    'winning_is_top_level' => $entry['is_top_level'],
                    'all_scopes_guarded'   => false,
                ];
            }
        }

        if ($best === null) {
            return [
                'probability'          => 0.0,
                'logit'                => -10.0,
                'recommended_severity' => 'info',
                'model_version'        => '0.0.1',
                'engine'               => 'none',
                'winning_scope_id'     => 0,
                'winning_is_top_level' => true,
                'all_scopes_guarded'   => false,
            ];
        }

        $best['all_scopes_guarded'] = $allScopesGuarded;
        return $best;
    }

    /**
     * Extract the legacy 18-feature threat & dampener vector (now strictly scope-isolated via `scopeAtLine()`).
     *
     * @param array<mixed>              $findings
     * @param string                 $filePath
     * @param ParsedFileContext|null $ctx
     * @return array<string, float>
     */
    public static function extractFeatures(array $findings, string $filePath, ?ParsedFileContext $ctx = null): array {
        $f = array_fill_keys(self::FEATURE_NAMES, 0.0);

        $normPath   = strtolower(str_replace('\\', '/', $filePath));
        $isHighRisk = $ctx !== null
            ? $ctx->isHighRiskZone
            : self::matchesAny($normPath, ParsedFileContext::HIGH_RISK_MARKERS);
        $isVendor   = $ctx !== null
            ? $ctx->isVendorOrBuilderPath
            : (!$isHighRisk && self::matchesAny($normPath, ParsedFileContext::VENDOR_BUILDER_MARKERS));

        if ($isHighRisk) {
            $f['high_risk_path_zone'] = 1.0;
        }
        if ($isVendor) {
            $f['vendor_or_builder_context'] = 1.0;
        }

        $hasSuperglobalSource = false;
        $hasDbOptionSource    = false;
        $hasDirectExecSink    = false;
        $hasFileWriteSink     = false;
        $distinctAxes         = [];
        $earliestLine         = null;

        foreach ($findings as $item) {
            if (!$item instanceof Finding) {
                continue;
            }
            $engine = strtolower((string) $item->engine);
            $type   = strtolower((string) $item->type);
            $desc   = strtolower((string) $item->description);
            $ev     = strtolower((string) $item->evidence);
            $blob   = $type . ' ' . $desc . ' ' . $ev;

            if ($item->line_number !== null && $item->line_number > 0) {
                $earliestLine = $earliestLine === null ? (int) $item->line_number : min($earliestLine, (int) $item->line_number);
            }

            if (str_contains($engine, 'hash') || str_contains($type, 'known_malware_hash') || str_contains($type, 'timestomp_file_tamper')) {
                $f['direct_code_exec_sink']   = 1.0;
                $f['corroborated_multi_axis'] = 1.0;
                $distinctAxes['hash']         = true;
            }
            if (str_contains($type, 'rogue_user_ini') || str_contains($type, 'rogue_subdirectory_htaccess') || str_contains($type, 'executable_in_uploads')) {
                $f['high_risk_path_zone']   = 1.0;
                $f['direct_code_exec_sink'] = 1.0;
                $distinctAxes['config']     = true;
            }

            if (preg_match('/\$_(?:get|post|request|cookie|files|server)|filter_input|php:\/\/input/i', $blob) === 1) {
                $hasSuperglobalSource = true;
            }
            if (preg_match('/\b(?:get_option|get_transient|get_site_transient|get_post_meta|get_user_meta)\b/i', $blob) === 1) {
                $hasDbOptionSource = true;
            }

            if (preg_match('/\b(?:eval|assert|system|exec|shell_exec|passthru|proc_open|popen|pcntl_exec|create_function|ffi::cdef|ld_preload|php:\/\/filter|convert\.iconv|socket reverse shell|encrypted c2)\b/i', $blob) === 1) {
                $hasDirectExecSink    = true;
                $distinctAxes['exec'] = true;
            }
            if (str_contains($blob, 'executable php dropper') || str_contains($blob, 'executable file dropper')) {
                $hasDirectExecSink            = true;
                $f['non_php_include_dropper'] = 1.0;
                $distinctAxes['dropper']      = true;
            } elseif (preg_match('/\b(?:file_put_contents|splfileobject)\b/i', $blob) === 1) {
                $hasFileWriteSink = true;
            }
            if (str_contains($blob, 'variable-function') || str_contains($blob, 'variable function') || str_contains($blob, 'dynamic_call')) {
                $f['dynamic_var_fn_invoke'] = 1.0;
                $distinctAxes['varfn']      = true;
            }
            if (str_contains($blob, 'callback') || str_contains($blob, 'call_user_func') || str_contains($blob, 'ob_start') || str_contains($blob, 'array_map')) {
                $f['callback_exec_sink']  = 1.0;
                $distinctAxes['callback'] = true;
            }
            if (str_contains($blob, 'steganographic') || str_contains($blob, 'non-php asset') || str_contains($blob, 'stream wrapper') || str_contains($type, 'embedded_php_in_asset')) {
                $f['non_php_include_dropper'] = 1.0;
                $distinctAxes['dropper']      = true;
            }
            if (str_contains($engine, 'deobfuscator') || str_contains($type, 'obfuscated_malware_payload') || str_contains($blob, 'multi-layer') || str_contains($blob, 'unpacked payload')) {
                $f['encoding_chain_depth'] = 1.0;
                $distinctAxes['deobf']     = true;
            }
            if (str_contains($blob, 'bitwise xor') || str_contains($blob, 'bitwise not') || str_contains($blob, 'unicode tag-plane') || str_contains($blob, 'trojan-source')) {
                $f['bitwise_xor_not_invoke'] = 1.0;
                $distinctAxes['xor']         = true;
            }
            if (str_contains($engine, 'obfuscation') || str_contains($blob, 'entropy') || str_contains($blob, 'character assembly') || str_contains($blob, 'hex-encoded')) {
                $f['shannon_entropy_high'] = 1.0;
                $distinctAxes['obf']       = true;
            }
            if (str_contains($blob, '>1000 chars') || str_contains($blob, 'long continuous')) {
                $f['long_unbroken_literal'] = 1.0;
                $distinctAxes['literal']    = true;
            }
            if (str_contains($engine, 'javascript') || str_contains($blob, 'magecart') || str_contains($blob, 'clickfix') || str_contains($blob, 'etherhiding') || str_contains($blob, 'cryptocurrency mining') || str_contains($blob, 'service worker') || str_contains($blob, 'cloaked redirect')) {
                $f['js_skimmer_or_clickfix'] = 1.0;
                $distinctAxes['js']          = true;
            }
            if (str_contains($blob, 'plugin-hiding') || str_contains($blob, 'administrator-hiding') || str_contains($blob, 'zombie process') || str_contains($blob, 'doorway cloaker') || str_contains($blob, 'prompt-injection')) {
                $f['stealth_sabotage_hook'] = 1.0;
                $distinctAxes['stealth']    = true;
            }
        }

        if ($hasSuperglobalSource) {
            $f['superglobal_source'] = 1.0;
        }
        if ($hasDirectExecSink) {
            $f['direct_code_exec_sink'] = 1.0;
        }
        if (count($distinctAxes) >= 2) {
            $f['corroborated_multi_axis'] = 1.0;
        }

        if ($hasDbOptionSource && !$hasSuperglobalSource) {
            $f['db_option_source_only'] = 1.0;
        }
        if ($hasFileWriteSink && !$hasDirectExecSink) {
            $f['file_write_sink_only'] = 1.0;
        }

        if ($ctx !== null && !$isHighRisk) {
            $line  = $earliestLine ?? 1;
            $scope = $ctx->scopeAtLine($line);
            if ($scope['has_capability_guard']) {
                $f['wp_capability_guard'] = 1.0;
            }
            if ($scope['has_nonce_guard'] || $scope['has_sanitizer']) {
                $f['wp_nonce_or_sanitizer'] = 1.0;
            }
        }

        return $f;
    }

    /**
     * Compute calibrated logistic probability in [0.0, 1.0] and recommended severity tier (legacy 18-axis).
     *
     * @param array<string, float> $features
     * @return array{probability: float, logit: float, recommended_severity: string, model_version: string}
     */
    public static function scoreFeatures(array $features): array {
        $model = self::loadModel();
        $z     = $model['bias'];

        foreach ($model['weights'] as $name => $weight) {
            $z += $weight * (float) ($features[$name] ?? 0.0);
        }

        $prob = self::sigmoid($z);

        return [
            'probability'          => round($prob, 6),
            'logit'                => round($z, 4),
            'recommended_severity' => self::severityFromProbability($prob, $model['critical_threshold'], $model['high_threshold'], $model['medium_threshold']),
            'model_version'        => $model['version'],
        ];
    }

    /**
     * Evaluate whether any finding in the set represents hard, un-damped compromise proof.
     *
     * @param array<mixed>            $findings
     * @param array<string, float> $features
     */
    public static function hasConcreteCompromiseProof(array $findings, array $features): bool {
        foreach ($findings as $item) {
            if (!$item instanceof Finding) {
                continue;
            }
            $engine = strtolower((string) $item->engine);
            $type   = strtolower((string) $item->type);
            $ev     = strtolower((string) $item->evidence);

            if (
                str_contains($engine, 'hash')
                || str_contains($type, 'known_malware_hash')
                || str_contains($type, 'timestomp_file_tamper')
                || str_contains($type, 'rogue_user_ini')
                || str_contains($type, 'rogue_subdirectory_htaccess')
                || str_contains($type, 'executable_in_uploads')
                || str_contains($type, 'quarantined_suspected_file')
                || str_contains($engine, 'integrity')
            ) {
                return true;
            }

            if (
                str_contains($ev, 'bitwise xor')
                || str_contains($ev, 'bitwise not')
                || str_contains($ev, 'convert.iconv')
                || str_contains($ev, 'steganographic execution dropper')
                || str_contains($ev, 'unicode tag-plane')
                || str_contains($ev, 'encrypted c2 payload')
                || str_contains($ev, 'socket reverse shell')
                || str_contains($ev, 'ld_preload')
                || str_contains($ev, 'magecart')
                || str_contains($ev, 'clickfix')
                || str_contains($ev, 'etherhiding')
                || str_contains($ev, 'cryptocurrency mining')
                || str_contains($ev, 'doorway cloaker')
            ) {
                return true;
            }
        }

        if (
            ($features['direct_code_exec_sink'] ?? 0.0) >= 1.0
            && ($features['file_write_sink_only'] ?? 0.0) < 1.0
            && ($features['db_option_source_only'] ?? 0.0) < 1.0
            && ($features['vendor_or_builder_context'] ?? 0.0) < 1.0
        ) {
            return true;
        }

        if (
            ($features['high_risk_path_zone'] ?? 0.0) >= 1.0
            && (
                ($features['direct_code_exec_sink'] ?? 0.0) >= 1.0
                || ($features['dynamic_var_fn_invoke'] ?? 0.0) >= 1.0
                || ($features['callback_exec_sink'] ?? 0.0) >= 1.0
                || ($features['non_php_include_dropper'] ?? 0.0) >= 1.0
                || ($features['encoding_chain_depth'] ?? 0.0) >= 1.0
            )
        ) {
            return true;
        }

        return false;
    }

    /**
     * Built-in baseline 18-feature weights used when no signed external weights file is installed.
     *
     * @return array{
     *   version: string,
     *   bias: float,
     *   weights: array<string, float>,
     *   critical_threshold: float,
     *   high_threshold: float,
     *   medium_threshold: float,
     *   verified_signature: bool
     * }
     */
    public static function defaultModel(): array {
        return [
            'version'            => '0.0.1',
            'bias'               => -2.10,
            'weights'            => [
                'superglobal_source'        => 1.15,
                'direct_code_exec_sink'     => 3.10,
                'dynamic_var_fn_invoke'     => 2.15,
                'callback_exec_sink'        => 1.65,
                'non_php_include_dropper'   => 3.40,
                'encoding_chain_depth'      => 2.25,
                'bitwise_xor_not_invoke'    => 3.60,
                'shannon_entropy_high'      => 0.95,
                'long_unbroken_literal'     => 0.70,
                'high_risk_path_zone'       => 2.80,
                'js_skimmer_or_clickfix'    => 3.20,
                'stealth_sabotage_hook'     => 2.90,
                'corroborated_multi_axis'   => 1.85,
                'db_option_source_only'     => -3.20,
                'file_write_sink_only'      => -3.40,
                'wp_capability_guard'       => -1.95,
                'wp_nonce_or_sanitizer'     => -1.45,
                'vendor_or_builder_context' => -2.20,
            ],
            'critical_threshold' => 0.85,
            'high_threshold'     => 0.65,
            'medium_threshold'   => 0.42,
            'verified_signature' => false,
        ];
    }

    /**
     * Traverse one packed flat decision tree (`feat`, `thresh`, `left`, `right`, `leaf_values`).
     * Negative child index `c < 0` addresses `leaf_values[(-c) - 1]`.
     *
     * @param array<string, mixed> $tree
     * @param list<float>          $vec
     */
    private static function evaluateSingleTree(array $tree, array $vec): float {
        $feat  = $tree['feat'] ?? [];
        $thr   = $tree['thresh'] ?? [];
        $left  = $tree['left'] ?? [];
        $right = $tree['right'] ?? [];
        $leafs = $tree['leaf_values'] ?? [];

        if (!is_array($feat) || empty($feat)) {
            return is_array($leafs) && isset($leafs[0]) ? (float) $leafs[0] : 0.0;
        }

        $node = 0;
        $hops = 0;
        while ($hops < 16) {
            $hops++;
            $fIdx = (int) ($feat[$node] ?? 0);
            $val  = $vec[$fIdx] ?? 0.0;
            $t    = (float) ($thr[$node] ?? 0.0);
            $next = ($val <= $t) ? (int) ($left[$node] ?? -1) : (int) ($right[$node] ?? -1);
            if ($next < 0) {
                $leafIdx = (-$next) - 1;
                return isset($leafs[$leafIdx]) ? (float) $leafs[$leafIdx] : 0.0;
            }
            $node = $next;
        }

        return 0.0;
    }

    /**
     * @param array<int|string, float|int> $rawVec
     * @return list<float>
     */
    private static function normalizeVector36(array $rawVec): array {
        $out = array_fill(0, 36, 0.0);
        if (array_is_list($rawVec)) {
            $limit = min(36, count($rawVec));
            for ($i = 0; $i < $limit; $i++) {
                $out[$i] = (float) $rawVec[$i];
            }
            return $out;
        }
        foreach (self::GBDT_FEATURE_NAMES as $idx => $name) {
            if (isset($rawVec[$name])) {
                $out[$idx] = (float) $rawVec[$name];
            } elseif (isset($rawVec[$idx])) {
                $out[$idx] = (float) $rawVec[$idx];
            }
        }
        return $out;
    }

    private static function sigmoid(float $z): float {
        if ($z >= 0.0) {
            return 1.0 / (1.0 + exp(-$z));
        }
        $ez = exp($z);
        return $ez / (1.0 + $ez);
    }

    private static function severityFromProbability(float $prob, float $critThr, float $highThr, float $medThr): string {
        if ($prob >= $critThr) {
            return 'critical';
        }
        if ($prob >= $highThr) {
            return 'high';
        }
        if ($prob >= $medThr) {
            return 'medium';
        }
        return 'info';
    }

    /**
     * @param list<string> $needles
     */
    private static function matchesAny(string $haystack, array $needles): bool {
        foreach ($needles as $needle) {
            if (str_contains($haystack, $needle)) {
                return true;
            }
        }
        return false;
    }
}
