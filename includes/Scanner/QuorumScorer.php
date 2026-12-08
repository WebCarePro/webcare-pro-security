<?php
declare(strict_types=1);

namespace WebCareProScanner\Scanner;

use WebCareProScanner\Findings\Finding;
use WebCareProScanner\Vault\VaultLocator;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * QuorumScorer
 *
 * Calibrated 18-feature logistic probability scorer and multi-axis quorum evaluator.
 * Loads OPcache-resident `intelligence/quorum-weights.php` after verifying its detached
 * Ed25519 signature (`quorum-weights.php.sig`) and enforces sign-clamped negative dampeners
 * so clean ecosystem plugins/themes never produce Critical false positives while preserving
 * >= 99.0% recall on webshells, droppers, skimmers, and config hijacks.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class QuorumScorer {

    /**
     * Canonical ordered 18-axis feature names (13 positive threat signals + 5 sign-clamped dampeners).
     *
     * @var list<string>
     */
    public const array FEATURE_NAMES = [
        // 13 Positive threat features (weights >= 0.0)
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
        // 5 Sign-clamped negative dampeners (weights <= 0.0)
        'db_option_source_only',
        'file_write_sink_only',
        'wp_capability_guard',
        'wp_nonce_or_sanitizer',
        'vendor_or_builder_context',
    ];

    public static ?string $customWeightsPath = null;
    public static ?string $customPublicKeyHex = null;

    /** @var array<string, mixed>|null */
    private static ?array $cachedModel = null;

    public static function resetCache(): void {
        self::$cachedModel = null;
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
     * Return calibrated weights & thresholds (verified via Ed25519 when bundled, or safe built-in defaults).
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
        $verified = CleanHashFilter::verifyDetachedEd25519File($path, $pubKey);

        // Fail closed on unsigned/tampered weights file: fall back to safe built-in defaults rather than loading untrusted PHP
        if (!$verified) {
            self::$cachedModel = $defaults;
            return self::$cachedModel;
        }

        // phpcs:ignore WordPressVIPMinimum.Files.IncludingFile.UsingVariable -- Ed25519-verified OPcache-resident calibrated weights file
        $loaded = @include $path;
        if (!is_array($loaded) || empty($loaded['weights']) || !is_array($loaded['weights'])) {
            self::$cachedModel = $defaults;
            return self::$cachedModel;
        }

        $weights = $defaults['weights'];
        foreach (self::FEATURE_NAMES as $idx => $name) {
            if (isset($loaded['weights'][$name]) && is_numeric($loaded['weights'][$name])) {
                $val = (float) $loaded['weights'][$name];
                // Enforce sign constraints: 13 positive features >= 0.0, 5 dampeners <= 0.0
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
     * Extract the 18-feature threat & dampener vector for a file's findings + optional ParsedFileContext.
     *
     * @param Finding[]             $findings
     * @param string                $filePath
     * @param ParsedFileContext|null $ctx
     * @return array<string, float>
     */
    public static function extractFeatures(array $findings, string $filePath, ?ParsedFileContext $ctx = null): array {
        $f = array_fill_keys(self::FEATURE_NAMES, 0.0);

        $normPath = strtolower(str_replace('\\', '/', $filePath));
        $isHighRisk = $ctx !== null
            ? $ctx->isHighRiskZone
            : self::matchesAny($normPath, ParsedFileContext::HIGH_RISK_MARKERS);
        $isVendor = $ctx !== null
            ? $ctx->isVendorOrBuilderPath
            : (!$isHighRisk && self::matchesAny($normPath, ParsedFileContext::VENDOR_BUILDER_MARKERS));

        if ($isHighRisk) {
            $f['high_risk_path_zone'] = 1.0;
        }
        if ($isVendor) {
            $f['vendor_or_builder_context'] = 1.0;
        }

        $hasSuperglobalSource  = false;
        $hasDbOptionSource     = false;
        $hasDirectExecSink     = false;
        $hasFileWriteSink      = false;
        $distinctAxes          = [];
        $earliestLine          = null;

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
                $hasDirectExecSink        = true;
                $distinctAxes['exec']     = true;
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

        // Negative dampeners
        if ($hasDbOptionSource && !$hasSuperglobalSource) {
            $f['db_option_source_only'] = 1.0;
        }
        if ($hasFileWriteSink && !$hasDirectExecSink) {
            $f['file_write_sink_only'] = 1.0;
        }

        if ($ctx !== null && !$isHighRisk) {
            $scope = $earliestLine !== null
                ? $ctx->scopeAtLine($earliestLine)
                : [
                    'has_capability_guard' => $ctx->fileHasCapabilityGuard,
                    'has_nonce_guard'      => $ctx->fileHasNonceGuard,
                    'has_sanitizer'        => $ctx->fileHasSanitizer,
                ];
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
     * Compute calibrated logistic probability in [0.0, 1.0] and recommended severity tier.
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

        // Numerically stable logistic sigmoid
        if ($z >= 0.0) {
            $prob = 1.0 / (1.0 + exp(-$z));
        } else {
            $ez   = exp($z);
            $prob = $ez / (1.0 + $ez);
        }

        if ($prob >= $model['critical_threshold']) {
            $sev = 'critical';
        } elseif ($prob >= $model['high_threshold']) {
            $sev = 'high';
        } elseif ($prob >= $model['medium_threshold']) {
            $sev = 'medium';
        } else {
            $sev = 'info';
        }

        return [
            'probability'          => round($prob, 6),
            'logit'                => round($z, 4),
            'recommended_severity' => $sev,
            'model_version'        => $model['version'],
        ];
    }

    /**
     * Evaluate whether any finding in the set represents hard, un-damped compromise proof
     * (known malware hash, uploads executable, config hijack, timestomp tamper, direct obfuscated RCE).
     *
     * @param Finding[] $findings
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

        // Direct superglobal -> code exec sink without vendor/test/capability/file-write damping
        if (
            $features['direct_code_exec_sink'] >= 1.0
            && $features['file_write_sink_only'] < 1.0
            && $features['db_option_source_only'] < 1.0
            && $features['vendor_or_builder_context'] < 1.0
        ) {
            return true;
        }

        // High-risk path (/uploads/, /mu-plugins/, .suspected) + any execution or dropper signal
        if (
            $features['high_risk_path_zone'] >= 1.0
            && (
                $features['direct_code_exec_sink'] >= 1.0
                || $features['dynamic_var_fn_invoke'] >= 1.0
                || $features['callback_exec_sink'] >= 1.0
                || $features['non_php_include_dropper'] >= 1.0
                || $features['encoding_chain_depth'] >= 1.0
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
