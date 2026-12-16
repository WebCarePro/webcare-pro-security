<?php
declare(strict_types=1);

namespace WebCareProScanner\Findings;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * ConfidenceQuorumEvaluator
 *
 * Multi-signal false-positive suppressor evaluating per-file findings across 4 independent axes:
 *   1. Cryptographic / Dataflow Proof (known_hash, taint, deobfuscator, webshell sink)
 *   2. Heuristic / Obfuscation Signal (obfuscation, suspicious_string, malware-url)
 *   3. Path Risk Context (wp-content/uploads, .user.ini, .suspected)
 *   4. Known Builder / Cache / Vendor Directory Context (elementor, cache, vendor, wp-rocket, etc.)
 *
 * Enforces >=2 independent signals (or concrete cryptographic/sink proof) for `critical` severity,
 * and downgrades single-signal heuristic hits inside known builder/cache/vendor paths to `info`
 * with a clear 1-click allowlist review hint.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final readonly class ConfidenceQuorumEvaluator {

    private const array VENDOR_BUILDER_CACHE_MARKERS = [
        '/vendor/',
        '/vendor-prefixed/',
        '/vendor_prefixed/',
        '/jetpack_vendor/',
        '/phpunit/',
        '/tests/',
        '/freemius/',
        '/action-scheduler/',
        '/phpseclib/',
        '/phpseclib3/',
        '/tcpdf/',
        '/mpdf/',
        '/open-telemetry/',
        '/3rdparty/',
        '/third-party/',
        '/lib/packages/',
        '/includes/lib/',
        '/libs/',
        '/redux-core/',
        '/wp-sheet-editor/',
        '/lib/vendor/',
        '/node_modules/',
        '/wp-content/cache/',
        '/wp-content/plugins/elementor/',
        '/wp-content/plugins/elementor-pro/',
        '/wp-content/plugins/wp-rocket/',
        '/wp-content/plugins/litespeed-cache/',
        '/wp-content/plugins/autoptimize/',
        '/wp-content/plugins/w3-total-cache/',
        '/wp-content/plugins/beaver-builder-lite-version/',
        '/wp-content/plugins/bb-plugin/',
        '/wp-content/themes/divi/',
        '/wp-content/themes/bricks/',
        '/wp-content/plugins/js_composer/',
        '/wp-content/plugins/woocommerce/',
        '/wp-content/plugins/jetpack/',
        '/wp-content/plugins/wordpress-seo/',
        '/wp-content/plugins/seo-by-rank-math/',
        '/wp-content/plugins/wpforms/',
        '/wp-content/plugins/wpforms-lite/',
        '/wp-content/plugins/gravityforms/',
        '/wp-content/plugins/sitepress-multilingual-cms/',
    ];

    private const array HIGH_RISK_PATH_MARKERS = [
        '/wp-content/uploads/',
        '/wp-content/mu-plugins/',
        '.suspected',
        '/.user.ini',
        '/.htaccess',
    ];

    private const array MINIFIED_BUNDLE_SUFFIXES = [
        '.min.js',
        '.bundle.js',
        '.chunk.js',
    ];

    /**
     * Evaluate multi-signal quorum for all findings produced for a single file.
     *
     * @param Finding[]                                         $findings
     * @param string                                            $file_path
     * @param \WebCareProScanner\Scanner\ParsedFileContext|null $ctx
     * @return Finding[]
     */
    public static function apply_quorum(
        array $findings,
        string $file_path,
        ?\WebCareProScanner\Scanner\ParsedFileContext $ctx = null
    ): array {
        if (empty($findings)) {
            return $findings;
        }

        $norm_path          = strtolower(str_replace('\\', '/', $file_path));
        $is_high_risk       = self::matches_any($norm_path, self::HIGH_RISK_PATH_MARKERS);
        $is_vendor_cache    = !$is_high_risk && self::matches_any($norm_path, self::VENDOR_BUILDER_CACHE_MARKERS);
        $is_minified_bundle = !$is_high_risk
            && (str_contains($norm_path, '/wp-content/plugins/') || str_contains($norm_path, '/wp-content/themes/'))
            && self::ends_with_any($norm_path, self::MINIFIED_BUNDLE_SUFFIXES);

        $features = class_exists(\WebCareProScanner\Scanner\QuorumScorer::class)
            ? \WebCareProScanner\Scanner\QuorumScorer::extractFeatures($findings, $file_path, $ctx)
            : [];
        $scoreResult = !empty($features)
            ? \WebCareProScanner\Scanner\QuorumScorer::scoreFindings($findings, $file_path, $ctx)
            : null;
        $hasConcreteProof = !empty($features)
            ? \WebCareProScanner\Scanner\QuorumScorer::hasConcreteCompromiseProof($findings, $features)
            : false;

        $axes = [
            'proof'       => false,
            'heuristic'   => false,
            'high_risk'   => $is_high_risk,
            'known_hash'  => false,
        ];

        $allScopesGuarded = is_array($scoreResult) && !empty($scoreResult['all_scopes_guarded']);
        $is_damped_context = !$is_high_risk && (
            ($features['db_option_source_only'] ?? 0.0) >= 1.0
            || ($features['file_write_sink_only'] ?? 0.0) >= 1.0
            || ($allScopesGuarded && ($features['wp_capability_guard'] ?? 0.0) >= 1.0 && ($features['wp_nonce_or_sanitizer'] ?? 0.0) >= 1.0)
        );
        $is_vendor_test_dir = !$is_high_risk && (
            str_contains($norm_path, '/vendor/')
            || str_contains($norm_path, '/vendor-prefixed/')
            || str_contains($norm_path, '/vendor_prefixed/')
            || str_contains($norm_path, '/jetpack_vendor/')
            || str_contains($norm_path, '/phpunit/')
            || str_contains($norm_path, '/tests/')
            || str_contains($norm_path, '/3rdparty/')
            || str_contains($norm_path, '/third-party/')
        );

        foreach ($findings as $f) {
            if (!$f instanceof Finding) {
                continue;
            }
            $engine = strtolower((string) $f->engine);
            $type   = strtolower((string) $f->type);

            if ($engine === 'extension-review' || str_ends_with($type, '_checksums_unavailable')) {
                continue;
            }
            if (str_contains($engine, 'hash') || str_contains($type, 'known_malware_hash') || str_contains($type, 'timestomp_file_tamper')) {
                $axes['known_hash'] = true;
                $axes['proof']      = true;
            } elseif (
                str_contains($engine, 'integrity')
                || str_contains($type, 'rogue_user_ini')
                || str_contains($type, 'rogue_subdirectory_htaccess')
                || str_contains($type, 'executable_in_uploads')
                || str_contains($type, 'quarantined_suspected_file')
                || str_contains($type, 'embedded_php_in_asset')
            ) {
                $axes['proof'] = true;
            } elseif (
                (
                    str_contains($engine, 'taint')
                    || str_contains($engine, 'deobfuscator')
                    || str_contains($engine, 'webshell')
                    || str_contains($type, 'webshell')
                    || str_contains($type, 'taint')
                    || ($type === 'suspicious_strings' && (int) $f->confidence >= 85 && (str_contains(strtolower((string) $f->evidence), 'remote code retrieval') || str_contains(strtolower((string) $f->evidence), 'credential exfiltration')))
                )
                && !$is_damped_context
                && (!$is_vendor_test_dir || $hasConcreteProof)
            ) {
                $axes['proof'] = true;
            } else {
                $axes['heuristic'] = true;
            }
        }

        $signal_count = ($axes['proof'] ? 1 : 0)
            + ($axes['heuristic'] ? 1 : 0)
            + ($axes['high_risk'] ? 1 : 0);

        $downgraded = false;

        if (!$axes['known_hash']) {
            foreach ($findings as $f) {
                if (!$f instanceof Finding) {
                    continue;
                }
                if ($f->engine === 'extension-review') {
                    continue;
                }
                $sev = strtolower((string) $f->severity);

                // Rule 0: Calibrated QuorumScorer damping for damped contexts (DB option only,
                // file write only, capability+nonce guarded, or vendor/test path without hard compromise proof)
                if (
                    $scoreResult !== null
                    && !$hasConcreteProof
                    && ($is_damped_context || $is_vendor_test_dir)
                    && $sev === 'critical'
                    && $scoreResult['recommended_severity'] !== 'critical'
                ) {
                    $targetSev = ($is_vendor_test_dir || ($features['db_option_source_only'] ?? 0.0) >= 1.0 || ($features['file_write_sink_only'] ?? 0.0) >= 1.0)
                        ? 'info'
                        : $scoreResult['recommended_severity'];
                    $f->severity   = $targetSev;
                    $f->confidence = min((int) $f->confidence, $targetSev === 'info' ? 45 : 65);
                    if (!str_contains((string) $f->evidence, '[Quorum ')) {
                        $f->evidence = trim((string) $f->evidence . sprintf(' [Quorum Calibrated: p=%.2f damped by context/guards]', $scoreResult['probability']));
                    }
                    $downgraded = true;
                    continue;
                }

                // Rule 1: Single-signal heuristic in known vendor/page-builder/cache path -> downgrade to info/review
                if ($is_vendor_cache && !$axes['proof'] && $signal_count <= 1 && in_array($sev, ['critical', 'high', 'medium'], true)) {
                    $f->severity   = 'info';
                    $f->confidence = min((int) $f->confidence, 45);
                    if (!str_contains((string) $f->evidence, '[Quorum ')) {
                        $f->evidence = trim((string) $f->evidence . ' [Quorum Downgraded: single-signal heuristic in known builder/cache/vendor path — review or 1-click allowlist]');
                    }
                    $downgraded = true;
                    continue;
                }

                // Rule 1b: Single-signal heuristic on minified plugin/theme JS bundle without skimmer/webshell/taint proof -> downgrade to info
                if ($is_minified_bundle && !$axes['proof'] && $signal_count <= 1 && in_array($sev, ['critical', 'high', 'medium'], true)) {
                    $f->severity   = 'info';
                    $f->confidence = min((int) $f->confidence, 40);
                    if (!str_contains((string) $f->evidence, '[Quorum ')) {
                        $f->evidence = trim((string) $f->evidence . ' [Quorum Downgraded: single-signal heuristic on minified plugin/theme asset — review or 1-click allowlist]');
                    }
                    $downgraded = true;
                    continue;
                }

                // Rule 2: Critical requires concrete proof OR >=2 independent signals
                if ($sev === 'critical' && !$axes['proof'] && $signal_count < 2) {
                    $f->severity   = 'medium';
                    $f->confidence = min((int) $f->confidence, 65);
                    if (!str_contains((string) $f->evidence, '[Quorum ')) {
                        $f->evidence = trim((string) $f->evidence . ' [Quorum Capped: single-signal heuristic requires corroboration for critical severity]');
                    }
                    $downgraded = true;
                }
            }
        }

        $quorum_meta = [
            'signal_count'       => $signal_count,
            'axes'               => $axes,
            'is_vendor_cache'    => $is_vendor_cache,
            'is_minified_bundle' => $is_minified_bundle,
            'downgraded'         => $downgraded,
            'quorum_score'       => $scoreResult,
        ];

        if (function_exists('apply_filters')) {
            $filtered = apply_filters('webcareproscan_scanner_file_verdict', $findings, $file_path, $quorum_meta);
            if (is_array($filtered)) {
                return $filtered;
            }
        }

        return $findings;
    }

    /**
     * @param list<string> $needles
     */
    private static function matches_any(string $haystack, array $needles): bool {
        foreach ($needles as $needle) {
            if (str_contains($haystack, $needle)) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param list<string> $suffixes
     */
    private static function ends_with_any(string $haystack, array $suffixes): bool {
        foreach ($suffixes as $suffix) {
            if (str_ends_with($haystack, $suffix)) {
                return true;
            }
        }
        return false;
    }
}
