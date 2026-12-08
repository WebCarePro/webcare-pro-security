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
        '/freemius/',
        '/action-scheduler/',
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
     * @param Finding[] $findings
     * @param string    $file_path
     * @return Finding[]
     */
    public static function apply_quorum(array $findings, string $file_path): array {
        if (empty($findings)) {
            return $findings;
        }

        $norm_path          = strtolower(str_replace('\\', '/', $file_path));
        $is_high_risk       = self::matches_any($norm_path, self::HIGH_RISK_PATH_MARKERS);
        $is_vendor_cache    = !$is_high_risk && self::matches_any($norm_path, self::VENDOR_BUILDER_CACHE_MARKERS);
        $is_minified_bundle = !$is_high_risk
            && (str_contains($norm_path, '/wp-content/plugins/') || str_contains($norm_path, '/wp-content/themes/'))
            && self::ends_with_any($norm_path, self::MINIFIED_BUNDLE_SUFFIXES);

        $axes = [
            'proof'       => false,
            'heuristic'   => false,
            'high_risk'   => $is_high_risk,
            'known_hash'  => false,
        ];

        foreach ($findings as $f) {
            if (!$f instanceof Finding) {
                continue;
            }
            $engine = strtolower((string) $f->engine);
            $type   = strtolower((string) $f->type);

            if (str_contains($engine, 'hash') || str_contains($type, 'known_malware_hash')) {
                $axes['known_hash'] = true;
                $axes['proof']      = true;
            } elseif (
                str_contains($engine, 'taint')
                || str_contains($engine, 'deobfuscator')
                || str_contains($engine, 'webshell')
                || str_contains($engine, 'integrity')
                || str_contains($type, 'webshell')
                || str_contains($type, 'taint')
                || str_contains($type, 'rogue_user_ini')
                || str_contains($type, 'executable_in_uploads')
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
                $sev = strtolower((string) $f->severity);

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
