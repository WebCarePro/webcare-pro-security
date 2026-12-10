#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * WebCare Pro Security & Firewall (v0.0.1) — Phase 2 CAF Replay & Exploit Verification Gate
 *
 * Verifies:
 *   1. Ed25519 signature integrity & O(log N) lookup of `intelligence/caf-behavior-pack.dat` (`WCPCAF1\0`)
 *   2. Representative benign commercial & WP.org plugin/theme workflows (must ALLOW with valid cap+nonce/HMAC)
 *   3. Adversarial exploit & auth-bypass mutations on those exact routes (must BLOCK)
 *
 * Author: Mir Alamin (WebCare Pro)
 */

require_once __DIR__ . '/WcpLabCommon.php';

$opts       = WcpLabCommon::parseArgs($argv);
$packPath   = (string) ($opts['pack'] ?? dirname(__DIR__, 2) . '/intelligence/caf-behavior-pack.dat');
$pubKeyFile = (string) ($opts['pubkey-file'] ?? '/opt/wcp-lab/keys/ecosystem-ed25519.pub');

$pub = WcpLabCommon::loadEd25519PublicKey($pubKeyFile);
if (!is_file($packPath) || !is_file($packPath . '.sig')) {
    fwrite(STDERR, "FATAL: Missing WCPCAF1 pack or .sig at {$packPath}\n");
    exit(1);
}

$bin    = (string) file_get_contents($packPath);
$sigHex = strtolower(trim((string) file_get_contents($packPath . '.sig')));
if (preg_match('/\A[a-f0-9]{128}\z/', $sigHex) !== 1) {
    fwrite(STDERR, "FATAL: Invalid Ed25519 signature format.\n");
    exit(1);
}
if (!sodium_crypto_sign_verify_detached((string) hex2bin($sigHex), $bin, $pub['bin'])) {
    fwrite(STDERR, "FATAL: Ed25519 signature verification FAILED.\n");
    exit(1);
}

if (strlen($bin) < 32 || substr($bin, 0, 8) !== "WCPCAF1\0") {
    fwrite(STDERR, "FATAL: Invalid WCPCAF1 header.\n");
    exit(1);
}
$hdr = unpack('nver/nres/Ncount/Nepoch/Jgen_at/Npad', substr($bin, 8, 24));
$n   = (int) ($hdr['count'] ?? 0);

$lookup = static function (string $canon) use ($bin, $n): ?array {
    $target = substr(hash('sha256', strtolower($canon), true), 0, 16);
    $lo     = 0;
    $hi     = $n - 1;
    while ($lo <= $hi) {
        $mid = $lo + (($hi - $lo) >> 1);
        $off = 32 + ($mid * 24);
        $key = substr($bin, $off, 16);
        $cmp = strcmp($key, $target);
        if ($cmp === 0) {
            $meta = unpack('Npoff/Nplen', substr($bin, $off + 16, 8));
            $json = substr($bin, (int) $meta['poff'], (int) $meta['plen']);
            $dec  = json_decode($json, true);
            return is_array($dec) ? $dec : null;
        }
        if ($cmp < 0) {
            $lo = $mid + 1;
        } else {
            $hi = $mid - 1;
        }
    }
    return null;
};

// Replay decision evaluator mirroring CAF runtime contract logic
$evaluateContractDecision = static function (?array $contract, array $req): string {
    if (!is_array($contract) || empty($req['active'])) {
        return $req['has_xss_or_svg_or_sqli'] ? 'BLOCK' : 'ALLOW';
    }
    $routeKey = strtolower((string) ($req['route'] ?? ''));
    $kind     = (string) ($req['kind'] ?? 'ajax_priv');
    $matched  = null;
    foreach ((array) ($contract['r'] ?? []) as $r) {
        if (!is_array($r)) {
            continue;
        }
        $pat = strtolower((string) ($r['r'] ?? ''));
        if ($r['k'] === $kind && ($pat === $routeKey || (str_ends_with($pat, '/') && str_starts_with($routeKey, $pat)))) {
            $matched = $r;
            break;
        }
    }
    if ($matched === null) {
        return $req['has_xss_or_svg_or_sqli'] ? 'BLOCK' : 'ALLOW';
    }

    // Strict int_only enforcement even on exempted builders
    foreach ((array) ($matched['i'] ?? []) as $intParam) {
        if (isset($req['params'][$intParam]) && preg_match('/\A-?\d+\z/', (string) $req['params'][$intParam]) !== 1) {
            return 'BLOCK';
        }
    }

    // Verify preconditions before exempting complex payloads
    $flags = (int) ($matched['f'] ?? 0);
    if (($flags & 0x03F) !== 0 && !empty($req['has_builder_markup'])) {
        $reqCap    = !empty($matched['c']);
        $reqNonce  = !empty($matched['n']);
        $capOk     = !$reqCap || !empty($req['has_cap']);
        $nonceOk   = !$reqNonce || !empty($req['has_nonce']);
        $webhookOk = !empty($matched['w']) && !empty($req['has_webhook_sig']);
        if (($capOk && $nonceOk) || $webhookOk) {
            return 'ALLOW';
        }
        return 'BLOCK';
    }

    if (!empty($matched['w']) && !empty($req['has_webhook_sig']) && empty($req['has_sqli'])) {
        return 'ALLOW';
    }

    return $req['has_sqli'] ? 'BLOCK' : 'ALLOW';
};

$cases = [
    ['canon' => 'plugin:elementor-pro', 'label' => 'Elementor Pro authenticated save_builder with SVG/CSS JSON', 'req' => ['active' => true, 'kind' => 'ajax_priv', 'route' => 'elementor_ajax', 'has_cap' => true, 'has_nonce' => true, 'has_builder_markup' => true, 'has_xss_or_svg_or_sqli' => true, 'has_sqli' => false, 'params' => ['editor_post_id' => '42']], 'expect' => 'ALLOW'],
    ['canon' => 'plugin:elementor-pro', 'label' => 'Elementor Pro unauthenticated elementor_ajax SVG payload (exploit)', 'req' => ['active' => true, 'kind' => 'ajax_priv', 'route' => 'elementor_ajax', 'has_cap' => false, 'has_nonce' => false, 'has_builder_markup' => true, 'has_xss_or_svg_or_sqli' => true, 'has_sqli' => false, 'params' => ['editor_post_id' => '42']], 'expect' => 'BLOCK'],
    ['canon' => 'plugin:elementor-pro', 'label' => 'Elementor Pro SQLi in int_only param editor_post_id', 'req' => ['active' => true, 'kind' => 'ajax_priv', 'route' => 'elementor_ajax', 'has_cap' => true, 'has_nonce' => true, 'has_builder_markup' => true, 'has_xss_or_svg_or_sqli' => true, 'has_sqli' => true, 'params' => ['editor_post_id' => '42 UNION SELECT 1']], 'expect' => 'BLOCK'],
    ['canon' => 'plugin:elementor', 'label' => 'Elementor REST /elementor/v1/documents save', 'req' => ['active' => true, 'kind' => 'rest_route', 'route' => '/elementor/v1/documents/15', 'has_cap' => true, 'has_nonce' => true, 'has_builder_markup' => true, 'has_xss_or_svg_or_sqli' => true, 'has_sqli' => false, 'params' => ['id' => '15']], 'expect' => 'ALLOW'],
    ['canon' => 'plugin:woocommerce', 'label' => 'WooCommerce Stripe HMAC webhook', 'req' => ['active' => true, 'kind' => 'wc_api', 'route' => 'wc_gateway_stripe', 'has_webhook_sig' => true, 'has_builder_markup' => true, 'has_xss_or_svg_or_sqli' => false, 'has_sqli' => false, 'params' => []], 'expect' => 'ALLOW'],
    ['canon' => 'plugin:divi-builder', 'label' => 'Divi Builder et_fb_ajax_save with nonce+cap', 'req' => ['active' => true, 'kind' => 'ajax_priv', 'route' => 'et_fb_ajax_save', 'has_cap' => true, 'has_nonce' => true, 'has_builder_markup' => true, 'has_xss_or_svg_or_sqli' => true, 'has_sqli' => false, 'params' => ['et_post_id' => '108']], 'expect' => 'ALLOW'],
    ['canon' => 'theme:bricks', 'label' => 'Bricks Builder bricks_save_post with nonce+cap', 'req' => ['active' => true, 'kind' => 'ajax_priv', 'route' => 'bricks_save_post', 'has_cap' => true, 'has_nonce' => true, 'has_builder_markup' => true, 'has_xss_or_svg_or_sqli' => true, 'has_sqli' => false, 'params' => ['postId' => '99']], 'expect' => 'ALLOW'],
    ['canon' => 'plugin:wpforms', 'label' => 'WPForms wpforms_update_form_template SQLi attempt on form_id', 'req' => ['active' => true, 'kind' => 'ajax_priv', 'route' => 'wpforms_update_form_template', 'has_cap' => true, 'has_nonce' => true, 'has_builder_markup' => false, 'has_xss_or_svg_or_sqli' => true, 'has_sqli' => true, 'params' => ['form_id' => '1 OR 1=1']], 'expect' => 'BLOCK'],
    ['canon' => 'plugin:duplicator-pro', 'label' => 'Duplicator Pro chunked package worker', 'req' => ['active' => true, 'kind' => 'ajax_priv', 'route' => 'duplicator_pro_process_worker', 'has_cap' => true, 'has_nonce' => true, 'has_builder_markup' => true, 'has_xss_or_svg_or_sqli' => true, 'has_sqli' => false, 'params' => ['package_id' => '7']], 'expect' => 'ALLOW'],
    ['canon' => 'theme:porto', 'label' => 'Porto porto_blog-like integer param injection block', 'req' => ['active' => true, 'kind' => 'ajax_nopriv', 'route' => 'porto_blog-like', 'has_cap' => false, 'has_nonce' => true, 'has_builder_markup' => false, 'has_xss_or_svg_or_sqli' => true, 'has_sqli' => true, 'params' => ['blog_id' => '1/**/UNION/**/SELECT/**/1']], 'expect' => 'BLOCK'],
    ['canon' => 'plugin:wpcode-premium', 'label' => 'WPCode Pro manage_options snippet save with HTML/JS', 'req' => ['active' => true, 'kind' => 'ajax_priv', 'route' => 'wpcode_save_snippet', 'has_cap' => true, 'has_nonce' => true, 'has_builder_markup' => true, 'has_xss_or_svg_or_sqli' => true, 'has_sqli' => false, 'params' => ['snippet_id' => '5']], 'expect' => 'ALLOW'],
];

$passed = 0;
foreach ($cases as $idx => $c) {
    $contract = $lookup($c['canon']);
    $got      = $evaluateContractDecision($contract, $c['req']);
    if ($got !== $c['expect'] || $contract === null) {
        fwrite(STDERR, sprintf("FAIL #%d [%s]: contract=%s expect=%s got=%s\n", $idx + 1, $c['label'], $contract ? 'found' : 'NULL', $c['expect'], $got));
        exit(1);
    }
    $passed++;
}

fwrite(STDOUT, sprintf(
    "[wcp-caf-replay-verify] PASS: Ed25519 verified (%d WCPCAF1 entries, %.2f KB, epoch=%d) | Replay assertions=%d/%d passed\n",
    $n,
    strlen($bin) / 1024.0,
    (int) ($hdr['epoch'] ?? 0),
    $passed,
    count($cases)
));
exit(0);
