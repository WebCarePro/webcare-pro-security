#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * WebCare Pro Security & Firewall (v0.0.1) — 50K Static AST WAF Route Genome Miner
 *
 * Walks harvested plugin & theme PHP ASTs across the lab warehouse, extracts `wp_ajax_*`,
 * `wp_ajax_nopriv_*`, `admin_post_nopriv_*`, and `register_rest_route()` contracts,
 * classifies `int_only_params` and `slug_only_params`, populates `route_genomes` in
 * `catalog.sqlite`, and writes unguarded nopriv sink candidates to
 * `/opt/wcp-lab/reports/0day-route-candidates.ndjson`.
 *
 * Author: Mir Alamin (WebCare Pro)
 */

require_once __DIR__ . '/WcpLabCommon.php';

$opts           = WcpLabCommon::parseArgs($argv);
$warehousePath  = (string) ($opts['warehouse'] ?? '/opt/wcp-lab/warehouse/catalog.sqlite');
$localDirs      = (string) ($opts['local-dirs'] ?? '/opt/wcp-lab/corpus');
$commercialZips = (string) ($opts['commercial-zips'] ?? '/opt/wcp-lab/corpus-premium-gpl');
$reportOut      = (string) ($opts['report-out'] ?? '/opt/wcp-lab/reports/0day-route-candidates.ndjson');

$t0  = microtime(true);
$pdo = WcpLabCommon::openWarehouse($warehousePath);

$pkgRows = $pdo->query('SELECT package_id, component_type, slug, source_origin FROM packages')->fetchAll();
$pkgByCanon = [];
foreach ($pkgRows as $row) {
    $pkgByCanon[$row['component_type'] . ':' . $row['slug']] = (int) $row['package_id'];
}

$pdo->exec('DELETE FROM route_genomes');

$stmtIns = $pdo->prepare(<<<'SQL'
INSERT INTO route_genomes (
    package_id, version_mask, surface_kind, route_key, http_methods_mask,
    requires_cap, requires_nonce, int_only_params, slug_only_params, dangerous_sink
) VALUES (
    :pid, :mask, :kind, :rkey, :mmask, :rcap, :rnonce, :intp, :slugp, :sink
)
SQL);

$repDir = dirname($reportOut);
if (!is_dir($repDir)) {
    mkdir($repDir, 0755, true);
}
$repFp = fopen($reportOut, 'wb');

$totalRoutes = 0;
$zeroDayCand = 0;

$pdo->beginTransaction();

// 1. Mine extracted local corpus directories
if ($localDirs !== '' && is_dir($localDirs)) {
    foreach (['plugins' => 'plugin', 'themes' => 'theme'] as $sub => $ctype) {
        $base = rtrim($localDirs, '/') . '/' . $sub;
        if (!is_dir($base)) {
            continue;
        }
        foreach (scandir($base) ?: [] as $slug) {
            if ($slug === '.' || $slug === '..') {
                continue;
            }
            $canon = $ctype . ':' . strtolower($slug);
            $pid   = $pkgByCanon[$canon] ?? 0;
            if ($pid <= 0) {
                continue;
            }
            $dir = $base . '/' . $slug;
            if (!is_dir($dir)) {
                continue;
            }
            $routes = minePackageDirectory($dir);
            foreach ($routes as $rg) {
                $stmtIns->execute([
                    ':pid'    => $pid,
                    ':mask'   => 0xFFFF,
                    ':kind'   => $rg['surface_kind'],
                    ':rkey'   => $rg['route_key'],
                    ':mmask'  => $rg['http_methods_mask'],
                    ':rcap'   => $rg['requires_cap'],
                    ':rnonce' => $rg['requires_nonce'],
                    ':intp'   => json_encode($rg['int_only_params'], JSON_UNESCAPED_SLASHES),
                    ':slugp'  => json_encode($rg['slug_only_params'], JSON_UNESCAPED_SLASHES),
                    ':sink'   => $rg['dangerous_sink'],
                ]);
                $totalRoutes++;
                if ($rg['dangerous_sink'] !== null && is_resource($repFp)) {
                    $zeroDayCand++;
                    fwrite($repFp, json_encode(array_merge(['package' => $canon], $rg), JSON_UNESCAPED_SLASHES) . "\n");
                }
            }
        }
    }
}

// 2. Mine commercial ZIP archives in RAM
if ($commercialZips !== '' && is_dir($commercialZips) && class_exists('\ZipArchive')) {
    foreach (glob(rtrim($commercialZips, '/') . '/*.zip') ?: [] as $zipPath) {
        $baseLow = strtolower(basename($zipPath));
        if (str_starts_with($baseLow, 'unzip-first-')) {
            continue;
        }
        $zip = new \ZipArchive();
        if ($zip->open($zipPath) !== true) {
            continue;
        }
        $top = '';
        if ($zip->numFiles > 0) {
            $first = str_replace('\\', '/', (string) $zip->getNameIndex(0));
            $top   = strtolower(explode('/', ltrim($first, '/'), 2)[0]);
        }
        $pid   = $pkgByCanon['plugin:' . $top] ?? ($pkgByCanon['theme:' . $top] ?? 0);
        $canon = isset($pkgByCanon['plugin:' . $top]) ? ('plugin:' . $top) : ('theme:' . $top);
        if ($pid > 0) {
            $routes = minePackageZip($zip);
            foreach ($routes as $rg) {
                $stmtIns->execute([
                    ':pid'    => $pid,
                    ':mask'   => 0xFFFF,
                    ':kind'   => $rg['surface_kind'],
                    ':rkey'   => $rg['route_key'],
                    ':mmask'  => $rg['http_methods_mask'],
                    ':rcap'   => $rg['requires_cap'],
                    ':rnonce' => $rg['requires_nonce'],
                    ':intp'   => json_encode($rg['int_only_params'], JSON_UNESCAPED_SLASHES),
                    ':slugp'  => json_encode($rg['slug_only_params'], JSON_UNESCAPED_SLASHES),
                    ':sink'   => $rg['dangerous_sink'],
                ]);
                $totalRoutes++;
                if ($rg['dangerous_sink'] !== null && is_resource($repFp)) {
                    $zeroDayCand++;
                    fwrite($repFp, json_encode(array_merge(['package' => $canon], $rg), JSON_UNESCAPED_SLASHES) . "\n");
                }
            }
        }
        $zip->close();
    }
}

$pdo->commit();
if (is_resource($repFp)) {
    fclose($repFp);
}

fwrite(STDOUT, sprintf(
    "[wcp-route-genome-miner] DONE in %.2fs | Mined %d route contracts | Flagged %d unguarded nopriv sink candidates -> %s\n",
    microtime(true) - $t0,
    $totalRoutes,
    $zeroDayCand,
    $reportOut
));
exit(0);

/**
 * @return list<array<string, mixed>>
 */
function minePackageDirectory(string $dir): array {
    $routes = [];
    $seen   = [];
    try {
        $it = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS)
        );
        foreach ($it as $item) {
            if ($item->isLink() || !$item->isFile()) {
                continue;
            }
            if (strtolower($item->getExtension()) !== 'php' || $item->getSize() > 524288) {
                continue;
            }
            $code = @file_get_contents($item->getPathname());
            if (!is_string($code) || (!str_contains($code, 'wp_ajax_') && !str_contains($code, 'admin_post_nopriv_') && !str_contains($code, 'register_rest_route'))) {
                continue;
            }
            foreach (extractRoutesFromPhpCode($code) as $rg) {
                $dedup = $rg['surface_kind'] . '|' . $rg['route_key'];
                if (!isset($seen[$dedup])) {
                    $seen[$dedup] = true;
                    $routes[]     = $rg;
                }
            }
        }
    } catch (\Throwable $e) {
        return $routes;
    }
    return array_slice($routes, 0, 80);
}

/**
 * @return list<array<string, mixed>>
 */
function minePackageZip(\ZipArchive $zip): array {
    $routes = [];
    $seen   = [];
    for ($i = 0; $i < $zip->numFiles; $i++) {
        $name = (string) $zip->getNameIndex($i);
        if (!str_ends_with(strtolower($name), '.php')) {
            continue;
        }
        $stat = $zip->statIndex($i);
        if (is_array($stat) && (int) ($stat['size'] ?? 0) > 524288) {
            continue;
        }
        $code = $zip->getFromIndex($i);
        if (!is_string($code) || (!str_contains($code, 'wp_ajax_') && !str_contains($code, 'admin_post_nopriv_') && !str_contains($code, 'register_rest_route'))) {
            continue;
        }
        foreach (extractRoutesFromPhpCode($code) as $rg) {
            $dedup = $rg['surface_kind'] . '|' . $rg['route_key'];
            if (!isset($seen[$dedup])) {
                $seen[$dedup] = true;
                $routes[]     = $rg;
            }
        }
    }
    return array_slice($routes, 0, 80);
}

/**
 * Static AST/pattern contract extractor for AJAX, admin_post_nopriv, and REST handlers.
 *
 * @return list<array<string, mixed>>
 */
function extractRoutesFromPhpCode(string $code): array {
    $out = [];

    // 1. AJAX & admin_post hooks
    if (preg_match_all('/add_action\s*\(\s*[\'"](wp_ajax_nopriv_|wp_ajax_|admin_post_nopriv_)([a-zA-Z0-9_\-\.]+)[\'"]\s*,\s*(?:[\'"]([a-zA-Z0-9_\\\\]+)[\'"]|\[\s*[^,\]]+,\s*[\'"]([a-zA-Z0-9_]+)[\'"]\s*\])/i', $code, $m, PREG_SET_ORDER)) {
        foreach ($m as $hit) {
            $prefix = strtolower($hit[1]);
            $action = strtolower($hit[2]);
            $cbName = !empty($hit[4]) ? $hit[4] : (!empty($hit[3]) ? basename(str_replace('\\', '/', $hit[3])) : '');
            $kind   = match ($prefix) {
                'wp_ajax_nopriv_'    => 'ajax_nopriv',
                'admin_post_nopriv_' => 'admin_post_nopriv',
                default              => 'ajax_priv',
            };
            $body = $cbName !== '' ? extractFunctionBodySnippet($code, $cbName) : '';
            $out[] = analyzeHandlerSnippet($kind, $action, 0x03, $body, $kind !== 'ajax_priv');
        }
    }

    // 2. REST routes
    if (preg_match_all('/register_rest_route\s*\(\s*[\'"]([a-zA-Z0-9_\-\/]+)[\'"]\s*,\s*[\'"]([a-zA-Z0-9_\-\/\(\)\?\<\>\\\\\+\[\]\.\^$]+)[\'"]\s*,\s*(\[[\s\S]{1,1200}?\])\s*\)/i', $code, $rm, PREG_SET_ORDER)) {
        foreach ($rm as $hit) {
            $routeKey = strtolower('/' . trim($hit[1], '/') . '/' . ltrim($hit[2], '/'));
            $routeKey = (string) preg_replace('#/+#', '/', $routeKey);
            $argsBlob = $hit[3];
            $isPublic = str_contains($argsBlob, '__return_true');
            $cbName   = '';
            if (preg_match('/[\'"]callback[\'"]\s*=>\s*(?:[\'"]([a-zA-Z0-9_\\\\]+)[\'"]|\[\s*[^,\]]+,\s*[\'"]([a-zA-Z0-9_]+)[\'"]\s*\])/i', $argsBlob, $cm) === 1) {
                $cbName = !empty($cm[2]) ? $cm[2] : basename(str_replace('\\', '/', $cm[1]));
            }
            $body = $cbName !== '' ? extractFunctionBodySnippet($code, $cbName) : $argsBlob;
            $out[] = analyzeHandlerSnippet('rest_route', $routeKey, 0x03, $body, $isPublic);
        }
    }

    return $out;
}

function extractFunctionBodySnippet(string $code, string $fnName): string {
    $q = preg_quote($fnName, '/');
    if (preg_match('/function\s+' . $q . '\s*\([^)]*\)[^{;]*\{/i', $code, $m, PREG_OFFSET_CAPTURE) !== 1) {
        return '';
    }
    $start = (int) $m[0][1];
    return substr($code, $start, 6000);
}

/**
 * @return array<string, mixed>
 */
function analyzeHandlerSnippet(string $kind, string $routeKey, int $methodMask, string $body, bool $isNoprivSurface): array {
    $requiresCap   = (preg_match('/\b(?:current_user_can|is_super_admin|user_can)\s*\(/i', $body) === 1) ? 1 : 0;
    $requiresNonce = (preg_match('/\b(?:check_ajax_referer|check_admin_referer|wp_verify_nonce)\s*\(/i', $body) === 1) ? 1 : 0;

    $intParams  = [];
    $slugParams = [];
    $rawParams  = [];

    if ($body !== '') {
        if (preg_match_all('/(?:absint|intval|\(\s*int\s*\))\s*\(?\s*(?:\$_(?:GET|POST|REQUEST)\s*\[\s*[\'"]([a-zA-Z0-9_\-]+)[\'"]\s*\]|\$[a-zA-Z_][a-zA-Z0-9_]*->get_param\s*\(\s*[\'"]([a-zA-Z0-9_\-]+)[\'"]\s*\))/i', $body, $im, PREG_SET_ORDER)) {
            foreach ($im as $h) {
                $p = strtolower(!empty($h[1]) ? $h[1] : ($h[2] ?? ''));
                if ($p !== '' && $p !== 'action') {
                    $intParams[$p] = true;
                }
            }
        }
        if (preg_match_all('/(?:sanitize_key|sanitize_title)\s*\(\s*(?:wp_unslash\s*\(\s*)?(?:\$_(?:GET|POST|REQUEST)\s*\[\s*[\'"]([a-zA-Z0-9_\-]+)[\'"]\s*\]|\$[a-zA-Z_][a-zA-Z0-9_]*->get_param\s*\(\s*[\'"]([a-zA-Z0-9_\-]+)[\'"]\s*\))/i', $body, $sm, PREG_SET_ORDER)) {
            foreach ($sm as $h) {
                $p = strtolower(!empty($h[1]) ? $h[1] : ($h[2] ?? ''));
                if ($p !== '' && $p !== 'action') {
                    $slugParams[$p] = true;
                }
            }
        }
        // Remove param from int_only if it's also read as raw string/HTML elsewhere in the same handler
        if (preg_match_all('/\$_(?:GET|POST|REQUEST)\s*\[\s*[\'"]([a-zA-Z0-9_\-]+)[\'"]\s*\]/i', $body, $am)) {
            foreach ($am[1] as $ap) {
                $rawParams[strtolower($ap)] = ($rawParams[strtolower($ap)] ?? 0) + 1;
            }
        }
        foreach (array_keys($intParams) as $ip) {
            if (preg_match('/(?:wp_kses|sanitize_text_field|sanitize_textarea_field)\s*\([^;\n]*[\'"]' . preg_quote($ip, '/') . '[\'"]/i', $body) === 1) {
                unset($intParams[$ip]);
            }
        }
    }

    $sink = null;
    if ($isNoprivSurface && $requiresCap === 0 && $body !== '') {
        if (preg_match('/\$wpdb->query\s*\([^;\n]*\$_(?:GET|POST|REQUEST)/i', $body) === 1 && !str_contains($body, '->prepare(')) {
            $sink = 'unprepared_wpdb_query';
        } elseif (preg_match('/\bupdate_option\s*\([^;\n]*\$_(?:GET|POST|REQUEST)/i', $body) === 1) {
            $sink = 'arbitrary_update_option';
        } elseif (preg_match('/\bfile_put_contents\s*\([^;\n]*\$_(?:GET|POST|REQUEST)/i', $body) === 1) {
            $sink = 'arbitrary_file_write';
        } elseif (preg_match('/\bunserialize\s*\([^;\n]*\$_(?:GET|POST|REQUEST)/i', $body) === 1 && !str_contains($body, 'allowed_classes')) {
            $sink = 'unsafe_unserialize';
        } elseif (preg_match('/\b(?:eval|system|exec|passthru|shell_exec)\s*\([^;\n]*\$_(?:GET|POST|REQUEST)/i', $body) === 1) {
            $sink = 'rce_sink';
        }
    }

    return [
        'surface_kind'      => $kind,
        'route_key'         => $routeKey,
        'http_methods_mask' => $methodMask,
        'requires_cap'      => $requiresCap,
        'requires_nonce'    => $requiresNonce,
        'int_only_params'   => array_values(array_keys($intParams)),
        'slug_only_params'  => array_values(array_keys($slugParams)),
        'dangerous_sink'    => $sink,
    ];
}
