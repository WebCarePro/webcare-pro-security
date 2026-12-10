#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * WebCare Pro Security & Firewall (v0.0.1) — Phase 2 CAF Rule Synthesizer & WCPCAF1 Compiler
 *
 * Synthesizes mined AST behavioral contracts from `/opt/wcp-lab/warehouse/catalog.sqlite`
 * (`package_behaviors` + `route_genomes`) into capability-gated, zero-FP CAF contracts:
 *   1. Enforces strict capability + nonce / webhook-HMAC preconditions on complex payloads.
 *   2. Supplements dynamic OOP frameworks (Elementor/Pro, WooCommerce, Divi, Bricks, FluentCRM, Duplicator Pro)
 *      whose handlers are wired via loop/factory registrations.
 *   3. Emits `/opt/wcp-lab/warehouse/caf-synthesized.json` (used by `wcp-shard-compiler.php` for TLV 0x03).
 *   4. Compiles & Ed25519-signs `WCPCAF1\0` offline behavior pack (`caf-behavior-pack.dat` + `.sig`)
 *      covering all commercial packages + Top 2,000 WP.org packages for Strict Local Mode.
 *
 * Format (`WCPCAF1\0`):
 *   - 32-byte header: "WCPCAF1\0" (8B) + uint16 ver=1 + uint16 reserved=0 + uint32 count N + uint32 epoch + uint64 generated_at + 4B pad
 *   - N * 24-byte sorted directory: [id_key128 (16B) | offset (uint32 BE) | length (uint32 BE)]
 *   - Concatenated compact JSON contract records
 *   - Detached Ed25519 signature `.sig` (128 lowercase hex chars)
 *
 * Author: Mir Alamin (WebCare Pro)
 */

require_once __DIR__ . '/WcpLabCommon.php';

const WCPCAF_MAGIC        = "WCPCAF1\0";
const WCPCAF_HEADER_BYTES = 32;
const WCPCAF_DIR_BYTES    = 24;

$opts          = WcpLabCommon::parseArgs($argv);
$warehousePath = (string) ($opts['warehouse'] ?? '/opt/wcp-lab/warehouse/catalog.sqlite');
$synOut        = (string) ($opts['syn-out'] ?? '/opt/wcp-lab/warehouse/caf-synthesized.json');
$packOut       = (string) ($opts['pack-out'] ?? dirname(__DIR__, 2) . '/intelligence/caf-behavior-pack.dat');
$secretFile    = (string) ($opts['sign-key-file'] ?? $opts['secret-key'] ?? '/opt/wcp-lab/keys/ecosystem-ed25519.secret');
$epoch         = max(1, (int) ($opts['epoch'] ?? (int) gmdate('Ymd') . '01'));
$topWporgLimit = max(500, min(5000, (int) ($opts['top-wporg'] ?? 2000)));

$t0  = microtime(true);
$pdo = WcpLabCommon::openWarehouse($warehousePath);

$sql = <<<'SQL'
SELECT p.package_id, p.component_type, p.slug, p.canonical_id, p.source_origin, p.active_installs,
       pb.ecosystem_tags, pb.capabilities_json, pb.nonce_actions_json, pb.payload_flags,
       pb.complex_routes, pb.cron_hooks_json, pb.option_keys_json, pb.serialized_classes, pb.confidence
FROM packages p
JOIN package_behaviors pb ON pb.package_id = p.package_id
ORDER BY (CASE WHEN p.source_origin = 'commercial' THEN 1 ELSE 0 END) DESC,
         p.active_installs DESC,
         p.package_id ASC
SQL;

$rows        = $pdo->query($sql)->fetchAll();
$supplements = buildDynamicFrameworkSupplements();
$contracts   = [];

$ecosMap = [
    'page_builder'     => 0x01,
    'commerce'         => 0x02,
    'forms'            => 0x04,
    'lms_membership'   => 0x08,
    'community_forum'  => 0x10,
    'seo_marketing'    => 0x20,
    'email_smtp'       => 0x40,
    'backup_migration' => 0x80,
];

$genericClassBlacklist = array_flip([
    'main', 'core', 'admin', 'plugin', 'theme', 'loader', 'init', 'utils', 'helper',
    'helpers', 'settings', 'options', 'base', 'abstract', 'module', 'handler',
    'ajax', 'rest', 'api', 'controller', 'model', 'view', 'assets', 'scripts',
    'deactivator', 'activator', 'uninstaller', 'i18n', 'install', 'installer',
    'upgrade', 'upgrader', 'widget', 'shortcode', 'blocks', 'block', 'post',
    'customizer', 'frontend', 'public', 'notices', 'notice', 'logger', 'cache',
]);

foreach ($rows as $row) {
    $canon   = strtolower((string) $row['canonical_id']);
    $slug    = strtolower((string) $row['slug']);
    $source  = (string) $row['source_origin'];
    $installs= (int) $row['active_installs'];

    $ecosList = json_decode((string) $row['ecosystem_tags'], true) ?: [];
    $ecoMask  = 0;
    foreach ($ecosList as $eTag) {
        $ecoMask |= ($ecosMap[$eTag] ?? 0);
    }

    $caps    = array_values(array_slice(json_decode((string) $row['capabilities_json'], true) ?: [], 0, 12));
    $nonces  = array_values(array_slice(json_decode((string) $row['nonce_actions_json'], true) ?: [], 0, 16));
    $cRoutes = json_decode((string) $row['complex_routes'], true) ?: [];
    $crons   = array_values(array_filter(
        json_decode((string) $row['cron_hooks_json'], true) ?: [],
        static fn($h): bool => is_string($h) && strlen($h) >= 6 && !in_array($h, ['hourly', 'daily', 'twicedaily', 'weekly', 'monthly'], true)
    ));
    $classesRaw = json_decode((string) $row['serialized_classes'], true) ?: [];
    $safeClasses = [];
    foreach ($classesRaw as $cls) {
        if (!is_string($cls)) {
            continue;
        }
        $low = strtolower($cls);
        if (strlen($cls) < 6 || isset($genericClassBlacklist[$low])) {
            continue;
        }
        if (str_contains($cls, '_') || preg_match('/^[A-Z][a-z]+[A-Z]/', $cls) === 1) {
            $safeClasses[] = $cls;
        }
        if (count($safeClasses) >= 12) {
            break;
        }
    }

    // Merge dynamic OOP framework supplement rules when applicable
    if (isset($supplements[$canon])) {
        $sup     = $supplements[$canon];
        $ecoMask |= (int) ($sup['eco_mask'] ?? 0);
        $nonces  = array_values(array_unique(array_merge($nonces, $sup['nonces'] ?? [])));
        $cRoutes = mergeSupplementRoutes($cRoutes, $sup['routes'] ?? []);
    }

    $synthesizedRoutes = [];
    $mergedByKey = [];
    foreach ($cRoutes as $r) {
        if (!is_array($r) || empty($r['key'])) {
            continue;
        }
        $kind = (string) ($r['kind'] ?? 'ajax_priv');
        $rKey = strtolower((string) $r['key']);
        $dk   = $kind . '|' . $rKey;
        if (!isset($mergedByKey[$dk])) {
            $mergedByKey[$dk] = $r;
        }
    }
    // Prioritize routes carrying rich payload flags, webhooks, or typed params before plain utility endpoints
    uasort($mergedByKey, static function (array $a, array $b): int {
        $sa = (((int) ($a['payload_flags'] ?? 0) & 0x1FF) !== 0 ? 100 : 0)
            + (!empty($a['webhook']) ? 80 : 0)
            + (!empty($a['int_params']) || !empty($a['slug_params']) ? 40 : 0)
            + (!empty($a['requires_cap']) ? 20 : 0);
        $sb = (((int) ($b['payload_flags'] ?? 0) & 0x1FF) !== 0 ? 100 : 0)
            + (!empty($b['webhook']) ? 80 : 0)
            + (!empty($b['int_params']) || !empty($b['slug_params']) ? 40 : 0)
            + (!empty($b['requires_cap']) ? 20 : 0);
        return $sb <=> $sa;
    });

    foreach ($mergedByKey as $r) {
        $kind     = (string) ($r['kind'] ?? 'ajax_priv');
        $pFlags   = (int) ($r['payload_flags'] ?? 0);
        $reqCap   = !empty($r['requires_cap']) ? 1 : 0;
        $reqNonce = !empty($r['requires_nonce']) ? 1 : 0;
        $capList  = array_values(array_slice((array) ($r['cap_names'] ?? []), 0, 4));
        $webhooks = array_values(array_slice((array) ($r['webhook'] ?? []), 0, 4));
        $intP     = array_values(array_slice((array) ($r['int_params'] ?? []), 0, 8));
        $slugP    = array_values(array_slice((array) ($r['slug_params'] ?? []), 0, 8));

        // Security invariant: complex authoring payload exemptions (0x03F: HTML/CSS/SVG/JSON/SER/EMAIL/SNIPPET/SQL_UI)
        // are ONLY emitted when the route enforces capability or authenticated privilege or verified webhook HMAC.
        $isPrivSurface = in_array($kind, ['ajax_priv', 'admin_post_priv'], true) || $reqCap === 1;
        $isWebhook     = !empty($webhooks) || ($pFlags & 0x100) !== 0 || $kind === 'wc_api';
        $safeFlags     = $pFlags;
        if (!$isPrivSurface && !$isWebhook) {
            $safeFlags &= ~(0x001 | 0x002 | 0x004 | 0x008 | 0x010 | 0x020);
        }

        if ($safeFlags === 0 && empty($intP) && empty($slugP) && empty($webhooks) && $reqNonce === 0) {
            continue;
        }
        // Drop low-signal admin notices/dismiss routes that have no rich payload, no typed params, and no webhooks
        $richOrSecurityFlags = $safeFlags & 0x1FF;
        if ($richOrSecurityFlags === 0 && empty($intP) && empty($slugP) && empty($webhooks)) {
            continue;
        }

        $entry = [
            'k' => $kind,
            'r' => strtolower((string) $r['key']),
        ];
        if ($reqCap === 1) {
            $entry['c'] = !empty($capList) ? $capList : ['edit_posts'];
        } elseif ($kind === 'ajax_priv' || $kind === 'admin_post_priv') {
            $entry['c'] = ['read'];
        }
        if ($reqNonce === 1) {
            $entry['n'] = 1;
        }
        if ($safeFlags !== 0) {
            $entry['f'] = $safeFlags;
        }
        if (!empty($r['fields']) && is_array($r['fields'])) {
            $entry['p'] = array_values(array_slice($r['fields'], 0, 6));
        }
        if (!empty($webhooks)) {
            $entry['w'] = $webhooks;
        }
        if (!empty($intP)) {
            $entry['i'] = $intP;
        }
        if (!empty($slugP)) {
            $entry['s'] = $slugP;
        }
        $synthesizedRoutes[] = $entry;
        if (count($synthesizedRoutes) >= 20) {
            break;
        }
    }

    $contract = [
        'canon'    => $canon,
        'source'   => $source,
        'installs' => $installs,
        'eco'      => $ecoMask,
        'flags'    => (int) $row['payload_flags'],
        'caps'     => array_values(array_slice($caps, 0, 8)),
        'nonces'   => array_values(array_slice($nonces, 0, 12)),
        'crons'    => array_values(array_slice($crons, 0, 12)),
        'classes'  => $safeClasses,
        'routes'   => $synthesizedRoutes,
    ];

    $contracts[$canon] = $contract;
}

// 1. Write full synthesized dictionary for shard compiler TLV 0x03
$synDir = dirname($synOut);
if (!is_dir($synDir)) {
    mkdir($synDir, 0755, true);
}
file_put_contents($synOut, json_encode([
    'epoch'        => $epoch,
    'generated_at' => gmdate('c'),
    'count'        => count($contracts),
    'contracts'    => $contracts,
], JSON_UNESCAPED_SLASHES));

// 2. Build offline Tier-A WCPCAF1\0 binary pack (All commercial + Top N WP.org with active signals)
$packCandidates = [];
$commCount      = 0;
$wporgCount     = 0;
foreach ($contracts as $canon => $c) {
    $hasSignals = !empty($c['routes']) || !empty($c['nonces']) || !empty($c['crons']) || $c['eco'] > 0;
    if (!$hasSignals) {
        continue;
    }
    if ($c['source'] === 'commercial') {
        $packCandidates[$canon] = $c;
        $commCount++;
    } elseif ($wporgCount < $topWporgLimit) {
        $packCandidates[$canon] = $c;
        $wporgCount++;
    }
}

$records = [];
foreach ($packCandidates as $canon => $c) {
    $compact = [
        'e' => $c['eco'],
        'f' => $c['flags'],
    ];
    if (!empty($c['nonces'])) {
        $compact['n'] = $c['nonces'];
    }
    if (!empty($c['crons'])) {
        $compact['c'] = $c['crons'];
    }
    if (!empty($c['classes'])) {
        $compact['x'] = $c['classes'];
    }
    if (!empty($c['routes'])) {
        $compact['r'] = $c['routes'];
    }
    $json = json_encode($compact, JSON_UNESCAPED_SLASHES);
    if (!is_string($json) || $json === '') {
        continue;
    }
    $records[] = [
        'id_key128' => substr(hash('sha256', $canon, true), 0, 16),
        'payload'   => $json,
    ];
}

usort($records, static fn(array $a, array $b): int => strcmp($a['id_key128'], $b['id_key128']));

$count      = count($records);
$dirBytes   = '';
$bodyBytes  = '';
$bodyStart  = WCPCAF_HEADER_BYTES + ($count * WCPCAF_DIR_BYTES);
$cursorOff  = $bodyStart;

foreach ($records as $rec) {
    $pLen       = strlen($rec['payload']);
    $dirBytes  .= $rec['id_key128'] . pack('NN', $cursorOff, $pLen);
    $bodyBytes .= $rec['payload'];
    $cursorOff += $pLen;
}

$header = WCPCAF_MAGIC . pack('nnNNJN', 1, 0, $count, $epoch, time(), 0);
$bin    = $header . $dirBytes . $bodyBytes;

$packDir = dirname($packOut);
if (!is_dir($packDir)) {
    mkdir($packDir, 0755, true);
}
file_put_contents($packOut, $bin);

$secretKey = WcpLabCommon::loadEd25519SecretKey($secretFile);
$sigHex    = bin2hex(sodium_crypto_sign_detached($bin, $secretKey));
file_put_contents($packOut . '.sig', $sigHex . "\n");

fwrite(STDOUT, sprintf(
    "[wcp-caf-synthesizer] DONE in %.2fs | Synthesized=%d contracts | WCPCAF1=%d pkgs (commercial=%d, wporg=%d, size=%.2f KB) -> %s (+ .sig)\n",
    microtime(true) - $t0,
    count($contracts),
    $count,
    $commCount,
    $wporgCount,
    strlen($bin) / 1024.0,
    $packOut
));
exit(0);

/**
 * Supplement dynamic OOP plugin/theme architectures where AJAX/REST dispatchers are wired via factory loops.
 *
 * @return array<string, array<string, mixed>>
 */
function buildDynamicFrameworkSupplements(): array {
    return [
        'plugin:elementor' => [
            'eco_mask' => 0x01,
            'nonces'   => ['elementor_ajax', 'elementor_preview', 'wp_rest'],
            'routes'   => [
                [
                    'kind'           => 'ajax_priv',
                    'key'            => 'elementor_ajax',
                    'requires_cap'   => 1,
                    'cap_names'      => ['edit_posts'],
                    'requires_nonce' => 1,
                    'payload_flags'  => 0x001 | 0x002 | 0x008 | 0x200,
                    'fields'         => ['actions', '_nonce'],
                    'int_params'     => ['editor_post_id'],
                    'slug_params'    => [],
                ],
                [
                    'kind'           => 'rest_route',
                    'key'            => '/elementor/v1/',
                    'requires_cap'   => 1,
                    'cap_names'      => ['edit_posts'],
                    'requires_nonce' => 1,
                    'payload_flags'  => 0x001 | 0x002 | 0x200,
                    'fields'         => ['elements', 'settings'],
                    'int_params'     => ['id'],
                    'slug_params'    => [],
                ],
            ],
        ],
        'plugin:elementor-pro' => [
            'eco_mask' => 0x01 | 0x02 | 0x04,
            'nonces'   => ['elementor_ajax', 'elementor_pro_forms_send_form', 'wp_rest'],
            'routes'   => [
                [
                    'kind'           => 'ajax_priv',
                    'key'            => 'elementor_ajax',
                    'requires_cap'   => 1,
                    'cap_names'      => ['edit_posts'],
                    'requires_nonce' => 1,
                    'payload_flags'  => 0x001 | 0x002 | 0x008 | 0x200,
                    'fields'         => ['actions', 'data', '_nonce'],
                    'int_params'     => ['editor_post_id'],
                    'slug_params'    => [],
                ],
                [
                    'kind'           => 'ajax_nopriv',
                    'key'            => 'elementor_pro_forms_send_form',
                    'requires_cap'   => 0,
                    'cap_names'      => [],
                    'requires_nonce' => 1,
                    'payload_flags'  => 0,
                    'fields'         => ['form_fields'],
                    'int_params'     => ['post_id'],
                    'slug_params'    => ['form_id'],
                ],
            ],
        ],
        'plugin:woocommerce' => [
            'eco_mask' => 0x02,
            'nonces'   => ['woocommerce-process_checkout', 'woocommerce-cart', 'wp_rest', 'wc_store_api'],
            'routes'   => [
                [
                    'kind'           => 'wc_ajax',
                    'key'            => 'update_order_review',
                    'requires_cap'   => 0,
                    'cap_names'      => [],
                    'requires_nonce' => 1,
                    'payload_flags'  => 0x002 | 0x004,
                    'fields'         => ['post_data'],
                    'int_params'     => [],
                    'slug_params'    => ['payment_method'],
                ],
                [
                    'kind'           => 'wc_ajax',
                    'key'            => 'checkout',
                    'requires_cap'   => 0,
                    'cap_names'      => [],
                    'requires_nonce' => 1,
                    'payload_flags'  => 0x002,
                    'fields'         => [],
                    'int_params'     => [],
                    'slug_params'    => ['payment_method'],
                ],
                [
                    'kind'           => 'rest_route',
                    'key'            => '/wc/store/v1/',
                    'requires_cap'   => 0,
                    'cap_names'      => [],
                    'requires_nonce' => 0,
                    'payload_flags'  => 0x002,
                    'fields'         => ['payment_data', 'billing_address', 'shipping_address'],
                    'int_params'     => [],
                    'slug_params'    => ['payment_method'],
                ],
                [
                    'kind'           => 'wc_api',
                    'key'            => 'wc_gateway_stripe',
                    'requires_cap'   => 0,
                    'cap_names'      => [],
                    'requires_nonce' => 0,
                    'payload_flags'  => 0x100 | 0x002,
                    'webhook'        => ['x-stripe-signature'],
                    'int_params'     => [],
                    'slug_params'    => [],
                ],
            ],
        ],
        'plugin:divi-builder' => [
            'eco_mask' => 0x01,
            'nonces'   => ['et_fb_nonce', 'et_builder_load_layout'],
            'routes'   => [
                [
                    'kind'           => 'ajax_priv',
                    'key'            => 'et_fb_ajax_save',
                    'requires_cap'   => 1,
                    'cap_names'      => ['edit_posts'],
                    'requires_nonce' => 1,
                    'payload_flags'  => 0x001 | 0x002 | 0x200,
                    'fields'         => ['modules', 'preferences'],
                    'int_params'     => ['et_post_id'],
                    'slug_params'    => [],
                ],
            ],
        ],
        'theme:bricks' => [
            'eco_mask' => 0x01 | 0x02,
            'nonces'   => ['bricks-nonce', 'bricks-nonce-builder'],
            'routes'   => [
                [
                    'kind'           => 'ajax_priv',
                    'key'            => 'bricks_save_post',
                    'requires_cap'   => 1,
                    'cap_names'      => ['edit_posts'],
                    'requires_nonce' => 1,
                    'payload_flags'  => 0x001 | 0x002 | 0x200,
                    'fields'         => ['elements', 'pageSettings', 'globalClasses'],
                    'int_params'     => ['postId'],
                    'slug_params'    => [],
                ],
            ],
        ],
        'plugin:fluent-crm' => [
            'eco_mask' => 0x20 | 0x40,
            'nonces'   => ['fluentcrm_admin_nonce', 'wp_rest'],
            'routes'   => [
                [
                    'kind'           => 'rest_route',
                    'key'            => '/fluent-crm/v2/',
                    'requires_cap'   => 1,
                    'cap_names'      => ['manage_options'],
                    'requires_nonce' => 1,
                    'payload_flags'  => 0x001 | 0x002 | 0x008 | 0x200,
                    'fields'         => ['email_body', 'settings'],
                    'int_params'     => ['id'],
                    'slug_params'    => [],
                ],
            ],
        ],
        'plugin:wpcode-premium' => [
            'eco_mask' => 0x20,
            'nonces'   => ['wpcode_admin', 'wp_rest'],
            'routes'   => [
                [
                    'kind'           => 'ajax_priv',
                    'key'            => 'wpcode_save_snippet',
                    'requires_cap'   => 1,
                    'cap_names'      => ['manage_options', 'unfiltered_html'],
                    'requires_nonce' => 1,
                    'payload_flags'  => 0x001 | 0x010 | 0x200,
                    'fields'         => ['code', 'snippet_code'],
                    'int_params'     => ['snippet_id'],
                    'slug_params'    => [],
                ],
            ],
        ],
        'plugin:duplicator-pro' => [
            'eco_mask' => 0x80,
            'nonces'   => ['duplicator_pro_nonce'],
            'routes'   => [
                [
                    'kind'           => 'ajax_priv',
                    'key'            => 'duplicator_pro_process_worker',
                    'requires_cap'   => 1,
                    'cap_names'      => ['manage_options'],
                    'requires_nonce' => 1,
                    'payload_flags'  => 0x002 | 0x040 | 0x080 | 0x200,
                    'fields'         => ['package_id'],
                    'int_params'     => ['package_id'],
                    'slug_params'    => [],
                ],
            ],
        ],
    ];
}

function mergeSupplementRoutes(array $existing, array $extras): array {
    $map = [];
    foreach ($existing as $r) {
        if (is_array($r) && !empty($r['kind']) && !empty($r['key'])) {
            $map[strtolower((string) $r['kind']) . '|' . strtolower((string) $r['key'])] = $r;
        }
    }
    foreach (array_reverse($extras) as $ex) {
        $dk = strtolower((string) $ex['kind']) . '|' . strtolower((string) $ex['key']);
        if (isset($map[$dk])) {
            $merged = $map[$dk];
            $merged['payload_flags']  = (int) ($merged['payload_flags'] ?? 0) | (int) ($ex['payload_flags'] ?? 0);
            $merged['requires_cap']   = max((int) ($merged['requires_cap'] ?? 0), (int) ($ex['requires_cap'] ?? 0));
            $merged['requires_nonce'] = max((int) ($merged['requires_nonce'] ?? 0), (int) ($ex['requires_nonce'] ?? 0));
            $merged['cap_names']      = array_values(array_unique(array_merge((array) ($merged['cap_names'] ?? []), (array) ($ex['cap_names'] ?? []))));
            $merged['fields']         = array_values(array_unique(array_merge((array) ($merged['fields'] ?? []), (array) ($ex['fields'] ?? []))));
            $merged['int_params']     = array_values(array_unique(array_merge((array) ($merged['int_params'] ?? []), (array) ($ex['int_params'] ?? []))));
            $merged['slug_params']    = array_values(array_unique(array_merge((array) ($merged['slug_params'] ?? []), (array) ($ex['slug_params'] ?? []))));
            if (!empty($ex['webhook'])) {
                $merged['webhook'] = array_values(array_unique(array_merge((array) ($merged['webhook'] ?? []), (array) ($ex['webhook'] ?? []))));
            }
            unset($map[$dk]);
            $map = [$dk => $merged] + $map;
        } else {
            $map = [$dk => $ex] + $map;
        }
    }
    return array_values($map);
}
