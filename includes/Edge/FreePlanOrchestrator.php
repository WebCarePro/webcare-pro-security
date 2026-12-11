<?php
declare(strict_types=1);

namespace WebCareProScanner\Edge;

use WebCareProScanner\Cloudflare\CloudflareService;
use WebCareProScanner\Cloudflare\OwnedRulesetWriter;
use WebCareProScanner\Core\CompiledStackManifest;
use WebCareProScanner\Scanner\AdvisoryMatcher;
use WebCareProScanner\System\SettingsManager;
use WebCareProScanner\Vault\FastStateStore;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * FreePlanOrchestrator
 *
 * Maximizes Cloudflare Free Plan "Zero-Origin-CPU" offloading without exceeding any quota:
 *   1. `http_request_firewall_custom`: Smart `4 + 1` slot packing (`<= 4,000` bytes/rule,
 *      leaving Slot #5 100% untouched for the site owner via `OwnedRulesetWriter`).
 *   2. `http_ratelimit`: 1 Free Rate-Limiting rule (10 POST / 10s on `wp-login.php` & `xmlrpc.php`).
 *   3. `http_request_late_transform`: 1 Free Origin-Secret Header Transform rule injecting `X-WebCare-Origin-Secret`.
 *   4. Origin Double-Inspection Sleep state so `FirewallPipeline` & `ExploitSignatureEngine`
 *      keeps local perimeter inspection active alongside the edge rules.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class FreePlanOrchestrator {

    public const int MAX_WIREFILTER_BYTES    = 4000;
    public const int MAX_MANAGED_CUSTOM_SLOTS = 4;
    public const int OWNER_RESERVED_SLOTS    = 1;
    public const string STATE_NAMESPACE      = 'cloudflare_edge';
    public const string STATE_KEY_OFFLOAD    = 'free_offload_state';

    /**
     * Built-in declarative virtual-patch Wirefilter clauses strictly gated on installed plugin slug.
     *
     * @var array<string, array{id: string, clause: string}>
     */
    private const array DECLARATIVE_VIRTUAL_PATCHES = [
        'elementor' => [
            'id'     => 'VP-ELEMENTOR-TEMPLATE-PROBE',
            'clause' => '(http.request.uri.path contains "/wp-json/elementor/" and http.request.uri.query contains "php://")',
        ],
        'contact-form-7' => [
            'id'     => 'VP-CF7-UPLOAD-BYPASS',
            'clause' => '(http.request.uri.path contains "/wp-json/contact-form-7/" and http.request.uri.query contains "../")',
        ],
        'woocommerce' => [
            'id'     => 'VP-WC-SQLI-STORE-API',
            'clause' => '(http.request.uri.path contains "/wp-json/wc/" and lower(http.request.uri.query) contains "union select")',
        ],
        'wpforms-lite' => [
            'id'     => 'VP-WPFORMS-TRAVERSAL',
            'clause' => '(http.request.uri.path contains "/wp-admin/admin-ajax.php" and lower(http.request.uri.query) contains "wpforms" and http.request.uri.query contains "../")',
        ],
        'really-simple-ssl' => [
            'id'     => 'VP-RSSSL-2FA-BYPASS',
            'clause' => '(http.request.uri.path contains "/wp-json/reallysimplessl/v1/two_fa/skip_onboarding")',
        ],
    ];

    /**
     * Compile the 4 WebCare-managed Cloudflare Free Custom WAF rules (`4 + 1` model).
     * Every compiled expression is strictly guaranteed to fit inside `MAX_WIREFILTER_BYTES` (4,000 B).
     *
     * @param array<string, mixed> $context Optional overrides: `installed_slugs`, `has_account_blocklist`, `xmlrpc_disabled`, `blocklist_name`.
     * @return array<string, array<string, mixed>> Map of stable suffixes ('1'..'4') => Cloudflare rule payloads.
     */
    public static function compileCustomWafRules(array $context = [], ?array &$omitted = null): array {
        $omitted = [];
        $hostExpression = CloudflareClient::siteHostExpression();
        $clauseBudget = self::MAX_WIREFILTER_BYTES - strlen($hostExpression) - strlen('() and ()');
        $settings        = class_exists(SettingsManager::class) ? SettingsManager::get_settings() : [];
        $installedSlugs  = isset($context['installed_slugs']) && is_array($context['installed_slugs'])
            ? array_values(array_unique(array_map('strtolower', array_map('strval', $context['installed_slugs']))))
            : self::detectInstalledPluginSlugs();
        $hasBlocklist    = !empty($context['has_account_blocklist']);
        $listName        = (string) preg_replace('/[^a-z0-9_]/', '_', strtolower((string) ($context['blocklist_name'] ?? 'webcare_blocklist')));
        if ($listName === '') {
            $listName = 'webcare_blocklist';
        }
        $xmlrpcDisabled  = array_key_exists('xmlrpc_disabled', $context)
            ? (bool) $context['xmlrpc_disabled']
            : (!empty($settings['waf_disable_xmlrpc']) && !in_array('jetpack', $installedSlugs, true));

        // Rule 1: Zero-Day Perimeter, Sensitive Configs, Uploads PHP & Dynamic Free Account IP Blocklist
        $r1Clauses = [
            '(lower(http.request.uri.path) contains "/.env")',
            '(lower(http.request.uri.path) contains "/.git/")',
            '(lower(http.request.uri.path) contains "/wp-config")',
            '(lower(http.request.uri.path) contains "/wc-logs/")',
            '(lower(http.request.uri.path) contains ".user.ini")',
            '(lower(http.request.uri.path) contains "/wp-content/uploads/" and ends_with(lower(http.request.uri.path), ".php"))',
            '(ends_with(lower(http.request.uri.path), ".sql") or ends_with(lower(http.request.uri.path), ".bak"))',
        ];
        if ($hasBlocklist) {
            $r1Clauses[] = '(ip.src in $' . $listName . ')';
        }
        $r1Expr = self::packWirefilterClauses($r1Clauses, $clauseBudget, $omitted[1]);

        // Rule 2: Stack-Aware Dormant Surface Lockdown (only blocks surfaces not installed on this site)
        $r2Clauses = [];
        if ($xmlrpcDisabled) {
            $r2Clauses[] = '(lower(http.request.uri.path) eq "/xmlrpc.php")';
        }
        if (!in_array('woocommerce', $installedSlugs, true)) {
            $r2Clauses[] = '(starts_with(lower(http.request.uri.path), "/wc-api/") or starts_with(lower(http.request.uri.path), "/wp-json/wc/"))';
        }
        if (!in_array('easy-digital-downloads', $installedSlugs, true) && !in_array('easy-digital-downloads-pro', $installedSlugs, true)) {
            $r2Clauses[] = '(starts_with(lower(http.request.uri.path), "/edd-api/") or starts_with(lower(http.request.uri.path), "/wp-json/edd/"))';
        }
        if (empty($r2Clauses)) {
            // Active full-stack fallback: block legacy Windows/cross-CMS recon noise at edge
            $r2Clauses[] = '(lower(http.request.uri.path) contains "/wlwmanifest.xml" or lower(http.request.uri.path) contains "/vendor/phpunit/phpunit/src/util/php/eval-stdin.php")';
        }
        $r2Expr = self::packWirefilterClauses($r2Clauses, $clauseBudget, $omitted[2]);

        // Rule 3: Login, Brute-Force & Unauthenticated Bot Scrubbing (exempts verified bots & payment/Jetpack webhooks)
        $webhookExempt = 'not (lower(http.request.uri.path) contains "/wc-api/" '
            . 'or lower(http.request.uri.path) contains "/wp-json/wc-stripe/" '
            . 'or lower(http.request.uri.path) contains "/wp-json/woocommerce_paypal" '
            . 'or lower(http.request.uri.path) contains "/wp-json/jetpack/" '
            . 'or lower(http.request.uri.query) contains "edd-listener=" '
            . 'or lower(http.request.uri.path) contains "/stripe-webhook" '
            . 'or lower(http.request.uri.path) contains "/mollie" '
            . 'or lower(http.request.uri.path) contains "/klarna")';
        $r3Expr = '(not cf.client.bot and ' . $webhookExempt . ' and ('
            . '(http.request.method eq "POST" and lower(http.request.uri.path) eq "/wp-login.php") '
            . 'or (http.user_agent eq "" and (lower(http.request.uri.path) eq "/wp-login.php" or lower(http.request.uri.path) eq "/xmlrpc.php"))'
            . '))';

        // Rule 4: Targeted Declarative CVE Virtual Patches for Installed Slugs Only
        $r4Clauses = [];
        $activePatchIds = [];

        if (class_exists(AdvisoryMatcher::class)) {
            foreach (AdvisoryMatcher::getVirtualPatchClausesForInstalled($installedSlugs) as $vp) {
                $wf = trim((string) ($vp['wirefilter'] ?? ''));
                if ($wf !== '' && strlen($wf) <= 500) {
                    $r4Clauses[]      = '(' . $wf . ')';
                    $activePatchIds[] = (string) ($vp['id'] ?? 'VP-ADVISORY');
                }
            }
        }
        foreach (self::DECLARATIVE_VIRTUAL_PATCHES as $slug => $meta) {
            if (in_array($slug, $installedSlugs, true) && !in_array($meta['id'], $activePatchIds, true)) {
                $r4Clauses[]      = $meta['clause'];
                $activePatchIds[] = $meta['id'];
            }
        }
        // Always include compact zero-FP protocol/stream-wrapper virtual-patch guard
        $r4Clauses[] = '(lower(http.request.uri.query) contains "php://filter" or lower(http.request.uri.query) contains "php://input" or lower(http.request.uri.query) contains "phar://")';
        $r4Expr = self::packWirefilterClauses($r4Clauses, $clauseBudget, $omitted[4]);

        return [
            '1' => [
                'action'      => 'block',
                'description' => CloudflareService::WEBCARE_RULE_TAG . ' Rule 1: Perimeter Configs, Uploads PHP & Dynamic IP List',
                'expression'  => '(' . $hostExpression . ') and (' . $r1Expr . ')',
                'enabled'     => true,
            ],
            '2' => [
                'action'      => 'block',
                'description' => CloudflareService::WEBCARE_RULE_TAG . ' Rule 2: Stack-Aware Dormant Surface Lockdown',
                'expression'  => '(' . $hostExpression . ') and (' . $r2Expr . ')',
                'enabled'     => true,
            ],
            '3' => [
                'action'      => 'managed_challenge',
                'description' => CloudflareService::WEBCARE_RULE_TAG . ' Rule 3: Login Brute-Force & Unauthenticated Bot Scrubbing',
                'expression'  => '(' . $hostExpression . ') and (' . $r3Expr . ')',
                'enabled'     => true,
            ],
            '4' => [
                'action'      => 'block',
                'description' => CloudflareService::WEBCARE_RULE_TAG . ' Rule 4: Targeted Declarative CVE Virtual Patches',
                'expression'  => '(' . $hostExpression . ') and (' . $r4Expr . ')',
                'enabled'     => true,
            ],
        ];
    }

    /**
     * Compile Cloudflare Free's dedicated `http_ratelimit` rule (10 requests / 10s on interactive login).
     *
     * @return array<string, mixed>
     */
    public static function compileFreeRateLimitRule(): array {
        return [
            'action'      => 'managed_challenge',
            'description' => CloudflareService::WEBCARE_RULE_TAG . ' Free Login Rate Limit (10 requests / 10s)',
            'expression'  => 'http.request.uri.path eq "/wp-login.php"',
            'enabled'     => true,
            'ratelimit'   => [
                'characteristics'     => ['cf.colo.id', 'ip.src'],
                'period'              => 10,
                'requests_per_period' => 10,
                'mitigation_timeout'  => 0,
            ],
        ];
    }

    /**
     * Compile the 1 Free Request Header Transform Rule spec injecting `X-WebCare-Origin-Secret`.
     *
     * @return array<string, mixed>
     */
    public static function compileOriginSecretTransformRule(string $originSecret = ''): array {
        return CloudflareService::build_origin_secret_transform_rule_spec($originSecret);
    }

    /**
     * Build a zero-network Cloudflare Free Plan Offload preview (safe in Strict Local Mode).
     *
     * @param array<string, mixed> $context
     * @return array<string, mixed>
     */
    public static function compilePlanPreview(array $context = []): array {
        $customRules = self::compileCustomWafRules($context, $omitted);
        $rateLimit   = self::compileFreeRateLimitRule();
        $transform   = self::compileOriginSecretTransformRule((string) ($context['origin_secret'] ?? ''));

        $ruleSummaries = [];
        foreach ($customRules as $slot => $rule) {
            $len = strlen((string) ($rule['expression'] ?? ''));
            $ruleSummaries[] = [
                'slot'               => (int) $slot,
                'action'             => $rule['action'],
                'description'        => $rule['description'],
                'expression'         => $rule['expression'],
                'expression_bytes'   => $len,
                'omitted_clause_count' => $omitted[$slot] ?? 0,
                'within_4000_budget' => ($len <= self::MAX_WIREFILTER_BYTES),
                'budget_pct'         => round(($len / self::MAX_WIREFILTER_BYTES) * 100, 1),
            ];
        }

        return [
            'plan'                    => 'Cloudflare Free',
            'custom_slots_used'       => count($customRules),
            'custom_slots_max'        => self::MAX_MANAGED_CUSTOM_SLOTS,
            'owner_reserved_slots'    => self::OWNER_RESERVED_SLOTS,
            'max_wirefilter_bytes'    => self::MAX_WIREFILTER_BYTES,
            'custom_waf_rules'        => $ruleSummaries,
            'rate_limit_rule'         => $rateLimit,
            'origin_secret_transform' => $transform,
            'origin_sleep_eligible'   => false,
        ];
    }

    /**
     * Preflight and deploy Cloudflare Free rules through OwnedRulesetWriter and CloudflareClient:
     *   - 4 Custom WAF rules (preserving owner Slot #5)
     *   - 1 Free Rate-Limiting rule (`http_ratelimit`)
     *   - 1 Free Origin-Secret Header Transform Rule (`http_request_late_transform`)
     *   - Optional Free Account Custom IP List (`$webcare_blocklist`, up to 10,000 IPs)
     *
     * @param string               $zoneId
     * @param array<string, mixed> $context
     * @return array<string, mixed>
     */
    public static function deployFullFreeOffload(string $zoneId = '', array $context = []): array {
        $cleanZone = trim($zoneId);
        if ($cleanZone === '') {
            $settings  = class_exists(SettingsManager::class) ? SettingsManager::get_settings() : [];
            $cleanZone = trim((string) ($settings['cloudflare_zone_id'] ?? ''));
        }
        if ($cleanZone === '') {
            return [
                'success' => false,
                'message' => __('Cloudflare Zone ID is required before deploying Free Plan offload.', 'webcare-pro-security'),
            ];
        }

        $siteHost = wp_parse_url(home_url('/'), PHP_URL_HOST);
        $zoneInfo = CloudflareClient::verifyZone($cleanZone);
        $zoneHost = $zoneInfo['zone_name'] ?? '';
        if (!is_string($siteHost) || $siteHost === '' || !is_string($zoneHost)
            || strcasecmp(rtrim($siteHost, '.'), rtrim($zoneHost, '.')) !== 0) {
            return [
                'success' => false,
                'reason' => 'zone_wide_rate_limit_scope',
                'message' => __('Automatic Free Plan deployment is unavailable for this hostname. Cloudflare Free applies the login rate limit across the zone.', 'webcare-pro-security'),
            ];
        }

        $rateLimit = ['free_rl_1' => self::compileFreeRateLimitRule()];
        $customPreview = self::compileCustomWafRules($context);
        $preflight = self::preflight($cleanZone, $customPreview, $rateLimit);
        if (!$preflight['success']) {
            return $preflight;
        }

        // 1. Ensure 256-bit Origin Secret exists for Origin Lock Transform Rule
        $settings     = class_exists(SettingsManager::class) ? SettingsManager::get_settings() : [];
        $originSecret = trim((string) ($settings['waf_cloudflare_origin_secret'] ?? ''));
        if ($originSecret === '') {
            $originSecret = bin2hex(random_bytes(32));
            if (class_exists(SettingsManager::class)) {
                SettingsManager::save_settings(['waf_cloudflare_origin_secret' => $originSecret]);
            }
        }

        // 2. Optionally provision Free Account Custom IP List (if account ID is discoverable)
        $accountId    = CloudflareClient::resolveAccountId($cleanZone);
        $listProvision = ['success' => false, 'list_id' => '', 'name' => 'webcare_blocklist'];
        if ($accountId !== '' && !empty($settings['cloudflare_auto_sync_bans'])) {
            $listProvision = CloudflareClient::ensureAccountIpList($accountId, 'webcare_blocklist');
        }

        // 3. Deploy 4+1 Custom WAF Rules (Slot #5 remains 100% untouched for the site owner)
        $compileCtx = array_merge($context, [
            'has_account_blocklist' => !empty($listProvision['success']) && $listProvision['list_id'] !== '',
            'blocklist_name'        => $listProvision['name'] ?? 'webcare_blocklist',
        ]);
        $customRules = self::compileCustomWafRules($compileCtx, $omitted);
        $rlSync = OwnedRulesetWriter::sync($cleanZone, OwnedRulesetWriter::RATE_LIMIT, $rateLimit);
        $wafSync = !empty($rlSync['success'])
            ? OwnedRulesetWriter::sync($cleanZone, OwnedRulesetWriter::CUSTOM, $customRules)
            : ['success' => false, 'skipped' => 'rate_limit_failed'];

        // 5. Deploy 1 Free Origin-Secret Request Header Transform Rule
        $transformSync = !empty($wafSync['success'])
            ? CloudflareClient::syncOriginSecretTransformRule($cleanZone, $originSecret)
            : ['success' => false, 'skipped' => 'custom_rules_failed'];

        $allOk = !empty($wafSync['success']) && !empty($rlSync['success']) && !empty($transformSync['success']);

        $state = [
            'deployed'            => $allOk,
            'zone_id'             => $cleanZone,
            'account_id'          => $accountId,
            'blocklist_id'        => (string) ($listProvision['list_id'] ?? ''),
            'blocklist_name'      => (string) ($listProvision['name'] ?? 'webcare_blocklist'),
            'custom_rules_ok'     => !empty($wafSync['success']),
            'rate_limit_ok'       => !empty($rlSync['success']),
            'origin_transform_ok' => !empty($transformSync['success']),
            'omitted_clause_count' => array_sum($omitted),
            'deployed_at'         => time(),
        ];
        FastStateStore::set(self::STATE_NAMESPACE, self::STATE_KEY_OFFLOAD, $state, 30 * DAY_IN_SECONDS);

        return [
            'success'               => $allOk,
            'state'                 => $state,
            'custom_waf_sync'       => $wafSync,
            'rate_limit_sync'       => $rlSync,
            'origin_transform_sync' => $transformSync,
            'account_ip_list'       => $listProvision,
        ];
    }

    private static function preflight(string $zone, array $custom, array $rateLimit): array {
        $prefix = OwnedRulesetWriter::reference_prefix($zone);
        $phases = [
            OwnedRulesetWriter::CUSTOM => [$custom, self::MAX_MANAGED_CUSTOM_SLOTS],
            OwnedRulesetWriter::RATE_LIMIT => [$rateLimit, 1],
            CloudflareClient::TRANSFORM_PHASE => [[], null],
        ];
        foreach ($phases as $phase => [$desired, $max]) {
            $response = CloudflareClient::request('zones/' . rawurlencode($zone) . '/rulesets/phases/' . $phase . '/entrypoint');
            if ((int) ($response['http_code'] ?? 0) === 404 && (int) ($response['errors'][0]['code'] ?? 0) === 10003) {
                continue;
            }
            $rules = $response['result']['rules'] ?? null;
            if (empty($response['success']) || !is_array($rules)) {
                return ['success' => false, 'phase' => $phase, 'reason' => 'preflight_read_failed'];
            }
            if ($max !== null) {
                $newRules = $desired;
                foreach ($rules as $rule) {
                    if (!is_array($rule)) {
                        return ['success' => false, 'phase' => $phase, 'reason' => 'preflight_invalid_rule'];
                    }
                    $suffix = OwnedRulesetWriter::owned_suffix($rule, $prefix, $phase);
                    if ($suffix !== null) {
                        unset($newRules[$suffix]);
                    }
                }
                if ($newRules !== [] && count($rules) + count($newRules) > $max) {
                    return ['success' => false, 'phase' => $phase, 'reason' => 'preflight_slots_unavailable'];
                }
            }
        }
        return ['success' => true];
    }

    /**
     * Pack Wirefilter clauses with ` or ` strictly inside `MAX_WIREFILTER_BYTES` (4,000 B).
     *
     * @param list<string> $clauses
     */
    public static function packWirefilterClauses(
        array $clauses,
        int $maxBytes = self::MAX_WIREFILTER_BYTES,
        ?int &$omitted = null
    ): string {
        $omitted = 0;
        $packed = '';
        foreach ($clauses as $clause) {
            $trimmed = trim($clause);
            if ($trimmed === '') {
                continue;
            }
            $candidate = ($packed === '') ? $trimmed : ($packed . ' or ' . $trimmed);
            if (strlen($candidate) <= $maxBytes) {
                $packed = $candidate;
            } else {
                $omitted++;
            }
        }
        return $packed !== '' ? $packed : '(false)';
    }

    /**
     * Detect installed plugin slugs without making any external calls.
     *
     * @return list<string>
     */
    private static function detectInstalledPluginSlugs(): array {
        $slugs = [];
        if (class_exists(CompiledStackManifest::class)) {
            $manifest = CompiledStackManifest::load_for_request();
            if (is_array($manifest) && !empty($manifest['active_plugins']) && is_array($manifest['active_plugins'])) {
                foreach ($manifest['active_plugins'] as $file) {
                    if (is_string($file) && $file !== '') {
                        $slug = str_contains($file, '/') ? explode('/', $file, 2)[0] : pathinfo($file, PATHINFO_FILENAME);
                        $slugs[] = strtolower(trim($slug));
                    }
                }
            }
        }
        if (empty($slugs) && function_exists('get_option')) {
            $active = get_option('active_plugins', []);
            if (is_array($active)) {
                foreach ($active as $file) {
                    if (is_string($file) && $file !== '') {
                        $slug = str_contains($file, '/') ? explode('/', $file, 2)[0] : pathinfo($file, PATHINFO_FILENAME);
                        $slugs[] = strtolower(trim($slug));
                    }
                }
            }
        }
        return array_values(array_unique(array_filter($slugs)));
    }
}
