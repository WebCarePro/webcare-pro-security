<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall;

use WebCareProScanner\Core\PolicyManager;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Custom Search Engine & Crawler Registry
 *
 * Allows website owners (UI) and developers (webcare-policy.php / WP-CLI) to register
 * additional search engines, partner indexers, or blocked crawlers with strict cryptographic/network
 * verification invariants:
 * - No User-Agent-only bypasses for 'allow' rules (requires >= 1 validated CIDR, FCrDNS suffix, or HTTPS JSON feed).
 * - Blocks generic UA tokens (Mozilla, Chrome, Safari, curl, etc.) and overly broad subnets (< /16 IPv4, < /32 IPv6).
 * - Enforces strict read-only public crawl jail via BotReconDefense::is_read_only_public_crawl().
 *
 * Author: Mir Alamin (WebCare Pro)
 *
 * @package WebCareProScanner\Firewall
 */
final class CustomCrawlerRegistry {

    public const OPTION_KEY = 'webcareproscan_custom_crawlers';
    public const CRON_HOOK  = 'webcareproscan_sync_custom_crawler_feeds';
    public const MAX_ENTRIES = 100;
    public const MAX_CIDRS_PER_ENTRY = 200;

    private const RESERVED_GENERIC_TOKENS = [
        'mozilla', 'chrome', 'safari', 'firefox', 'edge', 'opera', 'webkit', 'applewebkit',
        'gecko', 'trident', 'windows', 'macintosh', 'linux', 'android', 'iphone', 'ipad',
        'mobile', 'compatible', 'http', 'https', 'curl', 'wget', 'python', 'java',
        'okhttp', 'http-client', 'go-http-client', 'libwww',
    ];

    private const PROTECTED_AI_TRAINING_TOKENS = [
        'gptbot', 'chatgpt-user', 'ccbot', 'bytespider', 'anthropic-ai',
        'claudebot', 'meta-externalagent', 'applebot-extended', 'google-extended',
        'diffbot', 'cohere-ai', 'omgili',
    ];

    /**
     * Request-scoped in-memory cache of merged custom crawlers.
     *
     * @var array<int, array<string, mixed>>|null
     */
    private static ?array $runtime_cache = null;

    /**
     * Policy-defined crawlers registered via PolicyManager / webcare-policy.php.
     *
     * @var array<int, array<string, mixed>>
     */
    private static array $policy_crawlers = [];

    /**
     * Register background feed sync cron handler.
     */
    public static function init(): void {
        add_action(self::CRON_HOOK, [self::class, 'sync_all_custom_feeds_background']);
    }

    /**
     * Register code-first custom crawlers from webcare-policy.php.
     *
     * @param array<int, array<string, mixed>> $entries
     */
    public static function set_policy_crawlers(array $entries): void {
        self::$policy_crawlers = $entries;
        self::$runtime_cache = null;
    }

    /**
     * Reset request-scoped static cache (used after saves/syncs and in unit tests).
     */
    public static function reset_cache(): void {
        self::$runtime_cache = null;
    }

    /**
     * Retrieve stored UI-managed custom crawlers from WordPress options.
     *
     * @return array<int, array<string, mixed>>
     */
    public static function get_stored_crawlers(): array {
        $raw = get_option(self::OPTION_KEY, []);
        if (!is_array($raw)) {
            return [];
        }

        $clean = [];
        foreach ($raw as $item) {
            if (!is_array($item) || empty($item['id'])) {
                continue;
            }
            $validated = self::validate_and_prepare_entry($item, $item, false);
            if ($validated['valid']) {
                $clean[] = $validated['entry'];
            }
        }

        return $clean;
    }

    /**
     * Retrieve all effective custom crawlers (UI-managed + policy/filter code-defined).
     *
     * @return array<int, array<string, mixed>>
     */
    public static function get_all_crawlers(): array {
        if (self::$runtime_cache !== null) {
            return self::$runtime_cache;
        }

        $stored = self::get_stored_crawlers();
        $by_id  = [];
        foreach ($stored as $entry) {
            $entry['source'] = 'ui';
            $by_id[$entry['id']] = $entry;
        }

        $code_entries = self::$policy_crawlers;
        if (empty($code_entries) && class_exists(PolicyManager::class) && PolicyManager::has_policy_file()) {
            $policy = PolicyManager::load_policy();
            if (!empty($policy['custom_crawlers']) && is_array($policy['custom_crawlers'])) {
                $code_entries = $policy['custom_crawlers'];
            }
        }

        if (function_exists('apply_filters')) {
            $filtered = apply_filters('webcareproscan_custom_crawlers', $code_entries);
            if (is_array($filtered)) {
                $code_entries = $filtered;
            }
        }

        foreach ($code_entries as $idx => $item) {
            if (!is_array($item)) {
                continue;
            }
            if (empty($item['id'])) {
                $item['id'] = 'policy_' . sanitize_key((string) ($item['name'] ?? ('crawler_' . $idx)));
            }
            $validated = self::validate_and_prepare_entry($item, null, true);
            if ($validated['valid']) {
                $entry = $validated['entry'];
                $entry['source'] = 'policy';
                $by_id[$entry['id']] = $entry;
            }
        }

        self::$runtime_cache = array_values($by_id);
        return self::$runtime_cache;
    }

    /**
     * Validate and normalize a custom crawler definition.
     *
     * @param array<string, mixed>      $input
     * @param array<string, mixed>|null $existing
     * @param bool                      $is_code_defined
     * @return array{valid: bool, entry: array<string, mixed>, error: string}
     */
    public static function validate_and_prepare_entry(array $input, ?array $existing = null, bool $is_code_defined = false): array {
        $name = sanitize_text_field((string) ($input['name'] ?? ''));
        if ($name === '') {
            return ['valid' => false, 'entry' => [], 'error' => 'Search engine name is required.'];
        }
        $name = substr($name, 0, 80);

        $raw_id = (string) ($input['id'] ?? '');
        $id     = sanitize_key($raw_id);
        if ($id === '') {
            $id = 'cse_' . substr(hash('xxh128', strtolower($name) . '|' . microtime(true)), 0, 10);
        }

        $policy = strtolower(trim((string) ($input['policy'] ?? 'allow')));
        if (!in_array($policy, ['allow', 'block'], true)) {
            $policy = 'allow';
        }

        $enabled = array_key_exists('enabled', $input) ? (bool) $input['enabled'] : true;

        // Parse & validate User-Agent tokens
        $raw_tokens = self::parse_list_input($input['ua_tokens'] ?? []);
        $ua_tokens  = [];
        foreach ($raw_tokens as $token) {
            $lc = strtolower(trim(sanitize_text_field($token)));
            if ($lc === '' || str_contains($lc, '*')) {
                return ['valid' => false, 'entry' => [], 'error' => 'Wildcard "*" or blank User-Agent tokens are not permitted.'];
            }
            if (strlen($lc) < 4 || !preg_match('/[a-z0-9]/', $lc)) {
                return ['valid' => false, 'entry' => [], 'error' => sprintf('User-Agent token "%s" must be at least 4 alphanumeric characters.', $token)];
            }
            if (in_array($lc, self::RESERVED_GENERIC_TOKENS, true)) {
                return ['valid' => false, 'entry' => [], 'error' => sprintf('Generic browser/client token "%s" cannot be used as a crawler signature.', $token)];
            }
            if ($policy === 'allow' && in_array($lc, self::PROTECTED_AI_TRAINING_TOKENS, true)) {
                return ['valid' => false, 'entry' => [], 'error' => sprintf('AI bulk training scraper "%s" is governed by AI Scraper settings and cannot be allow-listed as a search engine.', $token)];
            }
            $ua_tokens[] = substr($lc, 0, 120);
        }
        $ua_tokens = array_values(array_unique($ua_tokens));
        if (empty($ua_tokens)) {
            return ['valid' => false, 'entry' => [], 'error' => 'Provide at least one specific User-Agent token (4+ characters).'];
        }

        // Parse & validate CIDRs / IPs
        $raw_cidrs = self::parse_list_input($input['cidrs'] ?? []);
        if (count($raw_cidrs) > self::MAX_CIDRS_PER_ENTRY) {
            return ['valid' => false, 'entry' => [], 'error' => sprintf('Maximum %d CIDRs allowed per custom crawler.', self::MAX_CIDRS_PER_ENTRY)];
        }
        $cidrs = [];
        foreach ($raw_cidrs as $cand) {
            $norm = self::validate_and_normalize_cidr($cand);
            if ($norm === null) {
                return ['valid' => false, 'entry' => [], 'error' => sprintf('Invalid, private/loopback, or overly broad IP/CIDR "%s" (minimum IPv4 /16, IPv6 /32).', $cand)];
            }
            $cidrs[] = $norm;
        }
        $cidrs = array_values(array_unique($cidrs));

        // Parse & validate FCrDNS domain suffixes
        $raw_suffixes   = self::parse_list_input($input['fcrdns_suffixes'] ?? []);
        $fcrdns_suffixes = [];
        foreach ($raw_suffixes as $suf) {
            $clean_suf = self::validate_fcrdns_suffix($suf);
            if ($clean_suf === null) {
                return ['valid' => false, 'entry' => [], 'error' => sprintf('Invalid reverse DNS suffix "%s". Must be a valid domain with at least two labels (e.g. crawl.example.com).', $suf)];
            }
            $fcrdns_suffixes[] = $clean_suf;
        }
        $fcrdns_suffixes = array_values(array_unique($fcrdns_suffixes));

        // Parse & validate optional HTTPS JSON IP feed URL
        $feed_url = trim((string) ($input['feed_url'] ?? ''));
        if ($feed_url !== '') {
            if (!self::is_valid_public_https_feed_url($feed_url)) {
                return ['valid' => false, 'entry' => [], 'error' => 'Feed URL must be a valid public HTTPS endpoint (private/localhost targets forbidden).'];
            }
        }

        // Security Invariant: 'allow' policies require network origin verification
        if ($policy === 'allow' && empty($cidrs) && empty($fcrdns_suffixes) && $feed_url === '') {
            return ['valid' => false, 'entry' => [], 'error' => 'Allowed search engines require at least one IP/CIDR range, Reverse DNS (FCrDNS) domain suffix, or HTTPS IP feed URL to prevent User-Agent spoofing.'];
        }

        // Parse & sanitize optional path scopes
        $raw_paths = self::parse_list_input($input['paths'] ?? []);
        $paths     = [];
        foreach (array_slice($raw_paths, 0, 20) as $p) {
            $p = sanitize_text_field($p);
            if ($p !== '' && str_starts_with($p, '/') && !str_contains($p, '..')) {
                $paths[] = substr(strtolower($p), 0, 160);
            }
        }
        $paths = array_values(array_unique($paths));

        // Preserve synced feed CIDRs when feed_url is unchanged
        $feed_cidrs     = [];
        $feed_synced_at = 0;
        $existing_feed  = (string) ($existing['feed_url'] ?? '');
        if ($feed_url !== '' && ($feed_url === $existing_feed || $is_code_defined)) {
            $raw_feed_cidrs = $input['feed_cidrs'] ?? ($existing['feed_cidrs'] ?? []);
            if (is_array($raw_feed_cidrs)) {
                foreach ($raw_feed_cidrs as $fc) {
                    $norm_fc = self::validate_and_normalize_cidr((string) $fc);
                    if ($norm_fc !== null) {
                        $feed_cidrs[] = $norm_fc;
                    }
                }
            }
            $feed_synced_at = (int) ($input['feed_synced_at'] ?? ($existing['feed_synced_at'] ?? 0));
        }

        $entry = [
            'id'              => $id,
            'name'            => $name,
            'enabled'         => $enabled,
            'policy'          => $policy,
            'ua_tokens'       => $ua_tokens,
            'cidrs'           => $cidrs,
            'fcrdns_suffixes' => $fcrdns_suffixes,
            'feed_url'        => $feed_url,
            'feed_cidrs'      => array_values(array_unique($feed_cidrs)),
            'feed_synced_at'  => $feed_synced_at,
            'paths'           => $paths,
            'notes'           => substr(sanitize_text_field((string) ($input['notes'] ?? '')), 0, 300),
            'created_at'      => (int) ($existing['created_at'] ?? ($input['created_at'] ?? time())),
            'updated_at'      => time(),
            'source'          => $is_code_defined ? 'policy' : 'ui',
        ];

        return ['valid' => true, 'entry' => $entry, 'error' => ''];
    }

    /**
     * Save (create or update) a custom search engine entry into WordPress options.
     *
     * @param array<string, mixed> $input
     * @return array{success: bool, entry?: array<string, mixed>, message: string}
     */
    public static function save_crawler(array $input): array {
        $existing_list = self::get_stored_crawlers();
        $target_id     = sanitize_key((string) ($input['id'] ?? ''));
        $existing_item = null;
        $existing_idx  = null;

        if ($target_id !== '') {
            foreach ($existing_list as $idx => $item) {
                if (($item['id'] ?? '') === $target_id) {
                    $existing_item = $item;
                    $existing_idx  = $idx;
                    break;
                }
            }
        }

        if ($existing_idx === null && count($existing_list) >= self::MAX_ENTRIES) {
            return ['success' => false, 'message' => sprintf('Maximum limit of %d custom search engines reached.', self::MAX_ENTRIES)];
        }

        $validation = self::validate_and_prepare_entry($input, $existing_item, false);
        if (!$validation['valid']) {
            return ['success' => false, 'message' => $validation['error']];
        }

        $entry = $validation['entry'];

        if ($existing_idx !== null) {
            $existing_list[$existing_idx] = $entry;
        } else {
            // Avoid ID collisions
            foreach ($existing_list as $item) {
                if (($item['id'] ?? '') === $entry['id']) {
                    $entry['id'] .= '_' . substr(bin2hex(random_bytes(3)), 0, 4);
                    break;
                }
            }
            $existing_list[] = $entry;
        }

        update_option(self::OPTION_KEY, array_values($existing_list), false);
        self::reset_cache();
        self::ensure_feed_cron_scheduled($existing_list);

        return [
            'success' => true,
            'entry'   => $entry,
            'message' => sprintf('Saved custom search engine "%s".', $entry['name']),
        ];
    }

    /**
     * Delete a UI-managed custom search engine by ID.
     */
    public static function delete_crawler(string $id): bool {
        $target_id = sanitize_key($id);
        if ($target_id === '') {
            return false;
        }

        $existing = self::get_stored_crawlers();
        $filtered = array_values(array_filter(
            $existing,
            static fn(array $item): bool => ($item['id'] ?? '') !== $target_id
        ));

        if (count($filtered) === count($existing)) {
            return false;
        }

        update_option(self::OPTION_KEY, $filtered, false);
        self::reset_cache();
        self::ensure_feed_cron_scheduled($filtered);
        return true;
    }

    /**
     * Synchronize a single custom crawler's optional HTTPS JSON CIDR feed.
     *
     * @param string $id
     * @return array{success: bool, count: int, entry?: array<string, mixed>, message: string}
     */
    public static function sync_feed_for_crawler(string $id): array {
        $target_id = sanitize_key($id);
        $list      = self::get_stored_crawlers();
        $found_idx = null;

        foreach ($list as $idx => $item) {
            if (($item['id'] ?? '') === $target_id) {
                $found_idx = $idx;
                break;
            }
        }

        if ($found_idx === null) {
            return ['success' => false, 'count' => 0, 'message' => 'Custom crawler not found or managed via policy file.'];
        }

        $feed_url = (string) ($list[$found_idx]['feed_url'] ?? '');
        if ($feed_url === '') {
            return ['success' => false, 'count' => 0, 'message' => 'No HTTPS IP feed URL configured for this crawler.'];
        }

        $parsed = wp_parse_url($feed_url);
        $host   = is_array($parsed) ? strtolower((string) ($parsed['host'] ?? '')) : '';
        $res    = OfficialCrawlerRegistry::fetch_and_validate_feed('custom_' . $target_id, [
            'url'          => $feed_url,
            'allowed_host' => $host,
            'format'       => 'prefixes',
        ]);

        if (empty($res['success']) || empty($res['cidrs'])) {
            return [
                'success' => false,
                'count'   => 0,
                'message' => (string) ($res['error'] ?? 'Unable to synchronize crawler JSON feed.'),
            ];
        }

        $safe_cidrs = [];
        foreach ($res['cidrs'] as $cidr) {
            $norm = self::validate_and_normalize_cidr((string) $cidr);
            if ($norm !== null) {
                $safe_cidrs[] = $norm;
                if (count($safe_cidrs) >= self::MAX_CIDRS_PER_ENTRY) {
                    break;
                }
            }
        }

        if (empty($safe_cidrs)) {
            return ['success' => false, 'count' => 0, 'message' => 'Feed returned no valid public IPv4 (/16+) or IPv6 (/32+) prefixes.'];
        }

        $list[$found_idx]['feed_cidrs']     = array_values(array_unique($safe_cidrs));
        $list[$found_idx]['feed_synced_at'] = time();

        update_option(self::OPTION_KEY, $list, false);
        self::reset_cache();

        return [
            'success' => true,
            'count'   => count($list[$found_idx]['feed_cidrs']),
            'entry'   => $list[$found_idx],
            'message' => sprintf('Synchronized %d verified prefix(es) for "%s".', count($list[$found_idx]['feed_cidrs']), $list[$found_idx]['name']),
        ];
    }

    /**
     * Background WP-Cron job syncing all custom crawlers that have a configured HTTPS JSON feed.
     *
     * @return array<string, array<string, mixed>>
     */
    public static function sync_all_custom_feeds_background(): array {
        $is_cron = defined('DOING_CRON') && DOING_CRON;
        $is_cli  = (defined('WP_CLI') && WP_CLI) || (PHP_SAPI === 'cli');
        if (!$is_cron && !$is_cli && !defined('WEBCAREPROSCAN_TESTING')) {
            return [];
        }

        $report = [];
        foreach (self::get_stored_crawlers() as $entry) {
            if (!empty($entry['enabled']) && !empty($entry['feed_url'])) {
                $report[$entry['id']] = self::sync_feed_for_crawler($entry['id']);
            }
        }

        return $report;
    }

    /**
     * Find the first enabled custom crawler whose User-Agent tokens match the incoming User-Agent.
     *
     * @param string $user_agent
     * @return array<string, mixed>|null
     */
    public static function detect_matching_crawler(string $user_agent): ?array {
        if (trim($user_agent) === '') {
            return null;
        }

        $ua_lower = strtolower($user_agent);
        foreach (self::get_all_crawlers() as $entry) {
            if (empty($entry['enabled'])) {
                continue;
            }
            foreach (($entry['ua_tokens'] ?? []) as $token) {
                if ($token !== '' && str_contains($ua_lower, $token)) {
                    return $entry;
                }
            }
        }

        return null;
    }

    /**
     * Inspect an incoming request against all configured custom search engines & crawlers.
     *
     * @return array{
     *   matched: bool,
     *   entry: array<string, mixed>|null,
     *   verified: bool,
     *   verification_method: string,
     *   action: string,
     *   rule_id: string,
     *   reason: string
     * }
     */
    public static function inspect_request(
        string $ip,
        string $user_agent,
        ?string $request_uri = null,
        ?string $method = null
    ): array {
        $entry = self::detect_matching_crawler($user_agent);
        if ($entry === null) {
            return [
                'matched'             => false,
                'entry'               => null,
                'verified'            => false,
                'verification_method' => 'none',
                'action'              => 'none',
                'rule_id'             => '',
                'reason'              => 'No custom crawler User-Agent matched.',
            ];
        }

        if (($entry['policy'] ?? 'allow') === 'block') {
            return [
                'matched'             => true,
                'entry'               => $entry,
                'verified'            => false,
                'verification_method' => 'none',
                'action'              => 'block',
                'rule_id'             => 'BOT-CUSTOM-CRAWLER-BLOCKED',
                'reason'              => sprintf('Custom crawler "%s" is blocked by site owner policy.', $entry['name']),
            ];
        }

        if (!BotReconDefense::is_read_only_public_crawl($request_uri, $method)) {
            return [
                'matched'             => true,
                'entry'               => $entry,
                'verified'            => false,
                'verification_method' => 'none',
                'action'              => 'block',
                'rule_id'             => 'BOT-CRAWLER-MUTATION-BLOCKED',
                'reason'              => sprintf('Custom search engine "%s" attempted non-read-only or restricted path access.', $entry['name']),
            ];
        }

        $req_uri = $request_uri ?? '/';
        if (!self::does_request_match_paths($req_uri, $entry['paths'] ?? [])) {
            return [
                'matched'             => true,
                'entry'               => $entry,
                'verified'            => false,
                'verification_method' => 'none',
                'action'              => 'none',
                'rule_id'             => '',
                'reason'              => sprintf('Request URI does not match allowed path scope for "%s".', $entry['name']),
            ];
        }

        $verification = self::verify_ip_origin_for_entry($ip, $entry);
        if ($verification['verified']) {
            return [
                'matched'             => true,
                'entry'               => $entry,
                'verified'            => true,
                'verification_method' => $verification['method'],
                'action'              => 'allow',
                'rule_id'             => '',
                'reason'              => sprintf('Verified custom search engine "%s" via %s.', $entry['name'], strtoupper($verification['method'])),
            ];
        }

        if ($verification['conflicting']) {
            return [
                'matched'             => true,
                'entry'               => $entry,
                'verified'            => false,
                'verification_method' => 'fcrdns_conflicting',
                'action'              => 'block',
                'rule_id'             => 'BOT-FAKE-CRAWLER-SPOOF',
                'reason'              => sprintf('Reverse DNS mismatch while claiming custom search engine "%s".', $entry['name']),
            ];
        }

        return [
            'matched'             => true,
            'entry'               => $entry,
            'verified'            => false,
            'verification_method' => 'unverified',
            'action'              => 'none',
            'rule_id'             => '',
            'reason'              => sprintf('IP %s did not match configured CIDR/FCrDNS origin proof for "%s".', $ip, $entry['name']),
        ];
    }

    /**
     * Check whether an IP + UA matches an enabled & origin-verified 'allow' custom search engine
     * on a strictly read-only public crawl.
     */
    public static function is_verified_allowed_custom_crawler(
        string $ip,
        string $user_agent,
        ?string $request_uri = null,
        ?string $method = null
    ): bool {
        $result = self::inspect_request($ip, $user_agent, $request_uri, $method);
        return $result['action'] === 'allow' && $result['verified'];
    }

    /**
     * UA-independent check for Cloudflare Edge auto-ban guard: determines whether a target IP
     * belongs to any enabled 'allow' custom search engine via CIDR, synced feed, or cached FCrDNS.
     */
    public static function is_ip_verified_custom_crawler(string $ip): bool {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return false;
        }

        foreach (self::get_all_crawlers() as $entry) {
            if (empty($entry['enabled']) || ($entry['policy'] ?? 'allow') !== 'allow') {
                continue;
            }
            $ver = self::verify_ip_origin_for_entry($ip, $entry, false);
            if ($ver['verified']) {
                return true;
            }
        }

        return false;
    }

    /**
     * Check whether an IP or CIDR target overlaps any enabled 'allow' custom search engine's
     * configured CIDRs or synced feed CIDRs.
     */
    public static function does_target_overlap_verified_custom_crawler(string $target_ip_or_cidr): bool {
        $target = trim($target_ip_or_cidr);
        if ($target === '') {
            return false;
        }

        foreach (self::get_all_crawlers() as $entry) {
            if (empty($entry['enabled']) || ($entry['policy'] ?? 'allow') !== 'allow') {
                continue;
            }
            foreach (array_merge($entry['cidrs'] ?? [], $entry['feed_cidrs'] ?? []) as $cidr) {
                if (Core\ClientIpResolver::cidrs_overlap($target, (string) $cidr)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Verify whether an IP originates from the specified custom crawler's CIDRs, synced feed, or FCrDNS.
     *
     * @param string               $ip
     * @param array<string, mixed> $entry
     * @param bool                 $enqueue_dns_on_miss Whether to queue async FCrDNS lookup if outside CIDRs.
     * @return array{verified: bool, conflicting: bool, method: string}
     */
    public static function verify_ip_origin_for_entry(string $ip, array $entry, bool $enqueue_dns_on_miss = true): array {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return ['verified' => false, 'conflicting' => false, 'method' => 'none'];
        }

        foreach (($entry['cidrs'] ?? []) as $cidr) {
            if (FirewallEngine::ip_in_range($ip, (string) $cidr)) {
                return ['verified' => true, 'conflicting' => false, 'method' => 'cidr'];
            }
        }

        foreach (($entry['feed_cidrs'] ?? []) as $cidr) {
            if (FirewallEngine::ip_in_range($ip, (string) $cidr)) {
                return ['verified' => true, 'conflicting' => false, 'method' => 'feed_cidr'];
            }
        }

        $suffixes = $entry['fcrdns_suffixes'] ?? [];
        if (!empty($suffixes)) {
            $bot_key = 'custom_' . (string) $entry['id'];
            $state   = BotReconDefense::get_cached_custom_bot_dns_state($ip, $bot_key, $suffixes, $enqueue_dns_on_miss);
            if ($state === 'verified') {
                return ['verified' => true, 'conflicting' => false, 'method' => 'fcrdns'];
            }
            if ($state === 'conflicting' && empty($entry['cidrs']) && empty($entry['feed_url'])) {
                return ['verified' => false, 'conflicting' => true, 'method' => 'fcrdns'];
            }
        }

        return ['verified' => false, 'conflicting' => false, 'method' => 'none'];
    }

    /**
     * Check whether the request URI matches optional allowed path scopes.
     *
     * @param string             $request_uri
     * @param array<int, string> $allowed_paths
     */
    private static function does_request_match_paths(string $request_uri, array $allowed_paths): bool {
        if (empty($allowed_paths)) {
            return true;
        }

        $parsed = wp_parse_url($request_uri, PHP_URL_PATH);
        $path   = '/' . ltrim(strtolower((string) ($parsed ?: $request_uri)), '/');

        foreach ($allowed_paths as $pattern) {
            $pattern_lc = strtolower(trim($pattern));
            if ($pattern_lc === '' || $pattern_lc === '/' || $pattern_lc === '/*') {
                return true;
            }
            if (str_ends_with($pattern_lc, '*')) {
                $prefix = rtrim(substr($pattern_lc, 0, -1), '*');
                if ($prefix !== '' && str_starts_with($path, $prefix)) {
                    return true;
                }
            } elseif ($path === $pattern_lc || str_starts_with($path, rtrim($pattern_lc, '/') . '/')) {
                return true;
            }
        }

        return false;
    }

    /**
     * Validate a single IP/CIDR and ensure it is public and not overly broad.
     */
    private static function validate_and_normalize_cidr(string $candidate): ?string {
        $cand = trim($candidate);
        if ($cand === '') {
            return null;
        }

        if (!str_contains($cand, '/')) {
            if (filter_var($cand, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                return self::is_disallowed_private_or_reserved_ip($cand) ? null : ($cand . '/32');
            }
            if (filter_var($cand, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
                return self::is_disallowed_private_or_reserved_ip($cand) ? null : ($cand . '/128');
            }
            return null;
        }

        $parts = explode('/', $cand, 2);
        $ip    = trim($parts[0]);
        $mask_s = trim($parts[1]);
        if (!ctype_digit($mask_s)) {
            return null;
        }
        $mask = (int) $mask_s;

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            if ($mask < 16 || $mask > 32 || self::is_disallowed_private_or_reserved_ip($ip)) {
                return null;
            }
            return $ip . '/' . $mask;
        }

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            if ($mask < 32 || $mask > 128 || self::is_disallowed_private_or_reserved_ip($ip)) {
                return null;
            }
            return $ip . '/' . $mask;
        }

        return null;
    }

    /**
     * Reject RFC1918, loopback, link-local/metadata, and multicast IP literals while permitting public & TEST-NET IPs.
     */
    private static function is_disallowed_private_or_reserved_ip(string $ip): bool {
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE)) {
            return true;
        }

        // Explicitly block loopback, link-local / cloud metadata, CGNAT, and unspecified/multicast ranges
        $blocked_ranges = [
            '0.0.0.0/8',
            '127.0.0.0/8',
            '169.254.0.0/16',
            '100.64.0.0/10',
            '224.0.0.0/4',
            '240.0.0.0/4',
            '::/128',
            '::1/128',
            'fe80::/10',
            'ff00::/8',
        ];
        foreach ($blocked_ranges as $range) {
            if (FirewallEngine::ip_in_range($ip, $range)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Validate reverse DNS domain suffix (e.g. 'kagi.com', 'crawl.partner.org').
     */
    private static function validate_fcrdns_suffix(string $raw): ?string {
        $suf = strtolower(trim(sanitize_text_field($raw)));
        $suf = ltrim($suf, '*.');
        $suf = rtrim($suf, '.');
        if ($suf === '' || strlen($suf) > 253) {
            return null;
        }
        if (!preg_match('/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/', $suf)) {
            return null;
        }
        return $suf;
    }

    /**
     * Enforce strict public HTTPS URL validation on optional crawler CIDR feed URLs.
     */
    private static function is_valid_public_https_feed_url(string $url): bool {
        $parsed = wp_parse_url($url);
        if (!is_array($parsed) || ($parsed['scheme'] ?? '') !== 'https') {
            return false;
        }
        if (!empty($parsed['user']) || !empty($parsed['pass'])) {
            return false;
        }

        $host = strtolower((string) ($parsed['host'] ?? ''));
        if ($host === '' || $host === 'localhost' || str_ends_with($host, '.local') || str_ends_with($host, '.internal')) {
            return false;
        }

        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            return !self::is_disallowed_private_or_reserved_ip($host);
        }

        return str_contains($host, '.');
    }

    /**
     * Normalize array or newline/comma delimited input into clean trimmed strings.
     *
     * @param mixed $raw
     * @return array<int, string>
     */
    private static function parse_list_input(mixed $raw): array {
        if (is_array($raw)) {
            $items = [];
            foreach ($raw as $val) {
                if (is_scalar($val)) {
                    $items[] = trim((string) $val);
                }
            }
            return array_values(array_filter($items, static fn(string $v): bool => $v !== ''));
        }

        if (is_string($raw)) {
            $parts = preg_split('/[\r\n,]+/', $raw) ?: [];
            return array_values(array_filter(array_map('trim', $parts), static fn(string $v): bool => $v !== ''));
        }

        return [];
    }

    /**
     * Ensure daily cron event is scheduled only when at least one custom crawler uses a feed URL.
     *
     * @param array<int, array<string, mixed>> $entries
     */
    private static function ensure_feed_cron_scheduled(array $entries): void {
        if (!function_exists('wp_next_scheduled') || !function_exists('wp_schedule_event')) {
            return;
        }

        $has_feeds = false;
        foreach ($entries as $entry) {
            if (!empty($entry['enabled']) && !empty($entry['feed_url'])) {
                $has_feeds = true;
                break;
            }
        }

        $next = wp_next_scheduled(self::CRON_HOOK);
        if ($has_feeds && !$next) {
            wp_schedule_event(time() + 3600, 'daily', self::CRON_HOOK);
        } elseif (!$has_feeds && $next && function_exists('wp_unschedule_event')) {
            wp_unschedule_event($next, self::CRON_HOOK);
        }
    }
}
