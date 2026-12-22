<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall\CAF;

use WebCareProScanner\Contracts\RequestContext;
use WebCareProScanner\Contracts\WafVerdict;
use WebCareProScanner\System\SettingsManager;
use WebCareProScanner\Firewall\BotReconDefense;
use WebCareProScanner\Firewall\Core\AllowlistManager;
use WebCareProScanner\Firewall\Core\ClientIpResolver;
use WebCareProScanner\Firewall\Core\CommerceSessionGuard;
use WebCareProScanner\Firewall\Core\WafVaultManager;
use WebCareProScanner\Firewall\FirewallEngine;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * ThreatScoreTracker (CAF Phase 3)
 *
 * Implements Differential 403/404 & Behavioral Probe Velocity Tracking with Exponential Decay:
 *
 * Mathematical Model:
 *   T_{IP}(t) = T_{IP}(t_{last}) * e^{-\lambda * (t - t_{last})} + \Delta S_{event}
 *   where \lambda = ln(2) / 900 \approx 0.0007701635 s^{-1} (15-minute half-life)
 *
 * Score Weights (\Delta S):
 *   - Honeypot / Sensitive File Probe (.env, .git, wp-config.php~): +25
 *   - Dormant Surface Hit (Inactive Plugin, Uninstalled REST, Unapproved Guest AJAX): +15
 *   - Auth Endpoint 403 / Credential Stuffing / XML-RPC: +10
 *   - Consecutive 404 Probes on .php / sensitive extensions: +4
 *   - Client-Hint / HTTP/2 Anomaly: +15
 *
 * Escalation Policy:
 *   - T < \theta_{PoW} (default: 40): Normal visitor traffic (no friction)
 *   - \theta_{PoW} <= T < 85: Stateless WebCrypto SHA-256 Proof-of-Work Challenge (k = 16 zero bits)
 *   - T >= 85: Temporary HTTP 429 Throttle (self-healing via decay) + PoW challenge
 *   - Threat-score events never authorize automated IP bans. Confirmed exploit containment is handled
 *     by FirewallEngine's private detector dispatch path.
 *
 * Author: Mir Alamin (WebCare Pro)
 * Senior Linux SysAdmin & WordPress Security Engineer
 */
class ThreatScoreTracker {

    public const OPTION_HIGH_RISK_IPS = 'webcareproscan_caf_high_risk_ips';
    public const TRANSIENT_PREFIX     = 'webcareproscan_tscore_';
    private const MAX_POW_ENTRIES     = 2000;
    public const MAX_SHARD_ENTRIES    = 256;
    public const MAX_SHARD_BYTES      = 65536;
    private const STATE_TTL_SECONDS   = 7200;

    /** @var bool Deterministic lock-contention test hook */
    public static bool $simulate_lock_failure_in_tests = false;

    /** @var bool Deterministic short-write test hook */
    public static bool $simulate_short_write_in_tests = false;

    /** @var bool Deterministic flush-failure test hook */
    public static bool $simulate_flush_failure_in_tests = false;

    /** @var bool Deterministic atomic-rename failure test hook */
    public static bool $simulate_rename_failure_in_tests = false;

    /** @var bool Deterministic chmod failure test hook */
    public static bool $simulate_chmod_failure_in_tests = false;

    // Exponential Decay Parameters
    public const HALF_LIFE_SECONDS    = 900;       // 15 minutes
    public const DECAY_LAMBDA         = 0.0007701635; // ln(2) / 900

    // Threat Escalation Thresholds
    public const THRESHOLD_POW        = 40.0;      // \theta_{PoW}: Trigger WebCrypto challenge
    public const THRESHOLD_THROTTLE   = 85.0;      // Severe behavioral score: temporary throttle
    public const THRESHOLD_HARD_BAN   = self::THRESHOLD_THROTTLE; // Deprecated compatibility alias

    // Event Score Weights (\Delta S)
    public const WEIGHT_CRITICAL_EXPLOIT = 85.0; // Deprecated compatibility value; caller claims are demoted
    public const WEIGHT_HONEYPOT         = 25.0;
    public const WEIGHT_DORMANT_SURF     = 15.0;
    public const WEIGHT_AUTH_VIOLATE     = 10.0;
    public const WEIGHT_PROBE_404        = 4.0;
    public const WEIGHT_HEADER_ANOMALY   = 15.0;
    public const MAX_CUSTOM_WEIGHT       = 25.0;

    /**
     * Record a security event for an IP and compute decayed threat score.
     *
     * @param string $ip Offending Client IP
     * @param string $event_type Event category; legacy 'critical_exploit' claims are treated as behavioral anomalies
     * @param float|null $custom_weight Optional explicit weight, normalized to the inclusive range 0.0-25.0
     * @param array|null $exploit_context Deprecated compatibility parameter; caller metadata never authorizes a ban
     * @return array Array containing ['score' => float, 'action' => 'allow'|'challenge'|'throttle', 'escalated' => bool]
     */
    public static function record_event(string $ip, string $event_type, ?float $custom_weight = null, ?array $exploit_context = null): array {
        if (empty($ip) || $ip === '127.0.0.1' || $ip === '::1') {
            return ['score' => 0.0, 'action' => 'allow', 'escalated' => false];
        }
        if (class_exists(ClientIpResolver::class) && ClientIpResolver::is_shared_proxy_peer($ip)) {
            return ['score' => 0.0, 'action' => 'allow', 'escalated' => false];
        }

        // Never accumulate threat scores for whitelisted IPs, administrators, or active shoppers
        if (class_exists('\\WebCareProScanner\\Firewall\\FirewallEngine') && \WebCareProScanner\Firewall\FirewallEngine::is_ip_whitelisted($ip)) {
            return ['score' => 0.0, 'action' => 'allow', 'escalated' => false];
        }
        if (class_exists('\\WebCareProScanner\\Firewall\\Core\\CommerceSessionGuard') && \WebCareProScanner\Firewall\Core\CommerceSessionGuard::has_active_shopper_session()) {
            return ['score' => 0.0, 'action' => 'allow', 'escalated' => false];
        }

        // Invalid overrides use the event's fixed weight; finite overrides cannot reduce scores or force a throttle.
        if ($custom_weight !== null) {
            if (!is_finite($custom_weight)) {
                $custom_weight = null;
            } else {
                $custom_weight = max(0.0, min(self::MAX_CUSTOM_WEIGHT, $custom_weight));
            }
        }

        // Do not treat caller-supplied rule metadata as proof that a detector ran.
        // Confirmed exploit bans are authorized only by FirewallEngine's private detector dispatch path.
        if ($event_type === 'critical_exploit') {
            $event_type = 'behavioral_anomaly';
            $custom_weight = min(self::MAX_CUSTOM_WEIGHT, $custom_weight ?? self::WEIGHT_HONEYPOT);
        }

        // Determine score increment
        $delta      = $custom_weight !== null ? $custom_weight : self::get_event_weight($event_type);
        $safe_event = substr(sanitize_key($event_type) ?: 'event', 0, 48);

        // Atomically execute read -> exponential decay -> weight addition -> bounded write under per-shard flock(LOCK_EX)
        $mutation = self::mutate_locked_ip_state($ip, static function (?array $state, int $now) use ($delta, $safe_event): array {
            $last_score = (float) ($state['score'] ?? 0.0);
            $last_time  = (int) ($state['time'] ?? $now);

            $time_diff     = max(0, $now - $last_time);
            $decayed_score = $last_score * exp(-self::DECAY_LAMBDA * $time_diff);
            $new_score     = round(min(100.0, max(0.0, $decayed_score + $delta)), 2);

            return [
                'score'       => $new_score,
                'time'        => $now,
                'last_event'  => $safe_event,
                'event_count' => (int) ($state['event_count'] ?? 0) + 1,
            ];
        });

        // Fail honestly when the authoritative shard lock cannot be acquired — never pretend a volatile
        // cache-only read/modify/write succeeded while the authoritative shard remains stale.
        if (empty($mutation['ok']) || !is_array($mutation['state'])) {
            return [
                'score'             => null,
                'action'            => 'unavailable',
                'escalated'         => false,
                'delta'             => $delta,
                'persisted'         => false,
                'lock_failed'       => true,
                'state_unavailable' => true,
                'reason'            => (string) ($mutation['reason'] ?? 'lock_contention'),
            ];
        }

        $locked_state = $mutation['state'];
        $new_score    = (float) $locked_state['score'];
        self::sync_ephemeral_mirrors($ip, $locked_state);

        // Determine Action & Escalation:
        // Threat scores cannot authorize automated IP bans; they only apply temporary throttling or PoW challenges.
        $action    = 'allow';
        $escalated = false;

        if ($new_score >= self::THRESHOLD_THROTTLE) {
            $action    = 'throttle';
            $escalated = true;
            self::mark_for_pow_challenge($ip);
        } elseif ($new_score >= self::THRESHOLD_POW) {
            $action    = 'challenge';
            $escalated = true;
            self::mark_for_pow_challenge($ip);
        }

        // Dual-Axis IPv6 /64 aggregate signal: fold discounted score into /64 prefix
        // without creating bans, so SLAAC IPv6 rotation triggers PoW/throttle while single users stay safe.
        if (str_contains($ip, ':') && !str_contains($ip, '/') && class_exists(ClientIpResolver::class)) {
            $v6_prefix = ClientIpResolver::get_bucket_ip($ip);
            $subnet_delta = round($delta * 0.35, 2);
            if ($v6_prefix !== '' && $v6_prefix !== $ip && $subnet_delta > 0.0) {
                $sub_mut = self::mutate_locked_ip_state($v6_prefix, static function (?array $state, int $now) use ($subnet_delta, $safe_event): array {
                    $last_score = (float) ($state['score'] ?? 0.0);
                    $last_time  = (int) ($state['time'] ?? $now);
                    $decayed    = $last_score * exp(-self::DECAY_LAMBDA * max(0, $now - $last_time));
                    return [
                        'score'       => round(min(100.0, max(0.0, $decayed + $subnet_delta)), 2),
                        'time'        => $now,
                        'last_event'  => $safe_event,
                        'event_count' => (int) ($state['event_count'] ?? 0) + 1,
                    ];
                });
                if (!empty($sub_mut['ok']) && is_array($sub_mut['state'])) {
                    $sub_score = (float) $sub_mut['state']['score'];
                    if ($sub_score >= self::THRESHOLD_THROTTLE && $action === 'allow') {
                        $action    = 'throttle';
                        $escalated = true;
                        self::mark_for_pow_challenge($ip);
                    } elseif ($sub_score >= self::THRESHOLD_POW && $action === 'allow') {
                        $action    = 'challenge';
                        $escalated = true;
                        self::mark_for_pow_challenge($ip);
                    }
                }
            }
        }

        return [
            'score'     => $new_score,
            'action'    => $action,
            'escalated' => $escalated,
            'delta'     => $delta,
            'persisted' => true,
        ];
    }

    /**
     * Get current decayed threat score with explicit availability metadata.
     *
     * @return array{available: bool, score: ?float, reason: string}
     */
    public static function get_current_score_with_status(string $ip): array {
        if (empty($ip) || $ip === '127.0.0.1' || $ip === '::1') {
            return ['available' => true, 'score' => 0.0, 'reason' => 'loopback'];
        }

        if (ClientIpResolver::is_shared_proxy_peer($ip)) {
            return ['available' => true, 'score' => 0.0, 'reason' => 'shared_proxy'];
        }

        // Whitelisted IPs and active shoppers always return 0.0 effective score
        if (class_exists('\\WebCareProScanner\\Firewall\\FirewallEngine') && \WebCareProScanner\Firewall\FirewallEngine::is_ip_whitelisted($ip)) {
            return ['available' => true, 'score' => 0.0, 'reason' => 'whitelisted'];
        }
        if (class_exists('\\WebCareProScanner\\Firewall\\Core\\CommerceSessionGuard') && \WebCareProScanner\Firewall\Core\CommerceSessionGuard::has_active_shopper_session()) {
            return ['available' => true, 'score' => 0.0, 'reason' => 'shopper'];
        }

        $res = self::get_ip_state_with_status($ip);
        if (empty($res['available'])) {
            return ['available' => false, 'score' => null, 'reason' => $res['reason']];
        }

        $state = $res['state'];
        if (empty($state['score'])) {
            return ['available' => true, 'score' => 0.0, 'reason' => $res['reason']];
        }

        $now = time();
        $time_diff = max(0, $now - (int) ($state['time'] ?? $now));
        $decayed = (float) $state['score'] * exp(-self::DECAY_LAMBDA * $time_diff);
        return ['available' => true, 'score' => round(max(0.0, $decayed), 2), 'reason' => $res['reason']];
    }

    /**
     * Get current decayed threat score for an IP without adding a new event.
     *
     * @param string $ip
     * @return float
     */
    public static function get_current_score(string $ip): float {
        $res = self::get_current_score_with_status($ip);
        return (float) ($res['score'] ?? 0.0);
    }

    /**
     * Resolve deterministic pre-flight enforcement action for an IP, propagating shard unavailability
     * explicitly rather than silently collapsing unavailable state to 0.0.
     *
     * @return array{action: string, score: ?float, available: bool, status_code: int, reason: string}
     */
    public static function inspect_client_threat_decision(string $ip, string $request_uri = '', string $user_agent = ''): array {
        if (empty($ip) || $ip === '127.0.0.1' || $ip === '::1') {
            return ['action' => 'allow', 'score' => 0.0, 'available' => true, 'status_code' => 200, 'reason' => 'loopback'];
        }

        // 1. Respect IP Whitelist before evaluating score or issuing any block/challenge
        if (class_exists('\\WebCareProScanner\\Firewall\\FirewallEngine') && \WebCareProScanner\Firewall\FirewallEngine::is_ip_whitelisted($ip)) {
            return ['action' => 'allow', 'score' => 0.0, 'available' => true, 'status_code' => 200, 'reason' => 'whitelisted'];
        }

        // 2. Exempt logged-in administrators, editors/builders, and active WooCommerce shoppers (parity with evaluate_client_verdict)
        if (
            (function_exists('is_user_logged_in') && is_user_logged_in() && function_exists('current_user_can') && current_user_can('manage_options'))
            || (class_exists(FirewallEngine::class) && (FirewallEngine::is_authenticated_administrator() || FirewallEngine::is_authenticated_editor_or_builder()))
        ) {
            return ['action' => 'allow', 'score' => 0.0, 'available' => true, 'status_code' => 200, 'reason' => 'privileged_session'];
        }
        if (class_exists('\\WebCareProScanner\\Firewall\\Core\\CommerceSessionGuard') && \WebCareProScanner\Firewall\Core\CommerceSessionGuard::has_active_shopper_session()) {
            return ['action' => 'allow', 'score' => 0.0, 'available' => true, 'status_code' => 200, 'reason' => 'shopper'];
        }

        $score_res = self::get_current_score_with_status($ip);
        if (empty($score_res['available'])) {
            // A host without an isolated score store supplies no evidence about this client.
            if ($score_res['reason'] === 'private_storage_unavailable') {
                return ['action' => 'allow', 'score' => null, 'available' => false, 'status_code' => 200, 'reason' => $score_res['reason']];
            }
            if (self::has_solved_pow_clearance($ip, $user_agent)) {
                return ['action' => 'allow', 'score' => null, 'available' => false, 'status_code' => 200, 'reason' => 'pow_cleared_under_contention'];
            }
            if (self::is_api_or_ajax_request($request_uri)) {
                return ['action' => 'throttle', 'score' => null, 'available' => false, 'status_code' => 429, 'reason' => $score_res['reason']];
            }
            return ['action' => 'challenge', 'score' => null, 'available' => false, 'status_code' => 403, 'reason' => $score_res['reason']];
        }

        $score = (float) ($score_res['score'] ?? 0.0);
        if ($score >= self::THRESHOLD_THROTTLE) {
            return ['action' => 'throttle', 'score' => $score, 'available' => true, 'status_code' => 429, 'reason' => 'threshold_throttle'];
        }
        if ($score >= self::THRESHOLD_POW) {
            if (self::has_solved_pow_clearance($ip, $user_agent)) {
                return ['action' => 'allow', 'score' => $score, 'available' => true, 'status_code' => 200, 'reason' => 'pow_cleared'];
            }
            return ['action' => 'challenge', 'score' => $score, 'available' => true, 'status_code' => 403, 'reason' => 'threshold_pow'];
        }

        return ['action' => 'allow', 'score' => $score, 'available' => true, 'status_code' => 200, 'reason' => 'below_threshold'];
    }

    /**
     * Pre-flight check: evaluate client on early request entry.
     * If score >= 85 (or API request under state unavailability without PoW clearance), rate limits with HTTP 429.
     * If score >= 40 (or document request under state unavailability without PoW clearance), invokes WebCrypto PoW challenge.
     *
     * @param string $ip
     * @return void
     */
    public static function inspect_client_threat(string $ip): void {
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        $uri = isset($_SERVER['REQUEST_URI']) && is_string($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '';
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        $ua  = isset($_SERVER['HTTP_USER_AGENT']) && is_string($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';

        $decision = self::inspect_client_threat_decision($ip, $uri, $ua);
        if ($decision['action'] === 'allow') {
            return;
        }

        if ($decision['action'] === 'throttle') {
            status_header(429);
            if (!$decision['available']) {
                header('Retry-After: 15');
                header('Content-Type: text/plain; charset=utf-8');
                header('X-WebCare-Threat-State: unavailable');
                echo 'Too Many Requests: Threat state temporarily unavailable under lock contention. Please retry shortly or include a solved PoW token.';
            } else {
                header('Retry-After: 60');
                header('Content-Type: text/plain; charset=utf-8');
                header('X-WebCare-Threat-Score: ' . (string) $decision['score']);
                echo 'Too Many Requests: Behavioral threat score threshold exceeded. Please wait 60 seconds and try again.';
            }
            exit;
        }

        if ($decision['action'] === 'challenge' && class_exists('\\WebCareProScanner\\Firewall\\BotReconDefense')) {
            BotReconDefense::verify_or_challenge_client();
        }
    }

    /**
     * Evaluate current client's decayed ThreatScore into a pipeline-safe WafVerdict.
     * Exempts loopback, allowlisted IPs, administrators/builders, active Woo/EDD shoppers,
     * and clients holding a valid solved WebCrypto PoW clearance cookie/header (below throttle ceiling).
     * Non-browser machine traffic with `skip_pow_challenge` skips browser PoW challenges while
     * still enforcing severe (`>= THRESHOLD_THROTTLE`) behavioral throttles.
     *
     * @param RequestContext       $ctx
     * @param array<string, mixed> $settings
     * @param array<string, mixed> $options
     * @return WafVerdict|null
     */
    public static function evaluate_client_verdict(RequestContext $ctx, array $settings = [], array $options = []): ?WafVerdict {
        $skip_pow_challenge = !empty($options['skip_pow_challenge']);
        $ip = $ctx->ip;
        if ($ip === '' || $ip === '127.0.0.1' || $ip === '::1') {
            return null;
        }

        if (empty($settings)) {
            $settings = class_exists(SettingsManager::class) ? SettingsManager::get_settings() : [];
        }
        if (array_key_exists('caf_threat_score_enabled', $settings) && empty($settings['caf_threat_score_enabled'])) {
            return null;
        }

        // 1. Respect admin/builder and IP allowlist exemptions
        if (
            (function_exists('current_user_can') && current_user_can('manage_options'))
            || (class_exists(FirewallEngine::class) && (FirewallEngine::is_authenticated_administrator() || FirewallEngine::is_authenticated_editor_or_builder()))
        ) {
            return null;
        }
        if (class_exists(AllowlistManager::class)) {
            $wl = AllowlistManager::check_ip_whitelist_context($ip, $settings);
            if (!empty($wl['is_whitelisted'])) {
                return null;
            }
        }

        // 2. Zero-Ban Commerce Policy: Active shoppers are never throttled by behavioral threat score
        if (class_exists(CommerceSessionGuard::class) && CommerceSessionGuard::has_active_shopper_session()) {
            return null;
        }

        $score_res = self::get_current_score_with_status($ip);
        if (empty($score_res['available'])) {
            // Abstain only from scoring. A busy or damaged existing shard still requires verification.
            if ($score_res['reason'] === 'private_storage_unavailable') {
                return null;
            }
            if (self::has_solved_pow_clearance($ip, $ctx->userAgent)) {
                return null;
            }

            if (self::is_api_or_ajax_request($ctx->uri) || $skip_pow_challenge) {
                return WafVerdict::rate_limit(
                    'WAF-THREAT-SCORE-UNAVAILABLE',
                    function_exists('did_action') && did_action('init')
                        ? __('Behavioral threat state is temporarily unavailable under contention. Retry shortly or present solved PoW clearance.', 'webcare-pro-security')
                        : 'Behavioral threat state is temporarily unavailable under contention. Retry shortly or present solved PoW clearance.',
                    [
                        'category'          => 'Behavioral Threat Defense',
                        'status_code'       => 429,
                        'retry_after'       => 15,
                        'state_unavailable' => true,
                        'reason'            => $score_res['reason'],
                    ]
                );
            }

            return WafVerdict::challenge(
                'WAF-THREAT-SCORE-UNAVAILABLE',
                function_exists('did_action') && did_action('init')
                    ? __('Behavioral threat state unavailable; WebCrypto Proof-of-Work verification required.', 'webcare-pro-security')
                    : 'Behavioral threat state unavailable; WebCrypto Proof-of-Work verification required.',
                [
                    'category'          => 'Behavioral Threat Defense',
                    'state_unavailable' => true,
                    'reason'            => $score_res['reason'],
                ]
            );
        }

        $score = (float) ($score_res['score'] ?? 0.0);
        if ($score <= 0.0) {
            return null;
        }

        // Tier 1: Severe cumulative behavioral anomaly (score >= 85) -> Self-healing 429 throttle
        if ($score >= self::THRESHOLD_THROTTLE) {
            return WafVerdict::rate_limit(
                'WAF-BEHAVIORAL-THREAT-SCORE',
                function_exists('did_action') && did_action('init')
                    ? __('Behavioral threat score threshold exceeded. Temporary rate limit enforced.', 'webcare-pro-security')
                    : 'Behavioral threat score threshold exceeded. Temporary rate limit enforced.',
                [
                    'category'     => 'Behavioral Threat Defense',
                    'status_code'  => 429,
                    'retry_after'  => 60,
                    'threat_score' => $score,
                ]
            );
        }

        // Tier 2: Suspicious behavioral velocity (40 <= score < 85) -> Step-up invisible WebCrypto PoW (or 429 on JSON APIs)
        if ($score >= self::THRESHOLD_POW) {
            if ($skip_pow_challenge) {
                return null;
            }
            if (self::has_solved_pow_clearance($ip, $ctx->userAgent)) {
                return null;
            }

            if (self::is_api_or_ajax_request($ctx->uri)) {
                return WafVerdict::rate_limit(
                    'WAF-THREAT-SCORE-JSON-RATELIMIT',
                    function_exists('did_action') && did_action('init')
                        ? __('Suspicious threat velocity detected. Please retry with solved PoW token.', 'webcare-pro-security')
                        : 'Suspicious threat velocity detected. Please retry with solved PoW token.',
                    [
                        'category'     => 'Behavioral Threat Defense',
                        'status_code'  => 429,
                        'retry_after'  => 30,
                        'threat_score' => $score,
                    ]
                );
            }

            return WafVerdict::challenge(
                'WAF-THREAT-SCORE-POW-CHALLENGE',
                function_exists('did_action') && did_action('init')
                    ? __('Suspicious behavioral threat velocity detected. WebCrypto PoW challenge required.', 'webcare-pro-security')
                    : 'Suspicious behavioral threat velocity detected. WebCrypto PoW challenge required.',
                [
                    'category'     => 'Behavioral Threat Defense',
                    'threat_score' => $score,
                ]
            );
        }

        return null;
    }

    /**
     * Check whether the client already presents a valid solved WebCrypto PoW clearance cookie or header.
     */
    private static function has_solved_pow_clearance(string $ip, string $user_agent): bool {
        if (!class_exists(BotReconDefense::class)) {
            return false;
        }
        return BotReconDefense::has_valid_clearance_cookie($ip, $user_agent)
            || BotReconDefense::verify_and_clear_pow_header($ip, $user_agent);
    }

    /**
     * Detect JSON / REST / AJAX / WooCommerce AJAX request surfaces.
     */
    private static function is_api_or_ajax_request(string $request_uri): bool {
        return (function_exists('wp_is_json_request') && wp_is_json_request())
            || (defined('REST_REQUEST') && REST_REQUEST)
            || (function_exists('wp_doing_ajax') && wp_doing_ajax())
            || str_contains($request_uri, '/wp-json/')
            || str_contains($request_uri, 'rest_route=')
            || str_contains($request_uri, 'wc-ajax=')
            || str_contains($request_uri, 'admin-ajax.php');
    }

    /**
     * Remove expired PoW entries and enforce upper capacity bound.
     *
     * @param array<string, mixed> $pow_ips
     * @return array<string, array<string, mixed>>
     */
    private static function prune_pow_registry(array $pow_ips, int $now): array {
        $active = [];
        foreach ($pow_ips as $entry_ip => $data) {
            if (!is_array($data)) {
                continue;
            }
            if ((int) ($data['expires_at'] ?? 0) > $now) {
                $active[(string) $entry_ip] = $data;
            }
        }
        if (count($active) > self::MAX_POW_ENTRIES) {
            uasort($active, static fn(array $a, array $b): int => ((int) ($a['expires_at'] ?? 0)) <=> ((int) ($b['expires_at'] ?? 0)));
            $active = array_slice($active, -self::MAX_POW_ENTRIES, null, true);
        }
        return $active;
    }

    /**
     * Mark IP in the PoW enforcement registry with pruning and strict retention cap.
     */
    private static function mark_for_pow_challenge(string $ip): void {
        $raw = get_option('webcareproscan_pow_enforced_ips', []);
        $now = time();
        $pow_ips = self::prune_pow_registry(is_array($raw) ? $raw : [], $now);

        if (!isset($pow_ips[$ip]) && count($pow_ips) >= self::MAX_POW_ENTRIES) {
            uasort($pow_ips, static fn(array $a, array $b): int => ((int) ($a['expires_at'] ?? 0)) <=> ((int) ($b['expires_at'] ?? 0)));
            $pow_ips = array_slice($pow_ips, -(self::MAX_POW_ENTRIES - 1), null, true);
        }

        $pow_ips[$ip] = [
            'ip'         => $ip,
            'marked_at'  => $now,
            'expires_at' => $now + 3600, // 1 hour PoW requirement
        ];
        \WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::update_internal_option('webcareproscan_pow_enforced_ips', $pow_ips, false);
    }

    /**
     * Get event score weight based on classification.
     */
    private static function get_event_weight(string $event_type): float {
        return match ($event_type) {
            'critical_exploit'   => self::WEIGHT_CRITICAL_EXPLOIT,
            'honeypot'           => self::WEIGHT_HONEYPOT,
            'dormant_surface'    => self::WEIGHT_DORMANT_SURF,
            'auth_fail',
            'auth_velocity'      => self::WEIGHT_AUTH_VIOLATE,
            'checkout_velocity',
            'commerce_velocity',
            'search_velocity'    => 3.0,
            'global_velocity'    => 5.0,
            'probe_404'          => self::WEIGHT_PROBE_404,
            'header_anomaly'     => self::WEIGHT_HEADER_ANOMALY,
            default              => 5.0,
        };
    }

    /**
     * Clear cached threat score state for a specific IP.
     *
     * @param string $ip
     * @return void
     */
    public static function reset_ip(string $ip): void {
        self::mutate_locked_ip_state($ip, static fn(?array $state, int $now): ?array => null);

        $key = self::TRANSIENT_PREFIX . substr(md5($ip), 0, 16);
        if (function_exists('apcu_delete') && ini_get('apc.enabled')) {
            apcu_delete($key);
        }
        delete_transient($key);
    }

    /**
     * Resolve locked vault shard file path for a given IP.
     */
    private static function get_shard_file_path(string $ip): string {
        $dir = WafVaultManager::require_private_subdir('tscore');
        if ($dir === null) {
            return '';
        }
        $shard = substr(md5($ip), 0, 2);
        return $dir . "/ts_{$shard}.json";
    }

    /**
     * Resolve dedicated stable lock-file path so atomic rename() of data shards never splits lock inodes.
     */
    private static function get_lock_file_path(string $ip): string {
        return self::get_shard_file_path($ip) . '.lock';
    }

    /**
     * Atomically mutate one IP entry inside a bounded, locked JSON shard via stable sidecar lock +
     * same-directory temp file + complete write verification + fflush() + atomic rename().
     *
     * @param string $ip
     * @param callable(array<string, mixed>|null, int): ?array<string, mixed> $mutator Returning null removes the entry.
     * @return array{ok: bool, state: ?array<string, mixed>, reason: string}
     */
    private static function mutate_locked_ip_state(string $ip, callable $mutator): array {
        if (self::$simulate_lock_failure_in_tests) {
            return ['ok' => false, 'state' => null, 'reason' => 'simulated_lock_failure'];
        }

        $file      = self::get_shard_file_path($ip);
        if ($file === '') {
            return ['ok' => false, 'state' => null, 'reason' => 'private_storage_unavailable'];
        }
        $lock_file = self::get_lock_file_path($ip);
        $dir       = dirname($file);
        if (!is_dir($dir) || !wp_is_writable($dir)) {
            return ['ok' => false, 'state' => null, 'reason' => 'shard_dir_unwritable'];
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        $lock_fp = @fopen($lock_file, 'c+');
        if (!$lock_fp) {
            return ['ok' => false, 'state' => null, 'reason' => 'shard_lock_open_failed'];
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        @chmod($lock_file, 0600);

        $locked = false;
        for ($i = 0; $i < 15; $i++) {
            if (@flock($lock_fp, LOCK_EX | LOCK_NB)) {
                $locked = true;
                break;
            }
            usleep(random_int(1500, 3500)); // Jittered bounded backoff (~38ms max)
        }
        if (!$locked) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($lock_fp);
            return ['ok' => false, 'state' => null, 'reason' => 'lock_contention'];
        }

        try {
            $store = [];
            if (is_file($file)) {
                $parsed_shard = self::parse_shard_contents($file);
                if (!$parsed_shard['valid']) {
                    // Fail closed on corrupt/unreadable shard rather than discarding other IPs in the shard
                    return ['ok' => false, 'state' => null, 'reason' => $parsed_shard['reason']];
                }
                $store = $parsed_shard['entries'];
            }

            $now       = time();
            $entry_key = substr(md5($ip), 0, 16);
            $pruned    = self::prune_and_bound_shard($store, $now, $entry_key);
            $store     = $pruned['entries'];
            $current   = isset($store[$entry_key]) && is_array($store[$entry_key]) ? $store[$entry_key] : null;
            $updated   = $mutator($current, $now);

            if ($updated === null) {
                unset($store[$entry_key]);
            } else {
                $store[$entry_key] = $updated;
            }

            $bounded = self::prune_and_bound_shard($store, $now, $updated !== null ? $entry_key : '');
            $encoded = $bounded['encoded'];
            if ($encoded === '') {
                return ['ok' => false, 'state' => null, 'reason' => 'shard_encode_failed'];
            }

            $payload      = $encoded;
            $expected_len = strlen($payload);
            $tmp_file     = $file . '.tmp.' . bin2hex(random_bytes(6));

            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
            $tmp_fp = @fopen($tmp_file, 'wb');
            if (!$tmp_fp) {
                return ['ok' => false, 'state' => null, 'reason' => 'shard_temp_open_failed'];
            }

            $write_target = self::$simulate_short_write_in_tests ? substr($payload, 0, max(1, $expected_len - 5)) : $payload;
            $target_len   = strlen($write_target);
            $total_written = 0;
            $write_ok      = true;

            while ($total_written < $target_len) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
                $chunk = @fwrite($tmp_fp, substr($write_target, $total_written));
                if (!is_int($chunk) || $chunk <= 0) {
                    $write_ok = false;
                    break;
                }
                $total_written += $chunk;
            }

            if (!$write_ok || $total_written !== $expected_len) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                @fclose($tmp_fp);
                wp_delete_file($tmp_file);
                return ['ok' => false, 'state' => null, 'reason' => 'shard_short_write'];
            }

            $flushed = self::$simulate_flush_failure_in_tests ? false : @fflush($tmp_fp);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            $closed  = @fclose($tmp_fp);
            if (!$flushed || !$closed) {
                wp_delete_file($tmp_file);
                return ['ok' => false, 'state' => null, 'reason' => 'shard_flush_failed'];
            }

            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            $tmp_chmod_ok = self::$simulate_chmod_failure_in_tests ? false : @chmod($tmp_file, 0600);
            if (!$tmp_chmod_ok) {
                wp_delete_file($tmp_file);
                return ['ok' => false, 'state' => null, 'reason' => 'shard_chmod_failed'];
            }

            // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename
            $renamed = self::$simulate_rename_failure_in_tests ? false : @rename($tmp_file, $file);
            if (!$renamed) {
                wp_delete_file($tmp_file);
                return ['ok' => false, 'state' => null, 'reason' => 'shard_rename_failed'];
            }

            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            $final_chmod_ok = self::$simulate_chmod_failure_in_tests ? false : @chmod($file, 0600);
            if (!$final_chmod_ok) {
                return ['ok' => false, 'state' => null, 'reason' => 'shard_chmod_failed'];
            }

            return ['ok' => true, 'state' => $updated, 'reason' => 'persisted'];
        } finally {
            @flock($lock_fp, LOCK_UN);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            @fclose($lock_fp);
        }
    }

    /**
     * Prune expired/negligible entries and enforce deterministic entry count and byte-size ceilings.
     *
     * @param array<string, mixed> $store
     * @return array<string, mixed>
     */
    private static function prune_and_bound_shard(array $store, int $now, string $preserve_key = ''): array {
        $cutoff = $now - self::STATE_TTL_SECONDS;
        $clean  = [];

        foreach ($store as $k => $entry) {
            if (!is_array($entry)) {
                continue;
            }
            $ts = (int) ($entry['time'] ?? 0);
            if ($ts < $cutoff) {
                continue;
            }
            $decayed = (float) ($entry['score'] ?? 0.0) * exp(-self::DECAY_LAMBDA * max(0, $now - $ts));
            if ($k !== $preserve_key && $decayed < 0.05) {
                continue;
            }
            $clean[(string) $k] = $entry;
        }

        if (count($clean) > self::MAX_SHARD_ENTRIES) {
            $clean = self::trim_lowest_priority_entries($clean, $now, $preserve_key, self::MAX_SHARD_ENTRIES);
        }

        $encoded = json_encode($clean);
        while (is_string($encoded) && strlen($encoded) > self::MAX_SHARD_BYTES && count($clean) > 1) {
            $target = max(1, (int) floor(count($clean) * 0.8));
            if ($target >= count($clean)) {
                $target = count($clean) - 1;
            }
            $clean   = self::trim_lowest_priority_entries($clean, $now, $preserve_key, $target);
            $encoded = json_encode($clean);
        }

        return [
            'entries' => $clean,
            'encoded' => is_string($encoded) ? $encoded : '',
        ];
    }

    /**
     * Retain top-$limit entries by decayed effective threat score (with recent timestamp tiebreaker),
     * always prioritizing $preserve_key when specified.
     *
     * @param array<string, array<string, mixed>> $entries
     * @return array<string, array<string, mixed>>
     */
    private static function trim_lowest_priority_entries(array $entries, int $now, string $preserve_key, int $limit): array {
        if ($limit <= 0) {
            return [];
        }
        uksort($entries, static function (string $ka, string $kb) use ($entries, $now, $preserve_key): int {
            if ($ka === $preserve_key && $kb !== $preserve_key) {
                return 1;
            }
            if ($kb === $preserve_key && $ka !== $preserve_key) {
                return -1;
            }
            $a  = $entries[$ka];
            $b  = $entries[$kb];
            $ta = (int) ($a['time'] ?? 0);
            $tb = (int) ($b['time'] ?? 0);
            $sa = (float) ($a['score'] ?? 0.0) * exp(-self::DECAY_LAMBDA * max(0, $now - $ta));
            $sb = (float) ($b['score'] ?? 0.0) * exp(-self::DECAY_LAMBDA * max(0, $now - $tb));
            $cmp = $sa <=> $sb;
            return $cmp !== 0 ? $cmp : ($ta <=> $tb);
        });

        return array_slice($entries, -$limit, null, true);
    }

    /**
     * Synchronize secondary ephemeral cache mirrors after authoritative shard update.
     */
    private static function sync_ephemeral_mirrors(string $ip, array $state): void {
        $key = self::TRANSIENT_PREFIX . substr(md5($ip), 0, 16);
        if (function_exists('apcu_store') && ini_get('apc.enabled')) {
            apcu_store($key, $state, self::STATE_TTL_SECONDS);
        }
        set_transient($key, $state, self::STATE_TTL_SECONDS);
    }

    /**
     * Read IP state with explicit availability reporting synchronized via the persistent shard lock file.
     *
     * @return array{available: bool, state: array<string, mixed>, reason: string}
     */
    public static function get_ip_state_with_status(string $ip): array {
        if (self::$simulate_lock_failure_in_tests) {
            return ['available' => false, 'state' => [], 'reason' => 'simulated_lock_failure'];
        }

        $file      = self::get_shard_file_path($ip);
        if ($file === '') {
            return ['available' => false, 'state' => [], 'reason' => 'private_storage_unavailable'];
        }
        $lock_file = self::get_lock_file_path($ip);
        if (is_file($file) || is_file($lock_file)) {
            $dir = dirname($file);
            if (!is_dir($dir) || !is_readable($dir)) {
                return ['available' => false, 'state' => [], 'reason' => 'shard_unreadable'];
            }

            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
            $lock_fp = @fopen($lock_file, 'c+');
            if (!$lock_fp) {
                return ['available' => false, 'state' => [], 'reason' => 'shard_lock_open_failed'];
            }

            $locked = false;
            for ($i = 0; $i < 8; $i++) {
                if (@flock($lock_fp, LOCK_SH | LOCK_NB)) {
                    $locked = true;
                    break;
                }
                usleep(random_int(1000, 2500));
            }

            if (!$locked) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                @fclose($lock_fp);
                return ['available' => false, 'state' => [], 'reason' => 'lock_contention'];
            }

            $file_present = false;
            $raw          = '';
            try {
                if (is_file($file)) {
                    $file_present = true;
                    if (!is_readable($file)) {
                        return ['available' => false, 'state' => [], 'reason' => 'shard_unreadable'];
                    }
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
                    $read_raw = @file_get_contents($file);
                    if (!is_string($read_raw)) {
                        return ['available' => false, 'state' => [], 'reason' => 'shard_read_failed'];
                    }
                    $raw = $read_raw;
                }
            } finally {
                @flock($lock_fp, LOCK_UN);
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                @fclose($lock_fp);
            }

            if ($file_present) {
                $parsed_shard = self::parse_shard_raw($raw);
                if (!$parsed_shard['valid']) {
                    return ['available' => false, 'state' => [], 'reason' => $parsed_shard['reason']];
                }

                $entry_key = substr(md5($ip), 0, 16);
                $entries   = $parsed_shard['entries'];
                if (isset($entries[$entry_key]) && is_array($entries[$entry_key])) {
                    $candidate = $entries[$entry_key];
                    if ((time() - (int) ($candidate['time'] ?? 0)) <= self::STATE_TTL_SECONDS) {
                        return ['available' => true, 'state' => $candidate, 'reason' => 'shard'];
                    }
                }
                return ['available' => true, 'state' => [], 'reason' => 'shard_miss'];
            }
        }

        $key = self::TRANSIENT_PREFIX . substr(md5($ip), 0, 16);
        if (function_exists('apcu_fetch') && ini_get('apc.enabled')) {
            $res = apcu_fetch($key);
            if (is_array($res)) {
                return ['available' => true, 'state' => $res, 'reason' => 'apcu'];
            }
        }

        $stored = get_transient($key);
        return ['available' => true, 'state' => is_array($stored) ? $stored : [], 'reason' => 'transient'];
    }

    /**
     * Read IP state from authoritative locked shard, falling back to ephemeral mirrors only when shard file does not exist.
     */
    private static function get_ip_state(string $ip): array {
        $res = self::get_ip_state_with_status($ip);
        return !empty($res['available']) ? $res['state'] : [];
    }

    /**
     * Read and strictly validate an existing ThreatScore shard file.
     *
     * @return array{valid: bool, entries: array<string, mixed>, reason: string}
     */
    private static function parse_shard_contents(string $file): array {
        if (!is_readable($file)) {
            return ['valid' => false, 'entries' => [], 'reason' => 'shard_unreadable'];
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
        $raw = @file_get_contents($file);
        if (!is_string($raw)) {
            return ['valid' => false, 'entries' => [], 'reason' => 'shard_read_failed'];
        }
        return self::parse_shard_raw($raw);
    }

    /**
     * Validate shard file guard header, JSON integrity, and per-entry schema.
     * Never silently collapses empty or malformed shards into a clean empty map.
     *
     * @return array{valid: bool, entries: array<string, mixed>, reason: string}
     */
    private static function parse_shard_raw(string $raw): array {
        if ($raw === '') {
            return ['valid' => false, 'entries' => [], 'reason' => 'shard_corrupt_empty'];
        }
        $parsed = json_decode($raw, true);
        if (json_last_error() !== JSON_ERROR_NONE || !is_array($parsed)) {
            return ['valid' => false, 'entries' => [], 'reason' => 'shard_corrupt_json'];
        }
        if (!empty($parsed) && array_is_list($parsed)) {
            return ['valid' => false, 'entries' => [], 'reason' => 'shard_corrupt_structure'];
        }
        $normalized = [];
        foreach ($parsed as $k => $v) {
            // PHP coerces canonical all-digit 16-hex JSON keys (e.g. "4924359755460825") to int under associative decode
            $key_str = (string) $k;
            if (preg_match('/^[0-9a-f]{16}$/i', $key_str) !== 1 || !is_array($v) || !isset($v['score'], $v['time']) || !is_numeric($v['score']) || !is_numeric($v['time'])) {
                return ['valid' => false, 'entries' => [], 'reason' => 'shard_corrupt_structure'];
            }
            $normalized[strtolower($key_str)] = $v;
        }
        return ['valid' => true, 'entries' => $normalized, 'reason' => 'shard_ok'];
    }

    /**
     * Get behavioral telemetry overview for administrative reporting (with expired PoW pruning).
     *
     * @return array
     */
    public static function get_telemetry(): array {
        $high_risk = get_option(self::OPTION_HIGH_RISK_IPS, []);
        $now = time();
        $pow_ips_raw = get_option('webcareproscan_pow_enforced_ips', []);
        $pow_ips = self::prune_pow_registry(is_array($pow_ips_raw) ? $pow_ips_raw : [], $now);

        $active_high_risk = [];

        if (is_array($high_risk)) {
            foreach ($high_risk as $ip => $data) {
                if (($data['expires_at'] ?? 0) > $now) {
                    $active_high_risk[] = $data;
                }
            }
        }

        return [
            'high_risk_ips_count' => count($active_high_risk),
            'high_risk_ips'       => array_slice($active_high_risk, 0, 25),
            'pow_active_count'    => count($pow_ips),
            'threshold_pow'       => self::THRESHOLD_POW,
            'threshold_throttle'  => self::THRESHOLD_THROTTLE,
            'threshold_ban'       => self::THRESHOLD_THROTTLE,
            'half_life_seconds'   => self::HALF_LIFE_SECONDS,
        ];
    }
}
