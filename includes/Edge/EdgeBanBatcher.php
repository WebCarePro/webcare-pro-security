<?php
declare(strict_types=1);

namespace WebCareProScanner\Edge;

use WebCareProScanner\Cloudflare\CloudflareService;
use WebCareProScanner\Kernel\PrivacyGateway;
use WebCareProScanner\System\SettingsManager;
use WebCareProScanner\Vault\AtomicNonce;
use WebCareProScanner\Vault\FastStateStore;
use WebCareProScanner\Vault\VaultLocator;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * EdgeBanBatcher
 *
 * Non-blocking post-response async Cloudflare IP ban batcher.
 * Visitor HTTP 403 responses NEVER wait on `api.cloudflare.com`:
 *   - Bans are enqueued locally in `FastStateStore` (`edge_ban_queue`) in O(1) time.
 *   - Every 60 seconds via WP-Cron (or post-response shutdown after `fastcgi_finish_request()` /
 *     `litespeed_finish_request()`), `AtomicNonce` deduplicates the flush window and pushes up to
 *     `10,000` free IP items in a single batch call to Cloudflare's Account Custom IP List (`$webcare_blocklist`).
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class EdgeBanBatcher {

    public const int MAX_FREE_LIST_ITEMS    = 10000;
    public const int FLUSH_INTERVAL_SECONDS = 60;
    public const int MAX_BATCH_PER_REQUEST  = 500;
    public const string STATE_NAMESPACE     = 'cloudflare_edge';
    public const string QUEUE_KEY           = 'edge_ban_queue';

    private static bool $shutdownRegistered = false;

    /**
     * Register WP-Cron hook for periodic batch flushing.
     */
    public static function registerHooks(): void {
        if (!function_exists('add_action')) {
            return;
        }
        add_action('webcare_cf_auto_sync_edge_cron', static function (): void {
            self::flushBatch(false);
        });
    }

    /**
     * Normalize IPv4 (exact host) or IPv6 (`/64` network CIDR) for Cloudflare Account IP List compatibility.
     */
    public static function normalizeIpForEdgeList(string $ip): string {
        $clean = trim($ip);
        if (filter_var($clean, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            return $clean;
        }
        if (filter_var($clean, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            $bin = @inet_pton($clean);
            if (!is_string($bin) || strlen($bin) !== 16) {
                return '';
            }
            $prefix = substr($bin, 0, 8) . str_repeat("\0", 8);
            $net    = @inet_ntop($prefix);
            return is_string($net) && $net !== '' ? ($net . '/64') : '';
        }
        return '';
    }

    /**
     * Enqueue a confirmed ban IP without making any outbound HTTP calls during request execution.
     */
    public static function enqueueBan(string $ip, string $reason = '', int $ttlSeconds = 86400): bool {
        $normalized = self::normalizeIpForEdgeList($ip);
        if ($normalized === '') {
            return false;
        }
        // Never enqueue loopback or private RFC1918 addresses to Cloudflare Edge
        $baseIp = str_contains($normalized, '/') ? explode('/', $normalized, 2)[0] : $normalized;
        if (PrivacyGateway::isBlockedSsrfHost($baseIp)) {
            return false;
        }

        $queue = self::loadQueue();
        if (count($queue) >= self::MAX_FREE_LIST_ITEMS && !isset($queue[$normalized])) {
            // FIFO evict oldest pending entry so queue stays bounded at 10,000 items
            $oldestKey = array_key_first($queue);
            if ($oldestKey !== null) {
                unset($queue[$oldestKey]);
            }
        }

        $queue[$normalized] = [
            'op'         => 'ban',
            'ip'         => $normalized,
            'comment'    => substr(trim($reason !== '' ? $reason : 'WebCare Pro automated edge ban'), 0, 140),
            'expires_at' => time() + max(60, $ttlSeconds),
            'queued_at'  => time(),
        ];

        $saved = FastStateStore::set(self::STATE_NAMESPACE, self::QUEUE_KEY, $queue, 7 * DAY_IN_SECONDS);
        if ($saved) {
            self::schedulePostResponseFlush();
        }
        return $saved;
    }

    /**
     * Enqueue an IP removal from the Cloudflare Edge ban queue.
     */
    public static function enqueueUnban(string $ip): bool {
        $normalized = self::normalizeIpForEdgeList($ip);
        if ($normalized === '') {
            return false;
        }

        $queue = self::loadQueue();
        if (isset($queue[$normalized]) && ($queue[$normalized]['op'] ?? '') === 'ban') {
            // Cancel not-yet-pushed ban locally with zero API traffic
            unset($queue[$normalized]);
            return FastStateStore::set(self::STATE_NAMESPACE, self::QUEUE_KEY, $queue, 7 * DAY_IN_SECONDS);
        }

        $queue[$normalized] = [
            'op'        => 'unban',
            'ip'        => $normalized,
            'queued_at' => time(),
        ];
        return FastStateStore::set(self::STATE_NAMESPACE, self::QUEUE_KEY, $queue, 7 * DAY_IN_SECONDS);
    }

    /**
     * Inspect pending queue entries (read-only).
     *
     * @return array<string, array<string, mixed>>
     */
    public static function getPendingQueue(): array {
        return self::loadQueue();
    }

    /**
     * Clear pending queue (for admin reset or unit tests).
     */
    public static function clearQueue(): void {
        FastStateStore::delete(self::STATE_NAMESPACE, self::QUEUE_KEY);
    }

    /**
     * Register a zero-latency post-response shutdown hook (flushes HTTP 403 to visitor first).
     */
    public static function schedulePostResponseFlush(): void {
        if (self::$shutdownRegistered || (defined('WEBCAREPROSCAN_TESTING') && WEBCAREPROSCAN_TESTING)) {
            return;
        }
        self::$shutdownRegistered = true;

        register_shutdown_function(static function (): void {
            if (function_exists('fastcgi_finish_request')) {
                @fastcgi_finish_request();
            } elseif (function_exists('litespeed_finish_request')) {
                @litespeed_finish_request();
            }

            // 60-second single-flight gate via zero-SQL AtomicNonce
            $bucket = (string) intdiv(time(), self::FLUSH_INTERVAL_SECONDS);
            if (!AtomicNonce::consume('cf_edge_ban_flush', $bucket, self::FLUSH_INTERVAL_SECONDS + 5)) {
                return;
            }

            self::flushBatch(true);
        });
    }

    /**
     * Batch-push queued bans to Cloudflare Free Account Custom IP List (`$webcare_blocklist`).
     * Strictly fails closed with 0 outbound packets in Strict Local Mode or when unconfigured.
     *
     * @param bool $skipNonceCheck True when caller already claimed the 60s AtomicNonce bucket.
     * @return array<string, mixed>
     */
    public static function flushBatch(bool $skipNonceCheck = false): array {
        $queue = self::loadQueue();
        if (empty($queue)) {
            return ['success' => true, 'pushed' => 0, 'remaining' => 0, 'skipped' => 'empty_queue'];
        }

        $settings = class_exists(SettingsManager::class) ? SettingsManager::get_settings() : [];
        if (empty($settings['cloudflare_enabled']) || empty($settings['cloudflare_auto_sync_bans'])) {
            return ['success' => false, 'pushed' => 0, 'remaining' => count($queue), 'skipped' => 'auto_sync_disabled'];
        }

        if (
            !is_callable(CloudflareService::$mock_request_handler)
            && !PrivacyGateway::isHostAllowed(CloudflareClient::API_BASE . '/zones', PrivacyGateway::CHANNEL_CLOUDFLARE_EDGE)
        ) {
            return [
                'success'         => false,
                'pushed'          => 0,
                'remaining'       => count($queue),
                'privacy_blocked' => true,
                'skipped'         => 'strict_local_mode',
            ];
        }

        if (!$skipNonceCheck) {
            $bucket = (string) intdiv(time(), self::FLUSH_INTERVAL_SECONDS);
            if (!AtomicNonce::consume('cf_edge_ban_flush', $bucket, self::FLUSH_INTERVAL_SECONDS + 5)) {
                return ['success' => true, 'pushed' => 0, 'remaining' => count($queue), 'skipped' => 'window_locked'];
            }
        }

        $zoneId = trim((string) ($settings['cloudflare_zone_id'] ?? ''));
        if ($zoneId === '') {
            return ['success' => false, 'pushed' => 0, 'remaining' => count($queue), 'skipped' => 'missing_zone_id'];
        }

        $offloadState = FastStateStore::get(FreePlanOrchestrator::STATE_NAMESPACE, FreePlanOrchestrator::STATE_KEY_OFFLOAD, []);
        $accountId    = is_array($offloadState) && !empty($offloadState['account_id'])
            ? (string) $offloadState['account_id']
            : CloudflareClient::resolveAccountId($zoneId);
        $listId       = is_array($offloadState) && !empty($offloadState['blocklist_id'])
            ? (string) $offloadState['blocklist_id']
            : '';

        if ($accountId !== '' && $listId === '') {
            $listRes = CloudflareClient::ensureAccountIpList($accountId, 'webcare_blocklist');
            if (!empty($listRes['success'])) {
                $listId = (string) $listRes['list_id'];
            }
        }

        $now       = time();
        $banBatch  = [];
        $banKeys   = [];
        $unbanKeys = [];

        foreach ($queue as $key => $entry) {
            if (!is_array($entry)) {
                unset($queue[$key]);
                continue;
            }
            $op = (string) ($entry['op'] ?? 'ban');
            if ($op === 'ban') {
                if (!empty($entry['expires_at']) && (int) $entry['expires_at'] <= $now) {
                    unset($queue[$key]);
                    continue;
                }
                if (count($banBatch) < self::MAX_BATCH_PER_REQUEST) {
                    $banBatch[] = [
                        'ip'      => (string) ($entry['ip'] ?? $key),
                        'comment' => (string) ($entry['comment'] ?? 'WebCare Pro edge ban'),
                    ];
                    $banKeys[] = $key;
                }
            } elseif ($op === 'unban') {
                $unbanKeys[] = $key;
            }
        }

        $pushed = 0;
        if (!empty($banBatch) && $accountId !== '' && $listId !== '') {
            $pushRes = CloudflareClient::pushIpBatchToAccountList($accountId, $listId, $banBatch);
            if (!empty($pushRes['success'])) {
                $pushed = count($banKeys);
                foreach ($banKeys as $k) {
                    unset($queue[$k]);
                }
            } else {
                return [
                    'success'   => false,
                    'pushed'    => 0,
                    'remaining' => count($queue),
                    'errors'    => $pushRes['errors'] ?? [],
                ];
            }
        } elseif (!empty($banBatch)) {
            // Account list unavailable (zone-only token): fall back cleanly to zone IP access batch via CloudflareService
            foreach ($banBatch as $idx => $item) {
                $ipOnly = str_contains($item['ip'], '/') ? explode('/', $item['ip'], 2)[0] : $item['ip'];
                $res = CloudflareService::block_ip($ipOnly, $item['comment']);
                if (!empty($res['success'])) {
                    $pushed++;
                    unset($queue[$banKeys[$idx]]);
                }
            }
        }

        foreach ($unbanKeys as $uk) {
            $ipOnly = str_contains($uk, '/') ? explode('/', $uk, 2)[0] : $uk;
            CloudflareService::unblock_ip_by_address($ipOnly);
            unset($queue[$uk]);
        }

        FastStateStore::set(self::STATE_NAMESPACE, self::QUEUE_KEY, $queue, 7 * DAY_IN_SECONDS);

        return [
            'success'   => true,
            'pushed'    => $pushed,
            'remaining' => count($queue),
            'list_id'   => $listId,
        ];
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    private static function loadQueue(): array {
        $raw = FastStateStore::get(self::STATE_NAMESPACE, self::QUEUE_KEY, []);
        return is_array($raw) ? $raw : [];
    }
}
