<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall;

use WebCareProScanner\Core\MemoryGuard;
use WebCareProScanner\Core\PrivacyGate;

final class AdvisorySnapshotRefresh {
    // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Opt-in signed advisory data, parsed as JSON.
    public const string URL = 'https://raw.githubusercontent.com/WebCarePro/webcare-pro-security/refs/heads/advisory-feed/advisory-snapshot.json';
    private const int MAX_DOWNLOAD_BYTES = 2097152;

    public static function refresh(): array {
        if (!PrivacyGate::is_host_allowed(self::URL, PrivacyGate::CHANNEL_CVE_BULK_FEED)) {
            return ['success' => false, 'error' => __('Advisory downloads are disabled by the site privacy settings.', 'webcare-pro-security')];
        }
        if (array_diff_key(AdvisorySnapshotStore::get_trusted_public_keys(), array_fill_keys(AdvisorySnapshotStore::get_revoked_key_ids(), true)) === []) {
            return ['success' => false, 'error' => __('Configure a trusted advisory signing key before downloading updates.', 'webcare-pro-security')];
        }

        // Leave room for decoded arrays, canonical signature input and WordPress HTTP buffers.
        $limit = min(self::MAX_DOWNLOAD_BYTES, intdiv(MemoryGuard::get_remaining_budget_bytes(0.65), 48));
        if ($limit < 4096) {
            return ['success' => false, 'error' => __('There is insufficient PHP memory for an advisory download.', 'webcare-pro-security')];
        }

        $response = wp_safe_remote_get(self::URL, [
            'timeout' => 15,
            'redirection' => 0,
            'decompress' => false,
            'limit_response_size' => $limit + 1,
            'user-agent' => 'WebCarePro-AdvisoryFeed',
            'headers' => ['Accept' => 'application/json', 'Accept-Encoding' => 'identity'],
        ]);
        if (is_wp_error($response) || wp_remote_retrieve_response_code($response) !== 200) {
            return ['success' => false, 'error' => __('The signed advisory download is unavailable. The last imported snapshot has been retained.', 'webcare-pro-security')];
        }
        $body = wp_remote_retrieve_body($response);
        unset($response);
        if ($body === '' || strlen($body) > $limit || strlen($body) * 48 > MemoryGuard::get_remaining_budget_bytes(0.65)) {
            return ['success' => false, 'error' => __('The advisory response is empty or exceeds this request’s memory allowance.', 'webcare-pro-security')];
        }

        return AdvisorySnapshotStore::import_snapshot_json($body, require_newer: true);
    }
}
