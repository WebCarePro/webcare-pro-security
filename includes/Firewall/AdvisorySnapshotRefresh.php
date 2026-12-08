<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall;

use WebCareProScanner\Core\MemoryGuard;
use WebCareProScanner\Core\PrivacyGate;
use WebCareProScanner\Firewall\Core\FastLocalStore;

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

        $headers = ['Accept' => 'application/json', 'Accept-Encoding' => 'identity'];
        $status  = AdvisorySnapshotStore::get_status();
        if (!empty($status['has_snapshot']) && class_exists(FastLocalStore::class)) {
            $validators = FastLocalStore::get('advisory_feed', 'http_validators', null);
            if (is_array($validators)) {
                if (!empty($validators['etag']) && is_string($validators['etag'])) {
                    $headers['If-None-Match'] = $validators['etag'];
                }
                if (!empty($validators['last_modified']) && is_string($validators['last_modified'])) {
                    $headers['If-Modified-Since'] = $validators['last_modified'];
                }
            }
        }

        $response = \WebCareProScanner\Kernel\PrivacyGateway::httpRequest(
            \WebCareProScanner\Kernel\PrivacyGateway::CHANNEL_CVE_BULK_FEED,
            self::URL,
            [
                'method'              => 'GET',
                'timeout'             => 15,
                'redirection'         => 0,
                'decompress'          => false,
                'limit_response_size' => $limit + 1,
                'user-agent'          => 'WebCarePro-AdvisoryFeed',
                'headers'             => $headers,
            ]
        );
        if (is_wp_error($response)) {
            return ['success' => false, 'error' => __('The signed advisory download is unavailable. The last imported snapshot has been retained.', 'webcare-pro-security')];
        }

        $http_code = (int) wp_remote_retrieve_response_code($response);
        if ($http_code === 304) {
            return [
                'success'      => true,
                'not_modified' => true,
                'retained'     => true,
                'meta'         => AdvisorySnapshotStore::get_status(),
            ];
        }

        if ($http_code !== 200) {
            return ['success' => false, 'error' => __('The signed advisory download is unavailable. The last imported snapshot has been retained.', 'webcare-pro-security')];
        }

        $body = wp_remote_retrieve_body($response);
        $etag = wp_remote_retrieve_header($response, 'etag');
        $last_modified = wp_remote_retrieve_header($response, 'last-modified');
        unset($response);
        if ($body === '' || strlen($body) > $limit || strlen($body) * 48 > MemoryGuard::get_remaining_budget_bytes(0.65)) {
            return ['success' => false, 'error' => __('The advisory response is empty or exceeds this request’s memory allowance.', 'webcare-pro-security')];
        }

        $import_res = AdvisorySnapshotStore::import_snapshot_json($body, require_newer: true);
        if (!empty($import_res['success']) && class_exists(FastLocalStore::class)) {
            $new_validators = [];
            if (is_string($etag) && $etag !== '') {
                $new_validators['etag'] = sanitize_text_field($etag);
            }
            if (is_string($last_modified) && $last_modified !== '') {
                $new_validators['last_modified'] = sanitize_text_field($last_modified);
            }
            if (!empty($new_validators)) {
                FastLocalStore::set('advisory_feed', 'http_validators', $new_validators, 30 * DAY_IN_SECONDS);
            }
        }

        return $import_res;
    }
}
