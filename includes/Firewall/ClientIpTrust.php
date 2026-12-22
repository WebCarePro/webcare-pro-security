<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall;

use WebCareProScanner\Firewall\Core\ClientIpResolver;
use WebCareProScanner\System\SettingsManager;
use WebCareProScanner\Vault\VaultLocator;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * ClientIpTrust
 *
 * Clean-slate Firewall domain proxy-trust and Cloudflare Origin Lock verifier.
 * Enforces constant-time verification of X-WebCare-Origin-Secret (plus legacy
 * X-Origin-Secret / CF-Origin-Secret aliases) or mTLS Authenticated Origin Pulls,
 * and loads verified local Cloudflare Anycast CIDRs with zero outbound egress.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class ClientIpTrust {

    public const array ORIGIN_SECRET_SERVER_KEYS = [
        'HTTP_X_WEBCARE_ORIGIN_SECRET',
        'HTTP_X_ORIGIN_SECRET',
        'HTTP_CF_ORIGIN_SECRET',
    ];

    /** @var list<string>|null */
    private static ?array $cachedCidrs = null;

    public static function resetCache(): void {
        self::$cachedCidrs = null;
        ClientIpResolver::reset_cache();
    }

    /**
     * Load verified Cloudflare Anycast IPv4 + IPv6 CIDRs from local intelligence metadata
     * (with optional Ed25519-verified Vault override when present). Zero outbound egress.
     *
     * @return list<string>
     */
    public static function getCloudflareCidrs(): array {
        if (self::$cachedCidrs !== null) {
            return self::$cachedCidrs;
        }

        $cidrs = [];

        // 1. Optional Ed25519-verified local Vault refresh override
        if (class_exists(VaultLocator::class) && function_exists('sodium_crypto_sign_verify_detached')) {
            $intelDir = VaultLocator::getIntelligenceDir();
            $jsonPath = $intelDir . '/cloudflare-ips.json';
            $sigPath  = $intelDir . '/cloudflare-ips.json.sig';
            if (is_file($jsonPath) && is_readable($jsonPath) && is_file($sigPath) && is_readable($sigPath)) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Private Vault signed CIDR metadata read.
                $rawJson = @file_get_contents($jsonPath, false, null, 0, 65536);
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Private Vault detached signature read.
                $rawSig  = trim((string) @file_get_contents($sigPath, false, null, 0, 512));
                if (is_string($rawJson) && $rawJson !== '' && json_validate($rawJson) && strlen($rawSig) === 128 && ctype_xdigit($rawSig)) {
                    $pubHex = self::getPinnedMetadataPublicKeyHex();
                    $pubBin = $pubHex !== '' ? @hex2bin($pubHex) : false;
                    $sigBin = @hex2bin($rawSig);
                    if (
                        is_string($pubBin) && strlen($pubBin) === SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES
                        && is_string($sigBin) && strlen($sigBin) === SODIUM_CRYPTO_SIGN_BYTES
                        && @sodium_crypto_sign_verify_detached($sigBin, $rawJson, $pubBin)
                    ) {
                        $decoded = json_decode($rawJson, true);
                        if (is_array($decoded)) {
                            $cidrs = self::extractValidCidrs($decoded);
                        }
                    }
                }
            }
        }

        // 2. Bundled verified local intelligence/cloudflare-ips.php
        if (empty($cidrs)) {
            $bundledPath = (defined('WEBCAREPROSCAN_PATH') ? rtrim((string) WEBCAREPROSCAN_PATH, '/\\') : dirname(__DIR__, 2))
                . '/intelligence/cloudflare-ips.php';
            if (is_file($bundledPath) && is_readable($bundledPath)) {
                // phpcs:ignore WordPressVIPMinimum.Files.IncludingFile.UsingVariable -- Bundled plugin intelligence metadata file.
                $data = @include $bundledPath;
                if (is_array($data)) {
                    $cidrs = self::extractValidCidrs($data);
                }
            }
        }

        if (empty($cidrs)) {
            $cidrs = [
                '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
                '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
                '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
                '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
                '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32',
                '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
            ];
        }

        self::$cachedCidrs = $cidrs;
        return self::$cachedCidrs;
    }

    /**
     * Constant-time verification of Cloudflare Origin Secret header
     * (`X-WebCare-Origin-Secret` primary, plus `X-Origin-Secret` / `CF-Origin-Secret` aliases).
     *
     * @param string                    $expectedSecret
     * @param array<string, mixed>|null $server Optional $_SERVER override.
     */
    public static function verifyOriginSecret(string $expectedSecret, ?array $server = null): bool {
        if ($expectedSecret === '') {
            return false;
        }

        $srv            = $server ?? $_SERVER;
        $incomingSecret = '';

        foreach (self::ORIGIN_SECRET_SERVER_KEYS as $headerKey) {
            if (isset($srv[$headerKey]) && is_string($srv[$headerKey])) {
                // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Exact secret bytes are length and control-char validated before hash_equals().
                $candidate = $server === null ? (string) wp_unslash($srv[$headerKey]) : $srv[$headerKey];
                if ($candidate !== '') {
                    $incomingSecret = $candidate;
                    break;
                }
            }
        }

        $len = strlen($incomingSecret);
        if ($len === 0 || $len > 512 || preg_match('/[\x00-\x1F\x7F]/', $incomingSecret) === 1) {
            return false;
        }

        return hash_equals($expectedSecret, $incomingSecret);
    }

    /** SHA-256 of a dedicated zone/hostname client certificate, set by the host. */
    public static function certificatePin(): string {
        $pin = defined('WEBCAREPROSCAN_CF_MTLS_SHA256') ? WEBCAREPROSCAN_CF_MTLS_SHA256 : '';
        return is_string($pin) && preg_match('/^[a-f0-9]{64}$/iD', $pin) === 1 ? strtolower($pin) : '';
    }

    /** @param array<string,mixed>|null $server */
    public static function hasVerifiedMtls(?array $server = null): bool {
        $srv = $server ?? $_SERVER;
        $pin = self::certificatePin();
        $cert = $srv['SSL_CLIENT_CERT'] ?? '';
        if ($pin === '' || ($srv['SSL_CLIENT_VERIFY'] ?? '') !== 'SUCCESS'
            || !is_string($cert) || $cert === '' || strlen($cert) > 16384
        ) {
            return false;
        }
        $fingerprint = openssl_x509_fingerprint($cert, 'sha256');
        return is_string($fingerprint) && hash_equals($pin, $fingerprint);
    }

    /** Check the connection after verifying the immediate Cloudflare peer. A set secret is mandatory.
     * @param array<string,mixed> $settings
     * @param array<string,mixed>|null $server
     */
    public static function hasOriginProof(array $settings, ?array $server = null): bool {
        $secret = $settings['waf_cloudflare_origin_secret'] ?? '';
        if (!is_string($secret)) {
            return false;
        }
        return $secret !== '' ? self::verifyOriginSecret($secret, $server) : self::hasVerifiedMtls($server);
    }

    /** @param array<string,mixed>|null $server */
    public static function isVerifiedOriginLockRequest(?array $server = null): bool {
        return ClientIpResolver::is_trusted_cloudflare_request()
            && ($server === null || self::hasOriginProof(SettingsManager::get_settings(), $server));
    }

    public static function resolveClientIp(): string {
        return ClientIpResolver::get_client_ip();
    }

    /**
     * @return array{remote_peer_ip:string,verified_client_ip:string,proxy_trust_state:string}
     */
    public static function getTrustContract(): array {
        return ClientIpResolver::get_trust_contract();
    }

    /**
     * @param array<string, mixed> $data
     * @return list<string>
     */
    private static function extractValidCidrs(array $data): array {
        $raw   = array_merge(
            is_array($data['ipv4'] ?? null) ? $data['ipv4'] : [],
            is_array($data['ipv6'] ?? null) ? $data['ipv6'] : []
        );
        $valid = [];
        foreach ($raw as $entry) {
            if (!is_string($entry)) {
                continue;
            }
            $cidr = trim($entry);
            if ($cidr === '' || !str_contains($cidr, '/')) {
                continue;
            }
            [$ip, $prefix] = explode('/', $cidr, 2);
            if (filter_var($ip, FILTER_VALIDATE_IP) && ctype_digit($prefix)) {
                $valid[] = $cidr;
            }
        }
        return array_values(array_unique($valid));
    }

    private static function getPinnedMetadataPublicKeyHex(): string {
        if (class_exists(\WebCareProScanner\Scanner\CleanHashFilter::class)) {
            return \WebCareProScanner\Scanner\CleanHashFilter::getPinnedPublicKeyHex();
        }
        return '';
    }
}
