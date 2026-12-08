<?php
declare(strict_types=1);

namespace WebCareProScanner\Kernel;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * EnvironmentGate
 *
 * Fail-closed modern platform and OS runtime validator enforcing:
 * - WordPress 7.0+
 * - PHP 8.3+ (64-bit)
 * - 64-bit Linux server OS (PHP_OS_FAMILY === 'Linux', PHP_INT_SIZE === 8)
 * - OpenSSL 3.0+ (OPENSSL_VERSION_NUMBER >= 0x30000000)
 * - Mandatory ext-sodium (Ed25519 signature verification)
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final readonly class EnvironmentGate {

    public const string MIN_PHP_VERSION            = '8.3.0';
    public const string MIN_WP_VERSION             = '7.0';
    public const int    MIN_OPENSSL_VERSION_NUMBER = 0x30000000; // OpenSSL 3.0.0

    /**
     * Evaluate runtime platform prerequisites cleanly with deterministic test-parameter injection.
     *
     * @param string|null $wpVersion
     * @param string|null $phpVersion
     * @param string|null $osFamily
     * @param int|null    $intSize
     * @param int|null    $opensslVersionNumber
     * @param bool|null   $hasSodium
     * @param bool|null   $allowCliTestBypass
     * @return array{compatible: bool, failures: array<string, string>}
     */
    public static function evaluate(
        ?string $wpVersion = null,
        ?string $phpVersion = null,
        ?string $osFamily = null,
        ?int $intSize = null,
        ?int $opensslVersionNumber = null,
        ?bool $hasSodium = null,
        ?bool $allowCliTestBypass = null
    ): array {
        $effectiveCliTestBypass = $allowCliTestBypass
            ?? (defined('WEBCARE_TESTING') && WEBCARE_TESTING && PHP_SAPI === 'cli');

        $resolvedPhp     = $phpVersion ?? PHP_VERSION;
        $resolvedWp      = $wpVersion ?? (isset($GLOBALS['wp_version']) && is_string($GLOBALS['wp_version']) ? $GLOBALS['wp_version'] : '');
        $resolvedOs      = $osFamily ?? PHP_OS_FAMILY;
        $resolvedIntSize = $intSize ?? PHP_INT_SIZE;
        $resolvedOpenssl = $opensslVersionNumber ?? (defined('OPENSSL_VERSION_NUMBER') ? (int) OPENSSL_VERSION_NUMBER : 0);
        $resolvedSodium  = $hasSodium ?? (extension_loaded('sodium') && function_exists('sodium_crypto_sign_verify_detached'));

        $failures = [];

        if (!version_compare($resolvedPhp, self::MIN_PHP_VERSION, '>=')) {
            $failures['php_version'] = sprintf('PHP %1$s+ is required (detected %2$s).', self::MIN_PHP_VERSION, $resolvedPhp);
        }

        if ($resolvedWp === '' || !version_compare($resolvedWp, self::MIN_WP_VERSION, '>=')) {
            $failures['wp_version'] = sprintf(
                'WordPress %1$s+ is required (detected %2$s).',
                self::MIN_WP_VERSION,
                $resolvedWp !== '' ? $resolvedWp : 'unknown'
            );
        }

        if ($resolvedIntSize !== 8) {
            $failures['php_64bit'] = 'A 64-bit PHP runtime (PHP_INT_SIZE === 8) is required.';
        }

        $bypassHostOs = ($osFamily === null && $effectiveCliTestBypass);
        if (!$bypassHostOs && $resolvedOs !== 'Linux') {
            $failures['linux_os'] = sprintf('A modern 64-bit Linux server OS is required (detected %s).', $resolvedOs);
        }

        if ($resolvedOpenssl < self::MIN_OPENSSL_VERSION_NUMBER) {
            $failures['openssl_v3'] = 'OpenSSL 3.0+ with AES-256-GCM support is required.';
        }

        $bypassHostSodium = ($hasSodium === null && $effectiveCliTestBypass);
        if (!$bypassHostSodium && !$resolvedSodium) {
            $failures['ext_sodium'] = 'PHP ext-sodium (Ed25519 cryptographic signature support) is required.';
        }

        return [
            'compatible' => $failures === [],
            'failures'   => $failures,
        ];
    }

    /**
     * Format unmet environment requirements into a concise, safe plain-text message.
     *
     * @param array<string, string> $failures
     */
    public static function formatFailureNotice(array $failures): string {
        $canTranslate = function_exists('did_action') && did_action('init') && function_exists('__');
        $prefix = $canTranslate
            ? __('WebCare Pro Security & Firewall requires WordPress 7.0+, PHP 8.3+ (64-bit), 64-bit Linux, OpenSSL 3.0+, and ext-sodium.', 'webcare-pro-security')
            : 'WebCare Pro Security & Firewall requires WordPress 7.0+, PHP 8.3+ (64-bit), 64-bit Linux, OpenSSL 3.0+, and ext-sodium.';

        if ($failures === []) {
            return $prefix;
        }

        return $prefix . ' ' . implode(' ', array_values($failures));
    }
}
