<?php
declare(strict_types=1);

namespace WebCareProScanner\Scan;

use WebCareProScanner\Firewall\Core\WafVaultManager;
use WebCareProScanner\Vault\VaultLocator;

if (!defined('ABSPATH')) {
    exit;
}

/** Keep scan queues and reports together across REST, cron and CLI requests. */
final class ScanWorkspace {
    private const string OPTION = 'webcareproscan_scan_workspace';

    /** A privileged cron process must never replace private files with root-owned copies. */
    public static function canWriteAsOwner(): bool {
        try {
            $vault = VaultLocator::resolveRoot();
            $root = self::ownedRoot() ?? $vault;
            $history = $vault . '/collections/scans.ndjson';
            clearstatcache(true, $history);
            if (is_link($history) || (is_file($history) && (!is_readable($history) || !wp_is_writable($history)))) {
                return false;
            }
            $uid = self::writerUid();
            return $uid !== null && @fileowner($root) === $uid && @fileowner($vault) === $uid
                && (!is_file($history) || @fileowner($history) === $uid);
        } catch (\RuntimeException) {
            return false;
        }
    }

    private static function writerUid(): ?int {
        if (function_exists('posix_geteuid')) {
            return posix_geteuid();
        }
        // An empty temporary file reveals the effective writer, unlike getmyuid() which reports the script owner.
        $probe = @tmpfile();
        if (!$probe) {
            return null;
        }
        try {
            return fstat($probe)['uid'] ?? null;
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing removes the temporary file.
            fclose($probe);
        }
    }

    /** Provision only on a new scan, never during a status read or a worker retry. */
    public static function prepare(bool $needs_queue): bool {
        if (!defined('WEBCARE_WAF_STORAGE_DIR') && get_option(self::OPTION) === false
            && !VaultLocator::isOutsideDocroot()) {
            self::provision();
        }

        return self::directory('scan-vault') !== null
            && (!$needs_queue || self::directory('scan-sessions') !== null);
    }

    public static function directory(string $purpose): ?string {
        if (!in_array($purpose, ['scan-vault', 'scan-sessions'], true)) {
            return null;
        }
        if (defined('WEBCARE_WAF_STORAGE_DIR') || get_option(self::OPTION) === false) {
            return WafVaultManager::require_private_subdir($purpose);
        }

        $root = self::ownedRoot();
        if ($root === null) {
            return null;
        }
        $dir = $root . '/' . $purpose;
        if (!is_dir($dir) && !is_link($dir)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- Single private child, never recursively create ancestors.
            @mkdir($dir, 0700);
        }
        return self::privateDirectory($dir) ? $dir : null;
    }

    /** Only a random identifier and depth are stored. Never take a filesystem path from an option. */
    public static function ownedRoot(): ?string {
        $binding = get_option(self::OPTION);
        if (!is_string($binding) || !preg_match('/^([1-9]):([a-f0-9]{32})$/D', $binding, $parts)) {
            return null;
        }
        $site = realpath(ABSPATH);
        if (!$site) {
            return null;
        }
        $root = self::path($site, (int) $parts[1], $parts[2]);
        return self::privateDirectory($root) ? $root : null;
    }

    private static function path(string $site, int $depth, string $token): string {
        return dirname($site, $depth) . '/.webcare-scans-' . substr(hash('sha256', $site . '|' . $token), 0, 32);
    }

    private static function privateDirectory(string $dir): bool {
        $mode = @fileperms($dir);
        return $mode !== false && ($mode & 0077) === 0 && !is_link($dir)
            && is_dir($dir) && realpath($dir) === $dir && wp_is_writable($dir)
            && VaultLocator::isOutsideDocroot($dir);
    }

    private static function provision(): void {
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Match the canonical server root against WordPress ancestors before any write.
        $doc = $_SERVER['DOCUMENT_ROOT'] ?? null;
        $site = realpath(ABSPATH);
        if (!$site || !is_string($doc) || !str_starts_with($doc, '/') || str_contains($doc, "\0")) {
            return;
        }
        $web = @realpath($doc);
        if (!$web || !str_starts_with($site . '/', $web . '/')) {
            return;
        }
        $parent = dirname($web);
        $depth = 1 + substr_count(substr($site, strlen($web)), '/');
        $mode = @fileperms($parent);
        if ($parent === '/' || $depth > 9 || $mode === false || ($mode & 0022) !== 0
            || !wp_is_writable($parent) || @fileowner($parent) !== @fileowner($site)) {
            return;
        }

        $token = bin2hex(random_bytes(16));
        $root = self::path($site, $depth, $token);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- Exclusive, owner-only creation outside the served tree.
        if (!VaultLocator::isOutsideDocroot($root) || !@mkdir($root, 0700)) {
            return;
        }
        if (!self::privateDirectory($root) || !add_option(self::OPTION, $depth . ':' . $token, '', false)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Only the empty directory created by this attempt.
            @rmdir($root);
        }
    }
}
