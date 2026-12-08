<?php
declare(strict_types=1);

namespace WebCareProScanner\Remediation;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * SurgicalCleaner
 *
 * Clean-slate Remediation facade for AST-safe surgical malware disinfection,
 * syntax verification, and transactional snapshot restoration.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class SurgicalCleaner {

    /**
     * Preview surgical disinfection diff without modifying disk state.
     *
     * @return array<string, mixed>
     */
    public static function preview(string $filePath): array {
        return SurgicalDisinfector::preview($filePath);
    }

    /**
     * Surgically disinfect an infected PHP file with automatic syntax validation and snapshot backup.
     *
     * @param array<string, mixed> $options
     * @return array<string, mixed>
     */
    public static function disinfect(string $filePath, array $options = []): array {
        $dryRun = !empty($options['dry_run']);
        return SurgicalDisinfector::disinfect($filePath, $dryRun);
    }

    /**
     * Validate PHP token stream and syntax balance prior to committing a cleaned file.
     *
     * @return array<string, mixed>
     */
    public static function validatePhpSyntax(string $code): array {
        return SurgicalDisinfector::validate_php_syntax_and_balance($code);
    }

    /**
     * Restore a pre-disinfection snapshot back to its target path.
     */
    public static function restoreSnapshot(string $snapshotPath, string $targetPath): bool {
        return SurgicalDisinfector::restore_snapshot($snapshotPath, $targetPath);
    }
}
