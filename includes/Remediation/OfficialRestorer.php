<?php
declare(strict_types=1);

namespace WebCareProScanner\Remediation;

use WebCareProScanner\Quarantine\CoreRepairManager;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * OfficialRestorer
 *
 * Clean-slate Remediation facade for restoring modified WordPress Core files
 * from official checksum-verified WordPress.org distributions inside an atomic
 * transactional rollback boundary.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final class OfficialRestorer {

    /**
     * Repair a single modified WordPress Core file from official upstream source.
     *
     * @return array<string, mixed>
     */
    public static function restoreCoreFile(string $filePath): array {
        $manager = new CoreRepairManager();
        $result  = $manager->repair_core_file($filePath);
        if (is_wp_error($result)) {
            return [
                'success' => false,
                'code'    => $result->get_error_code(),
                'message' => $result->get_error_message(),
            ];
        }
        return is_array($result) ? $result : ['success' => (bool) $result];
    }

    /**
     * Snapshot a file into a transactional remediation session prior to mutation.
     */
    public static function beginTransaction(string $title, string $reason = '', array $context = []): string {
        return TransactionalRemediation::start_transaction($title, $reason, $context);
    }

    /**
     * Record a pre-mutation file snapshot in an open remediation transaction.
     */
    public static function snapshotFile(string $txId, string $filePath, string $actionType = 'restore', ?int $issueId = null): bool {
        return TransactionalRemediation::record_file_snapshot($txId, $filePath, $actionType, $issueId);
    }

    /**
     * Commit a remediation transaction.
     *
     * @return array<string, mixed>
     */
    public static function commit(string $txId): array {
        return TransactionalRemediation::commit_transaction($txId);
    }

    /**
     * Roll back a remediation transaction and restore captured snapshots.
     *
     * @return array<string, mixed>
     */
    public static function rollback(string $txId): array {
        return TransactionalRemediation::rollback_transaction($txId);
    }
}
