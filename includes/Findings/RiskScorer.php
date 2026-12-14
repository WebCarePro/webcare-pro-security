<?php
declare(strict_types=1);
namespace WebCareProScanner\Findings;

if (!defined('ABSPATH')) {
    exit;
}

class RiskScorer {

    /**
     * Compute risk score (0-100), risk level, and count breakdown from a list of findings.
     *
     * @param iterable<Finding|array> $findings
     * @return array
     */
    public function calculate($findings) {
        $counts = [
            'critical' => 0,
            'high'     => 0,
            'medium'   => 0,
            'low'      => 0,
            'info'     => 0
        ];

        $raw_score = 0;
        $coverage = $maintenance = $reviews = 0;
        $review_score = 0.0;
        $open_count = $all_count = 0;

        foreach ($findings as $finding) {
            ++$all_count;
            $f_data = is_array($finding) ? $finding : (method_exists($finding, 'to_array') ? $finding->to_array() : (array) $finding);
            $status = strtolower($f_data['status'] ?? 'open');

            // Quarantined, repaired, or ignored/whitelisted findings are neutralized and do NOT contribute to the active site risk score.
            if ($status !== 'open' || !empty($f_data['is_whitelisted'])) {
                continue;
            }

            $open_count++;
            $severity = strtolower($f_data['severity'] ?? 'medium');
            $confidence = isset($f_data['confidence']) ? floatval($f_data['confidence']) : 100;
            // Normalize confidence to 0.0 - 1.0
            $conf_factor = $confidence > 1.0 ? ($confidence / 100.0) : $confidence;

            if (isset($counts[$severity])) {
                $counts[$severity]++;
            } else {
                $counts['medium']++;
                $severity = 'medium';
            }

            // Weighted point system
            $type = $f_data['type'] ?? '';
            if (str_ends_with($type, '_checksums_unavailable')) {
                ++$coverage;
                continue;
            }
            if (in_array($type, ['outdated_plugin', 'outdated_theme', 'outdated_core'], true)) {
                $evidence = $f_data['evidence'] ?? [];
                if (is_string($evidence)) {
                    $evidence = json_decode($evidence, true);
                }
                if (empty($f_data['has_cve']) && empty($f_data['cves']) && empty($evidence['has_cve']) && empty($evidence['cves'])) {
                    ++$maintenance;
                    continue;
                }
            }
            if (($f_data['engine'] ?? '') === 'extension-review' && in_array($severity, ['info', 'medium'], true)) {
                ++$reviews;
                if ($severity === 'medium') {
                    $review_score += 5 * $conf_factor;
                }
                continue;
            }
            switch ($severity) {
                case 'critical':
                    $raw_score += 40 * $conf_factor;
                    break;
                case 'high':
                    $raw_score += 15 * $conf_factor;
                    break;
                case 'medium':
                    $raw_score += 5 * $conf_factor;
                    break;
                case 'low':
                    $raw_score += 1 * $conf_factor;
                    break;
                case 'info':
                default:
                    $raw_score += 0;
                    break;
            }
        }

        // Cap at 100
        $risk_score = min(100, (int) round($raw_score + min(10, $review_score)));

        // Assign risk level based on point 43 of specifications
        if ($risk_score >= 80) {
            $level = 'CRITICAL RISK';
        } elseif ($risk_score >= 60) {
            $level = 'HIGH RISK';
        } elseif ($risk_score >= 40) {
            $level = 'MODERATE RISK';
        } elseif ($risk_score >= 20) {
            $level = 'LOW RISK';
        } else {
            $level = $coverage ? 'INTEGRITY UNVERIFIED' : ($reviews ? 'REVIEW PENDING' : 'LOW RISK');
        }

        return [
            'score'       => $risk_score,
            'unverified'  => $coverage,
            'maintenance' => $maintenance,
            'extension_reviews' => $reviews,
            'level'       => $level,
            'counts'      => $counts,
            'total'       => $open_count,
            'all_total'   => $all_count,
        ];
    }

    /**
     * Get aggregate site security health summary.
     *
     * @return array
     */
    public function get_site_health(): array {
        $issues = \WebCareProScanner\Vault\SqliteVault::listOpenFindings(10000);

        $calc = $this->calculate($issues);
        $score = $calc['score'];

        $grade = 'A+';
        $status = 'healthy';
        if ($calc['unverified'] || $calc['extension_reviews']) {
            $grade = 'Pending';
            $status = 'review';
        }
        if ($score >= 80) {
            $grade = 'F';
            $status = 'critical';
        } elseif ($score >= 60) {
            $grade = 'D';
            $status = 'high_risk';
        } elseif ($score >= 40) {
            $grade = 'C';
            $status = 'warning';
        } elseif ($score >= 20) {
            $grade = 'B';
            $status = 'fair';
        }

        return [
            'risk_score'     => $score,
            'grade'          => $grade,
            'status'         => $status,
            'total_issues'   => $calc['total'],
            'critical_count' => $calc['counts']['critical'] ?? 0,
            'high_count'     => $calc['counts']['high'] ?? 0,
            'breakdown'      => $calc['counts'],
        ];
    }
}
