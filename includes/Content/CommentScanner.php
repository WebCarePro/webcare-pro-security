<?php
declare(strict_types=1);

namespace WebCareProScanner\Content;

use WebCareProScanner\Findings\Finding;

if (!defined('ABSPATH')) {
    exit;
}

class CommentScanner {

    public const MAX_FINDINGS_PER_TYPE = 150;

    private $url_scanner;
    private $spam_detector;

    public function __construct() {
        $this->url_scanner = new URLScanner();
        $this->spam_detector = new SpamDetector();
    }

    /**
     * Scan the wp_comments table for malicious payloads and spam.
     *
     * @param string $scan_id
     * @param int $batch_size
     * @return Finding[]
     */
    public function scan($scan_id, $batch_size = 300, ?array &$cursor = null) {
        $findings = [];
        $type_counts = $cursor['type_counts'] ?? [];
        $truncated_types = $cursor['truncated_types'] ?? [];

        $record_finding = static function (array $data) use (&$findings, &$type_counts, &$truncated_types): void {
            $type = (string) ($data['type'] ?? 'comment_anomaly');
            $count = $type_counts[$type] ?? 0;
            if ($count >= self::MAX_FINDINGS_PER_TYPE) {
                if (!isset($truncated_types[$type])) {
                    $truncated_types[$type] = true;
                    $findings[] = new Finding([
                        'engine'      => 'content-comments',
                        'type'        => $type . '_truncated',
                        'severity'    => (string) ($data['severity'] ?? 'medium'),
                        'confidence'  => 90,
                        'file_path'   => 'wp_comments [Summary Cap]',
                        'description' => sprintf(
                            /* translators: 1: finding type, 2: max rows cap */
                            __('Additional matching "%1$s" comment rows truncated after %2$d findings for memory safety.', 'webcare-pro-security'),
                            $type,
                            self::MAX_FINDINGS_PER_TYPE
                        ),
                        'evidence'    => sprintf('Cap reached: %d findings for type %s', self::MAX_FINDINGS_PER_TYPE, $type),
                    ]);
                }
                return;
            }
            $type_counts[$type] = $count + 1;
            $findings[] = new Finding($data);
        };

        foreach (ContentPage::rows(true, (int) $batch_size, $cursor) as $comment) {
            $comment_content = (string) ($comment['comment_content'] ?? '');

            // 1. Scan for XSS Payloads in comments
            if (preg_match('/(<script\b|<iframe\b|<svg\b|<object\b|<embed\b|\bon(?:mouseover|load|error|click|focus|toggle|begin|animationstart)\s*=|javascript\s*:)/i', $comment_content)) {
                $record_finding([
                    'engine'       => 'content-comments',
                    'type'         => 'xss_payload_in_comment',
                    'severity'     => 'high',
                    'confidence'   => 95,
                    'file_path'    => "comment:{$comment['comment_ID']} by {$comment['comment_author']}",
                    'description'  => "Cross-Site Scripting (XSS) payload detected in comment content. Unsanitized JavaScript execution risk for site visitors and administrators.",
                    'evidence'     => substr($comment_content, 0, 150),
                    'code_snippet' => $comment_content,
                ]);
            }

            // 1b. Scan for 2026–2027 Stored Indirect Prompt Injection & Unicode Tag-Plane Smuggling in comments
            if (class_exists('\\WebCareProScanner\\Security\\PromptInjectionGuard')) {
                $pi_res = \WebCareProScanner\Security\PromptInjectionGuard::inspect_prompt($comment_content, 'comment');
                if (!empty($pi_res['is_malicious']) && (int) ($pi_res['score'] ?? 0) >= 60) {
                    $record_finding([
                        'engine'       => 'content-comments',
                        'type'         => 'prompt_injection_in_comment',
                        'severity'     => 'critical',
                        'confidence'   => min(100, (int) $pi_res['score']),
                        'file_path'    => "comment:{$comment['comment_ID']} by {$comment['comment_author']}",
                        'description'  => 'Stored AI Indirect Prompt Injection / MCP tool-poisoning payload detected in comment.',
                        'evidence'     => implode(', ', (array) ($pi_res['matched_rules'] ?? ['prompt_injection'])),
                        'code_snippet' => substr($comment_content, 0, 250),
                    ]);
                }
            }

            // 2. Scan URLs in content and author URL
            $text_to_scan = $comment_content . "\n" . ($comment['comment_author_url'] ?? '');

            $url_hits = $this->url_scanner->scan_urls($text_to_scan);
            foreach ($url_hits as $hit) {
                $hit_evidence = $hit['url'] ?? ($hit['evidence'] ?? '');
                $hit_desc = $hit['desc'] ?? "Malicious or blacklisted URL found in comment: {$hit_evidence}";
                $record_finding([
                    'engine'       => 'content-comments',
                    'type'         => $hit['type'],
                    'severity'     => $hit['severity'],
                    'confidence'   => $hit['confidence'],
                    'file_path'    => "comment:{$comment['comment_ID']} by {$comment['comment_author']}",
                    'description'  => $hit_desc,
                    'evidence'     => $hit_evidence,
                    'code_snippet' => $comment_content,
                ]);
            }

            // 3. Scan for SEO Spam (Pharma, Casino, etc.)
            $spam_hits = $this->spam_detector->analyze($comment_content);
            foreach ($spam_hits as $hit) {
                $record_finding([
                    'engine'       => 'content-comments',
                    'type'         => $hit['type'],
                    'severity'     => $hit['severity'],
                    'confidence'   => $hit['confidence'],
                    'file_path'    => "comment:{$comment['comment_ID']} by {$comment['comment_author']}",
                    'description'  => $hit['desc'],
                    'evidence'     => $hit['evidence'],
                    'code_snippet' => $comment_content,
                ]);
            }
        }
        if ($cursor !== null) {
            $cursor['type_counts'] = $type_counts;
            $cursor['truncated_types'] = $truncated_types;
        }
        return $findings;
    }
}
