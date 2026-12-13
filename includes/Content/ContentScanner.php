<?php
declare(strict_types=1);

namespace WebCareProScanner\Content;

use WebCareProScanner\Findings\Finding;

if (!defined('ABSPATH')) {
    exit;
}

class ContentScanner {

    private $html_analyzer;
    private $url_scanner;
    private $spam_detector;

    public function __construct() {
        $this->html_analyzer = new HTMLAnalyzer();
        $this->url_scanner = new URLScanner();
        $this->spam_detector = new SpamDetector();
    }

    /**
     * Run the content scanner across posts, pages, and comments in batches.
     *
     * @param string $scan_id
     * @param int $batch_size
     * @return Finding[]
     */
    public function scan($scan_id, $batch_size = 100) {
        $findings = $this->scan_posts_only($scan_id, $batch_size);
        $comment_findings = $this->scan_comments_only($scan_id, $batch_size);
        return array_merge($findings, $comment_findings);
    }

    /**
     * Scan posts and pages only.
     *
     * @param string $scan_id
     * @param int $batch_size
     * @return Finding[]
     */
    public function scan_posts_only($scan_id, $batch_size = 100, ?array &$cursor = null) {
        $findings = [];
        foreach (ContentPage::rows(false, (int) $batch_size, $cursor) as $post) {
            $full_text = $post['post_title'] . "\n" . $post['post_content'];

            // HTML cloak checks
            $html_hits = $this->html_analyzer->detect_hidden_elements($post['post_content']);
            foreach ($html_hits as $hit) {
                $findings[] = new Finding([
                    'engine'      => 'content-spam',
                    'type'        => $hit['type'],
                    'severity'    => $hit['severity'],
                    'confidence'  => $hit['confidence'],
                    'file_path'   => "post:{$post['ID']} ({$post['post_type']}) - \"{$post['post_title']}\"",
                    'description' => $hit['desc'],
                    'evidence'    => $hit['snippet'],
                    'code_snippet'=> $hit['snippet']
                ]);
            }

            // Spam pattern checks
            $spam_hits = $this->spam_detector->analyze($full_text);
            foreach ($spam_hits as $hit) {
                $findings[] = new Finding([
                    'engine'      => 'content-spam',
                    'type'        => $hit['type'],
                    'severity'    => $hit['severity'],
                    'confidence'  => $hit['confidence'],
                    'file_path'   => "post:{$post['ID']} ({$post['post_type']}) - \"{$post['post_title']}\"",
                    'description' => $hit['desc'],
                    'evidence'    => $hit['evidence']
                ]);
            }

            // URL checks
            $url_hits = $this->url_scanner->scan_urls($post['post_content']);
            foreach ($url_hits as $hit) {
                $findings[] = new Finding([
                    'engine'      => 'content-url',
                    'type'        => $hit['type'],
                    'severity'    => $hit['severity'],
                    'confidence'  => $hit['confidence'],
                    'file_path'   => "post:{$post['ID']} ({$post['post_type']}) - \"{$post['post_title']}\"",
                    'description' => $hit['desc'],
                    'evidence'    => "URL: " . $hit['url']
                ]);
            }
        }
        return $findings;
    }

    /**
     * Scan user comments only.
     *
     * @param string $scan_id
     * @param int $batch_size
     * @return Finding[]
     */
    public function scan_comments_only($scan_id, $batch_size = 100, ?array &$cursor = null) {
        $comment_scanner = new CommentScanner();
        return $comment_scanner->scan($scan_id, $batch_size, $cursor);
    }
}
