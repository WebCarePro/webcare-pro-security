<?php
declare(strict_types=1);

namespace WebCareProScanner\Security;

if (!defined('ABSPATH')) {
    exit;
}

final class EvidenceRedactor {
    public static function request_path(string $url): string {
        $path = wp_parse_url($url, PHP_URL_PATH);
        if (!is_string($path) && str_starts_with($url, '//')) {
            $path = wp_parse_url('/' . ltrim($url, '/'), PHP_URL_PATH);
        }
        return is_string($path) ? substr(self::text($path), 0, 500) : '';
    }

    public static function text(string $text): string {
        $text = (string) preg_replace(
            '/\b(?:pwd|password|pass|user_pass|new_pass|db_password|secret|token|access_token|refresh_token|cart-token|cart_token|authorization|nonce|_wpnonce|cookie|api_key|apikey|app_password|order_key|reset_key|client_secret|(?:auth|secure_auth|logged_in|nonce)_(?:key|salt))\b[\x22\x27]?[ \t]*[:=,][ \t]*(?:(?:Basic|Bearer)[ \t]+[^\s,;]+|\x22[^\x22\r\n]*\x22|\x27[^\x27\r\n]*\x27|[^&\s,;\x22\x27]+)/i',
            '[redacted credential]',
            $text
        );
        $text = (string) preg_replace('/\b(?:Basic|Bearer)[ \t]+[A-Za-z0-9_.~+\/=\-]+/i', '[redacted authorization]', $text);
        $text = (string) preg_replace_callback('~https?://[^\s<>\x22\x27]+~i', static function (array $match): string {
            return (string) preg_replace('/[?#].*$/s', '', $match[0]);
        }, $text);
        $text = (string) preg_replace('~(/[^\s?<>\x22\x27]+)\?[^\s<>\x22\x27]+~', '$1', $text);
        return $text;
    }
}
