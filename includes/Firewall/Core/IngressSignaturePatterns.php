<?php
declare(strict_types=1);

namespace WebCareProScanner\Firewall\Core;

if (!defined('ABSPATH')) {
    exit;
}

final class IngressSignaturePatterns {
    public const string SQL_DELAY = '\b(?:sleep|pg_sleep)\s*\(\s*(?:\d+(?:\.\d+)?|0x[0-9a-f]+)\s*\)|\b(?:and|or|select|where)\s+(?:sleep|pg_sleep|get_lock)\s*\(|\bbenchmark\s*\(\s*\d+\s*,';
    public const string PHP_SYSTEM = '\bsystem\s*\(\s*(?:[\'"][^\'"\r\n]{1,128}[\'"]\s*[,)]|\$[a-z_]\w*)';
    public const string SVG_NON_RASTER_DATA = '<image\b[^>]*\b(?:href|xlink:href)\s*=\s*[\'"]?\s*data:(?!image/(?:png|jpeg|webp|gif);base64,)';

    public static function has_invalid_svg_raster(string $svg): bool {
        $count = preg_match_all('~<image\b[^>]*\b(?:href|xlink:href)\s*=\s*([\'"])data:image/(png|jpeg|webp|gif);base64,([^\'"]*)\1~i', $svg, $images, PREG_SET_ORDER);
        if ($count === false || $count > 32) {
            return true;
        }
        foreach ($images as $image) {
            if (strlen($image[3]) > 1048576) {
                return true;
            }
            $bytes = base64_decode($image[3], true);
            $size = is_string($bytes) ? @getimagesizefromstring($bytes) : false;
            if (!is_array($size) || ($size['mime'] ?? '') !== 'image/' . strtolower($image[2])) {
                return true;
            }
        }
        return false;
    }

    public static function is_localized_raster(string $filename, string $path): bool {
        if (preg_match('/\.(?:pl|sh)\.(jpg|jpeg|png|gif|webp)$/i', $filename, $match) !== 1) {
            return false;
        }
        $expected = match (strtolower($match[1])) {
            'jpg', 'jpeg' => IMAGETYPE_JPEG,
            'png' => IMAGETYPE_PNG,
            'gif' => IMAGETYPE_GIF,
            'webp' => IMAGETYPE_WEBP,
        };
        if (!is_file($path) || !is_readable($path)) {
            return false;
        }
        $actual = @getimagesize($path);
        return is_array($actual) && ($actual[2] ?? null) === $expected;
    }
}
