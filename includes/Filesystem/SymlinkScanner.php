<?php
namespace WebCareProScanner\Filesystem;

use WebCareProScanner\Findings\Finding;

if (!defined('ABSPATH')) {
    exit;
}

class SymlinkScanner {
    
    /**
     * Standard WordPress Drop-ins that plugins legitimately create via symlinks.
     * e.g. wp-content/db.php (Query Monitor, LudicrousDB)
     *      wp-content/object-cache.php (Redis Object Cache, Memcached)
     *      wp-content/advanced-cache.php (WP Rocket, WP Super Cache, Batcache)
     */
    private const KNOWN_SAFE_DROPINS = [
        'db.php',
        'object-cache.php',
        'advanced-cache.php',
        'sunrise.php',
        'blog-deleted.php',
        'blog-inactive.php',
        'blog-suspended.php',
        'maintenance.php',
        'fatal-error-handler.php',
    ];

    public function scan($file_path, $scan_id) {
        if (!is_link($file_path)) {
            return null;
        }

        $target = readlink($file_path);
        $norm_target = wp_normalize_path($target);
        $norm_file = wp_normalize_path($file_path);
        $basename = strtolower(basename($norm_file));

        // 1. Legitimate WordPress Drop-in symlink:
        // If file is in WP_CONTENT_DIR root and points inside WP_PLUGIN_DIR or active plugins, it is a legitimate drop-in
        $wp_content_root = wp_normalize_path(WP_CONTENT_DIR);
        $wp_plugin_root = wp_normalize_path(defined('WP_PLUGIN_DIR') ? WP_PLUGIN_DIR : ($wp_content_root . '/plugins'));

        if (dirname($norm_file) === $wp_content_root && in_array($basename, self::KNOWN_SAFE_DROPINS, true)) {
            $real_target = realpath($file_path);
            $plugin_prefix = rtrim(wp_normalize_path(realpath($wp_plugin_root) ?: $wp_plugin_root), '/') . '/';
            $mu_prefix = rtrim(wp_normalize_path(realpath(WPMU_PLUGIN_DIR) ?: WPMU_PLUGIN_DIR), '/') . '/';
            $check_target = is_string($real_target) ? wp_normalize_path($real_target) : $norm_target;
            // Require trailing slash boundary so sibling dirs like wp-content/plugins-evil/ cannot match.
            if (str_starts_with($check_target, $plugin_prefix) || str_starts_with($check_target, $mu_prefix)) {
                // Benign standard WordPress drop-in symlink created by reputable plugins (Query Monitor, Redis, etc.)
                return null;
            }
        }

        return new Finding([
            'engine'      => 'filesystem',
            'type'        => 'symlink_detected',
            'severity'    => 'low',
            'confidence'  => 100,
            'file_path'   => $file_path,
            'description' => "Symbolic link detected pointing to: $target",
            'evidence'    => "Target: $target"
        ]);
    }
}
