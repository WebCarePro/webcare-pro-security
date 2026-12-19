<?php
declare(strict_types=1);

namespace WebCareProScanner\Scanner\Detectors;

use WebCareProScanner\Core\MemoryGuard;
use WebCareProScanner\Findings\Finding;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * PersistenceConfigDetector
 *
 * Clean-slate detector for `.htaccess`, `.user.ini`, `php.ini`, `/wp-content/uploads/*.php`,
 * and `.suspected` persistence backdoors inside Mandatory Deep-Scan Zones.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final readonly class PersistenceConfigDetector {

    /**
     * Executable extensions disallowed inside `/wp-content/uploads/`.
     *
     * @var list<string>
     */
    private const array UPLOADS_EXEC_EXTS = [
        'php', 'php3', 'php4', 'php5', 'php7', 'php8',
        'phtml', 'pht', 'phar', 'hphp', 'phps', 'pgif',
        'suspected', 'shtml', 'inc', 'module', 'sh', 'py', 'pl', 'cgi', 'rb',
    ];

    /**
     * Inspect a single file path for persistence/config/uploads-dropper backdoors.
     *
     * @return Finding[]
     */
    public function detect(string $filePath): array {
        $findings = [];
        $normPath = str_replace('\\', '/', $filePath);
        $ext      = strtolower((string) pathinfo($normPath, PATHINFO_EXTENSION));
        $basename = strtolower(basename($normPath));

        $isOwnedVault = false;
        if (class_exists(\WebCareProScanner\Vault\VaultLocator::class)) {
            try {
                $vaultRoot = str_replace('\\', '/', untrailingslashit(\WebCareProScanner\Vault\VaultLocator::resolveRoot()));
                $isOwnedVault = ($vaultRoot !== '' && ($normPath === $vaultRoot || str_starts_with($normPath, $vaultRoot . '/')));
            } catch (\Throwable) {
                $isOwnedVault = false;
            }
        }
        if (str_contains($normPath, '/wp-content/uploads/')) {
            if (!$isOwnedVault && in_array($ext, self::UPLOADS_EXEC_EXTS, true)) {
                $isSafeIndex = in_array($basename, ['index.php', 'index.html', 'index.htm'], true)
                    && class_exists(\WebCareProScanner\System\SettingsManager::class)
                    && \WebCareProScanner\System\SettingsManager::is_safe_directory_index($filePath);
                $isSafeCache = class_exists(\WebCareProScanner\System\SettingsManager::class)
                    && \WebCareProScanner\System\SettingsManager::is_legitimate_uploads_cache_file($filePath);

                if (!$isSafeIndex && !$isSafeCache) {
                    $findings[] = new Finding([
                        'engine'      => 'filesystem',
                        'type'        => 'executable_in_uploads',
                        'severity'    => 'high',
                        'confidence'  => 85,
                        'file_path'   => $filePath,
                        'description' => 'Executable script file found in uploads directory.',
                        'evidence'    => "Extension: {$ext} in /uploads/",
                    ]);
                }
            }
        } elseif ($ext === 'suspected') {
            $findings[] = new Finding([
                'engine'      => 'filesystem',
                'type'        => 'quarantined_suspected_file',
                'severity'    => 'high',
                'confidence'  => 95,
                'file_path'   => $filePath,
                'description' => 'Residual .suspected file detected on disk.',
                'evidence'    => 'File uses .suspected extension: ' . basename($filePath),
            ]);
        }

        if (in_array($basename, ['.user.ini', 'php.ini', '.htaccess'], true) && is_file($filePath) && is_readable($filePath)) {
            $absRoot   = defined('ABSPATH') ? rtrim(str_replace('\\', '/', (string) ABSPATH), '/') : '';
            $isRootCfg = ($absRoot !== '' && dirname($normPath) === $absRoot);
            if (!$isRootCfg && (@filesize($filePath) ?: 0) <= 524288) {
                $body = (string) (MemoryGuard::assert_safe_file_read($filePath, 524288) ?? '');
                if ($basename === '.htaccess') {
                    // Strip full-line comments and inspect the whole bounded config (prevents comment-padding evasion).
                    $uncommented = (string) preg_replace('/^[ \t]*#[^\r\n]*/m', '', $body);
                    $hasHandler = (bool) preg_match('/^\s*(?:AddHandler|SetHandler|AddType)\s+[^\r\n]*(?:php|cgi|fcgi|phtml|lsphp)/mi', $uncommented, $hm);
                    $hasAuto    = (bool) preg_match('/^\s*php_(?:admin_)?value\s+["\']?auto_(?:prepend|append)_file["\']?\s+(\S+)/mi', $uncommented, $ha);
                    if ($hasHandler || $hasAuto) {
                        $onlyDisableCgi = !$hasAuto
                            && preg_match('/^\s*Options\b[^\r\n]*-ExecCGI\b/mi', $body) === 1
                            && preg_match('/^\s*(?:SetHandler|AddType)\s+[^\r\n]*(?:php|cgi|fcgi|phtml)/mi', $body) !== 1
                            && preg_match('/^\s*AddHandler\s+(?!cgi-script\b)[^\r\n]*(?:php|cgi|fcgi|phtml)/mi', $body) !== 1;
                        if (!$onlyDisableCgi) {
                            $matchedLine = $hasAuto ? (string) $ha[0] : (string) $hm[0];
                            $findings[] = new Finding([
                                'engine'       => 'filesystem',
                                'type'         => 'rogue_subdirectory_htaccess',
                                'severity'     => 'critical',
                                'confidence'   => 95,
                                'file_path'    => $filePath,
                                'code_snippet' => trim($matchedLine),
                                'description'  => 'Subdirectory .htaccess enables rogue PHP/CGI execution or auto_prepend_file hijacking.',
                                'evidence'     => 'Malicious Apache directive in subdirectory .htaccess: ' . trim($matchedLine),
                            ]);
                        }
                    }
                } elseif (preg_match_all('/^\s*auto_(?:prepend|append)_file\s*=\s*([^\r\n;]+)/mi', $body, $im, PREG_SET_ORDER)) {
                    foreach ($im as $m) {
                        $target = trim((string) ($m[1] ?? ''), " \t\"'");
                        if ($target === '' || strtolower($target) === 'none') {
                            continue;
                        }
                        $findings[] = new Finding([
                            'engine'       => 'filesystem',
                            'type'         => 'rogue_user_ini_prepend',
                            'severity'     => 'critical',
                            'confidence'   => 98,
                            'file_path'    => $filePath,
                            'code_snippet' => trim((string) $m[0]),
                            'description'  => "Subdirectory {$basename} hijacks PHP-FPM execution via auto_prepend_file / auto_append_file.",
                            'evidence'     => 'Directive: ' . trim((string) $m[0]),
                        ]);
                        break;
                    }
                }
            }
        }

        return $findings;
    }
}
