<?php
declare(strict_types=1);

namespace WebCareProScanner\Scanner;

use WebCareProScanner\Core\MemoryGuard;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * ParsedFileContext
 *
 * Immutable single-read, single-hash, single-\PhpToken::tokenize() container for PHP and
 * text source files (<= 512 KB). Eliminates redundant disk reads and repeated tokenization
 * across Obfuscation, Deobfuscation, Webshell, AST Taint, and Quorum stages while keeping
 * per-file memory strictly bounded.
 *
 * Author: Mir Alamin (WebCare Pro)
 */
final readonly class ParsedFileContext {

    public const int DEFAULT_MAX_BYTES = 524288; // 512 KB

    /**
     * PHP-like extensions eligible for single-pass \PhpToken::tokenize().
     *
     * @var list<string>
     */
    private const array PHP_EXTENSIONS = [
        'php', 'php3', 'php4', 'php5', 'php7', 'php8',
        'phtml', 'pht', 'phar', 'hphp', 'phps', 'pgif',
        'inc', 'module', 'suspected', 'shtml',
    ];

    /**
     * High-risk path markers where vendor/builder damping is strictly forbidden.
     *
     * @var list<string>
     */
    public const array HIGH_RISK_MARKERS = [
        '/wp-content/uploads/',
        '/wp-content/mu-plugins/',
        '.suspected',
        '/.user.ini',
        '/.htaccess',
        '/php.ini',
    ];

    /**
     * Ecosystem vendor, SDK, test, cache, and major builder directory markers.
     *
     * @var list<string>
     */
    public const array VENDOR_BUILDER_MARKERS = [
        '/vendor/',
        '/vendor-prefixed/',
        '/vendor_prefixed/',
        '/jetpack_vendor/',
        '/phpunit/',
        '/tests/',
        '/freemius/',
        '/action-scheduler/',
        '/phpseclib/',
        '/phpseclib3/',
        '/tcpdf/',
        '/mpdf/',
        '/open-telemetry/',
        '/3rdparty/',
        '/third-party/',
        '/lib/packages/',
        '/includes/lib/',
        '/libs/',
        '/redux-core/',
        '/wp-sheet-editor/',
        '/lib/vendor/',
        '/node_modules/',
        '/wp-content/cache/',
        '/wp-content/plugins/elementor/',
        '/wp-content/plugins/elementor-pro/',
        '/wp-content/plugins/wp-rocket/',
        '/wp-content/plugins/litespeed-cache/',
        '/wp-content/plugins/autoptimize/',
        '/wp-content/plugins/w3-total-cache/',
        '/wp-content/plugins/beaver-builder-lite-version/',
        '/wp-content/plugins/bb-plugin/',
        '/wp-content/themes/divi/',
        '/wp-content/themes/bricks/',
        '/wp-content/plugins/js_composer/',
        '/wp-content/plugins/woocommerce/',
        '/wp-content/plugins/jetpack/',
        '/wp-content/plugins/wordpress-seo/',
        '/wp-content/plugins/seo-by-rank-math/',
        '/wp-content/plugins/wpforms/',
        '/wp-content/plugins/wpforms-lite/',
        '/wp-content/plugins/gravityforms/',
        '/wp-content/plugins/sitepress-multilingual-cms/',
    ];

    private const array CAPABILITY_GUARD_FUNCS = [
        'current_user_can'       => true,
        'current_user_can_for_blog' => true,
        'is_super_admin'         => true,
        'user_can'               => true,
    ];

    private const array NONCE_GUARD_FUNCS = [
        'wp_verify_nonce'      => true,
        'check_admin_referer'  => true,
        'check_ajax_referer'   => true,
    ];

    private const array SANITIZER_FUNCS = [
        'sanitize_key'            => true,
        'sanitize_file_name'      => true,
        'sanitize_text_field'     => true,
        'sanitize_textarea_field' => true,
        'sanitize_title'          => true,
        'sanitize_html_class'     => true,
        'sanitize_user'           => true,
        'sanitize_email'          => true,
        'absint'                  => true,
        'intval'                  => true,
        'basename'                => true,
        'esc_url_raw'             => true,
    ];

    /**
     * @param string $filePath
     * @param string $normalizedPath
     * @param string $extension
     * @param int    $fileSize
     * @param string $rawContent
     * @param string $rawSha256Hex
     * @param string $rawSha256Bin
     * @param string $lfSha256Hex
     * @param list<\PhpToken> $tokens
     * @param string $commentStrippedCode
     * @param list<array{start_line: int, end_line: int, has_capability_guard: bool, has_nonce_guard: bool, has_sanitizer: bool}> $scopeGuards
     * @param bool   $fileHasCapabilityGuard
     * @param bool   $fileHasNonceGuard
     * @param bool   $fileHasSanitizer
     * @param bool   $isHighRiskZone
     * @param bool   $isVendorOrBuilderPath
     */
    public function __construct(
        public string $filePath,
        public string $normalizedPath,
        public string $extension,
        public int $fileSize,
        public string $rawContent,
        public string $rawSha256Hex,
        public string $rawSha256Bin,
        public string $lfSha256Hex,
        public array $tokens,
        public string $commentStrippedCode,
        public array $scopeGuards,
        public bool $fileHasCapabilityGuard,
        public bool $fileHasNonceGuard,
        public bool $fileHasSanitizer,
        public bool $isHighRiskZone,
        public bool $isVendorOrBuilderPath,
    ) {}

    /**
     * Read and construct a ParsedFileContext once for a file <= $maxBytes.
     * Returns null when unreadable, empty, or larger than $maxBytes (caller should stream-scan).
     */
    public static function fromFile(string $filePath, int $maxBytes = self::DEFAULT_MAX_BYTES): ?self {
        if (!is_file($filePath) || !is_readable($filePath)) {
            return null;
        }
        $size = @filesize($filePath);
        if ($size === false || $size <= 0 || $size > $maxBytes) {
            return null;
        }
        $raw = class_exists(MemoryGuard::class)
            ? MemoryGuard::assert_safe_file_read($filePath, $maxBytes)
            : @file_get_contents($filePath);
        if (!is_string($raw) || $raw === '') {
            return null;
        }
        return self::fromContent($filePath, $raw);
    }

    /**
     * Construct a ParsedFileContext directly from an in-memory content buffer (single tokenize pass).
     */
    public static function fromContent(string $filePath, string $rawContent): self {
        $normPath   = str_replace('\\', '/', $filePath);
        $normLower  = strtolower($normPath);
        $ext        = strtolower((string) pathinfo($normLower, PATHINFO_EXTENSION));
        $fileSize   = strlen($rawContent);

        $rawSha256Bin = hash('sha256', $rawContent, true);
        $rawSha256Hex = bin2hex($rawSha256Bin);
        $lfSha256Hex  = str_contains($rawContent, "\r\n")
            ? hash('sha256', str_replace("\r\n", "\n", $rawContent))
            : $rawSha256Hex;

        $isHighRisk = self::matchesAny($normLower, self::HIGH_RISK_MARKERS);
        $isVendor   = !$isHighRisk && self::matchesAny($normLower, self::VENDOR_BUILDER_MARKERS);

        $shouldTokenize = self::isPhpExtension($normLower, $ext)
            && str_contains($rawContent, '<?')
            && (!class_exists(MemoryGuard::class) || MemoryGuard::can_safely_tokenize_content($rawContent));

        $tokens               = [];
        $commentStrippedCode  = $rawContent;
        $scopeGuards          = [];
        $fileCap              = false;
        $fileNonce            = false;
        $fileSanitizer        = false;

        if ($shouldTokenize) {
            $tokens = \PhpToken::tokenize($rawContent);
            $parsed = self::singlePassTokenIndex($tokens, $rawContent);
            $commentStrippedCode = $parsed['comment_stripped'];
            $scopeGuards         = $parsed['scope_guards'];
            $fileCap             = $parsed['file_cap'];
            $fileNonce           = $parsed['file_nonce'];
            $fileSanitizer       = $parsed['file_sanitizer'];
        }

        return new self(
            filePath: $filePath,
            normalizedPath: $normPath,
            extension: $ext,
            fileSize: $fileSize,
            rawContent: $rawContent,
            rawSha256Hex: $rawSha256Hex,
            rawSha256Bin: $rawSha256Bin,
            lfSha256Hex: $lfSha256Hex,
            tokens: $tokens,
            commentStrippedCode: $commentStrippedCode,
            scopeGuards: $scopeGuards,
            fileHasCapabilityGuard: $fileCap,
            fileHasNonceGuard: $fileNonce,
            fileHasSanitizer: $fileSanitizer,
            isHighRiskZone: $isHighRisk,
            isVendorOrBuilderPath: $isVendor,
        );
    }

    /**
     * Return dominating capability/nonce/sanitizer guard state for a given 1-based line number.
     *
     * @return array{has_capability_guard: bool, has_nonce_guard: bool, has_sanitizer: bool}
     */
    public function scopeAtLine(int $line): array {
        $best = null;
        $bestSpan = PHP_INT_MAX;

        foreach ($this->scopeGuards as $scope) {
            if ($line >= $scope['start_line'] && $line <= $scope['end_line']) {
                $span = $scope['end_line'] - $scope['start_line'];
                if ($span < $bestSpan) {
                    $bestSpan = $span;
                    $best     = $scope;
                }
            }
        }

        if ($best !== null) {
            return [
                'has_capability_guard' => $best['has_capability_guard'],
                'has_nonce_guard'      => $best['has_nonce_guard'],
                'has_sanitizer'        => $best['has_sanitizer'],
            ];
        }

        return [
            'has_capability_guard' => $this->fileHasCapabilityGuard,
            'has_nonce_guard'      => $this->fileHasNonceGuard,
            'has_sanitizer'        => $this->fileHasSanitizer,
        ];
    }

    /**
     * Single linear pass over PHP tokens building exact-offset comment-stripped code and
     * brace-balanced function/method security-guard metadata.
     *
     * @param list<\PhpToken> $tokens
     * @return array{
     *   comment_stripped: string,
     *   scope_guards: list<array{start_line: int, end_line: int, has_capability_guard: bool, has_nonce_guard: bool, has_sanitizer: bool}>,
     *   file_cap: bool,
     *   file_nonce: bool,
     *   file_sanitizer: bool
     * }
     */
    private static function singlePassTokenIndex(array $tokens, string $rawContent): array {
        $masked         = '';
        $offset         = 0;
        $hasComments    = false;

        $scopeStack     = [];
        $scopeGuards    = [];
        $braceDepth     = 0;
        $pendingFnStart = null;

        $fileCap        = false;
        $fileNonce      = false;
        $fileSanitizer  = false;

        $count = count($tokens);
        for ($i = 0; $i < $count; $i++) {
            $tok = $tokens[$i];

            if ($tok->id === T_COMMENT || $tok->id === T_DOC_COMMENT) {
                $hasComments = true;
                $masked .= substr($rawContent, $offset, $tok->pos - $offset);
                $masked .= (string) preg_replace('/[^\r\n]/', ' ', $tok->text);
                $offset  = $tok->pos + strlen($tok->text);
                continue;
            }

            if ($tok->id === T_FUNCTION) {
                $pendingFnStart = $tok->line;
                continue;
            }

            if ($tok->text === '{' || $tok->id === T_CURLY_OPEN || $tok->id === T_DOLLAR_OPEN_CURLY_BRACES) {
                $braceDepth++;
                if ($pendingFnStart !== null) {
                    $scopeStack[] = [
                        'depth'                => $braceDepth,
                        'start_line'           => $pendingFnStart,
                        'has_capability_guard' => false,
                        'has_nonce_guard'      => false,
                        'has_sanitizer'        => false,
                    ];
                    $pendingFnStart = null;
                }
                continue;
            }

            if ($tok->text === ';') {
                // Abstract/interface method declaration without body
                $pendingFnStart = null;
                continue;
            }

            if ($tok->text === '}') {
                if (!empty($scopeStack)) {
                    $topIdx = count($scopeStack) - 1;
                    if ($scopeStack[$topIdx]['depth'] === $braceDepth) {
                        $closed = array_pop($scopeStack);
                        $scopeGuards[] = [
                            'start_line'           => $closed['start_line'],
                            'end_line'             => $tok->line,
                            'has_capability_guard' => $closed['has_capability_guard'],
                            'has_nonce_guard'      => $closed['has_nonce_guard'],
                            'has_sanitizer'        => $closed['has_sanitizer'],
                        ];
                    }
                }
                if ($braceDepth > 0) {
                    $braceDepth--;
                }
                continue;
            }

            if ($tok->id === T_STRING || $tok->id === T_NAME_FULLY_QUALIFIED) {
                $fnName = strtolower(ltrim($tok->text, '\\'));
                $isCap  = isset(self::CAPABILITY_GUARD_FUNCS[$fnName]);
                $isNon  = isset(self::NONCE_GUARD_FUNCS[$fnName]);
                $isSan  = isset(self::SANITIZER_FUNCS[$fnName]);

                if ($isCap || $isNon || $isSan) {
                    // Verify this identifier is actually invoked (`func(...)`) rather than a class/const name
                    $isCall = false;
                    for ($k = $i + 1; $k < $count && $k <= $i + 4; $k++) {
                        if ($tokens[$k]->id === T_WHITESPACE || $tokens[$k]->id === T_COMMENT || $tokens[$k]->id === T_DOC_COMMENT) {
                            continue;
                        }
                        $isCall = ($tokens[$k]->text === '(');
                        break;
                    }
                    if ($isCall) {
                        if ($isCap) {
                            $fileCap = true;
                        }
                        if ($isNon) {
                            $fileNonce = true;
                        }
                        if ($isSan) {
                            $fileSanitizer = true;
                        }
                        if (!empty($scopeStack)) {
                            $topIdx = count($scopeStack) - 1;
                            if ($isCap) {
                                $scopeStack[$topIdx]['has_capability_guard'] = true;
                            }
                            if ($isNon) {
                                $scopeStack[$topIdx]['has_nonce_guard'] = true;
                            }
                            if ($isSan) {
                                $scopeStack[$topIdx]['has_sanitizer'] = true;
                            }
                        }
                    }
                }
            }
        }

        $commentStripped = $hasComments
            ? ($masked . substr($rawContent, $offset))
            : $rawContent;

        return [
            'comment_stripped' => $commentStripped,
            'scope_guards'     => $scopeGuards,
            'file_cap'         => $fileCap,
            'file_nonce'       => $fileNonce,
            'file_sanitizer'   => $fileSanitizer,
        ];
    }

    private static function isPhpExtension(string $normLower, string $ext): bool {
        if (in_array($ext, self::PHP_EXTENSIONS, true)) {
            return true;
        }
        $base = basename($normLower);
        if (substr_count($base, '.') > 1) {
            $parts = explode('.', $base);
            for ($i = 1; $i < count($parts) - 1; $i++) {
                if (in_array($parts[$i], self::PHP_EXTENSIONS, true)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * @param list<string> $needles
     */
    private static function matchesAny(string $haystack, array $needles): bool {
        foreach ($needles as $needle) {
            if (str_contains($haystack, $needle)) {
                return true;
            }
        }
        return false;
    }
}
